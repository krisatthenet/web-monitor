"""
HTTP Sniffer - Captures unencrypted HTTP/1.x traffic on port 80 to extract
Host headers, request paths, methods, and User-Agent strings in real time.

Note: HTTPS (port 443) traffic is encrypted and cannot be inspected without
      a MITM proxy. This sniffer only works on plain HTTP.
"""

import re
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Deque, Optional

from scapy.all import IP, TCP, IPv6, Raw, sniff

# --------------------------------------------------------------------------- #
#  Data models
# --------------------------------------------------------------------------- #


@dataclass
class HTTPRequest:
    """Represents a captured HTTP/1.x request."""

    timestamp: datetime
    src_ip: str
    dst_ip: str
    dst_port: int
    method: str
    host: str
    path: str
    user_agent: str = "Unknown"
    referer: str = ""
    content_type: str = ""
    raw_headers: dict = field(default_factory=dict)

    @property
    def url(self) -> str:
        """Reconstruct the full URL from host + path."""
        host = self.host or self.dst_ip
        path = self.path if self.path.startswith("/") else f"/{self.path}"
        return f"http://{host}{path}"

    @property
    def short_url(self, max_len: int = 80) -> str:
        """Truncated URL suitable for display."""
        url = self.url
        return url if len(url) <= max_len else url[: max_len - 3] + "..."

    def __str__(self) -> str:
        return (
            f"[{self.timestamp:%H:%M:%S}] {self.src_ip:<16} {self.method:<7} {self.url}"
        )


@dataclass
class HTTPResponse:
    """Represents a captured HTTP/1.x response."""

    timestamp: datetime
    src_ip: str
    dst_ip: str
    status_code: int
    status_text: str
    content_type: str = ""
    content_length: int = -1
    server: str = ""
    raw_headers: dict = field(default_factory=dict)

    def __str__(self) -> str:
        return (
            f"[{self.timestamp:%H:%M:%S}] {self.src_ip:<16} "
            f"HTTP {self.status_code} {self.status_text}"
        )


@dataclass
class DeviceHTTPActivity:
    """Aggregated HTTP activity for one source IP."""

    ip: str
    request_count: int = 0
    unique_hosts: set = field(default_factory=set)
    recent_requests: Deque[HTTPRequest] = field(
        default_factory=lambda: deque(maxlen=100)
    )
    last_seen: datetime = field(default_factory=datetime.now)

    def add_request(self, req: HTTPRequest):
        self.request_count += 1
        self.unique_hosts.add(req.host)
        self.recent_requests.appendleft(req)
        self.last_seen = req.timestamp

    @property
    def top_hosts(self) -> list[tuple[str, int]]:
        """Most visited hosts sorted by hit count."""
        counts: dict[str, int] = defaultdict(int)
        for r in self.recent_requests:
            counts[r.host] += 1
        return sorted(counts.items(), key=lambda x: x[1], reverse=True)

    @property
    def user_agents(self) -> set[str]:
        """Unique User-Agent strings seen from this device."""
        return {r.user_agent for r in self.recent_requests if r.user_agent != "Unknown"}


# --------------------------------------------------------------------------- #
#  HTTP parser helpers
# --------------------------------------------------------------------------- #

# Matches the HTTP request line, e.g. "GET /path HTTP/1.1"
_REQUEST_LINE_RE = re.compile(
    r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE) "
    r"(\S+) HTTP/[\d.]+",
    re.IGNORECASE,
)

# Matches the HTTP response status line, e.g. "HTTP/1.1 200 OK"
_RESPONSE_LINE_RE = re.compile(
    r"^HTTP/[\d.]+ (\d{3})(?: (.+))?",
    re.IGNORECASE,
)

# Common HTTP ports to monitor (plain-text only)
HTTP_PORTS: frozenset[int] = frozenset({80, 8080, 8000, 8008, 8888, 3000, 5000})


def _parse_headers(raw: str) -> dict[str, str]:
    """
    Parse raw HTTP header block into a case-insensitive dict.
    Stops at the first blank line (body boundary).
    """
    headers: dict[str, str] = {}
    for line in raw.splitlines()[1:]:  # skip request/status line
        if not line.strip():
            break
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
    return headers


def _decode_payload(payload: bytes) -> Optional[str]:
    """
    Attempt to decode raw TCP payload as UTF-8 / latin-1 text.
    Returns None if the payload does not look like HTTP.
    """
    for encoding in ("utf-8", "latin-1"):
        try:
            text = payload.decode(encoding)
            # Quick sanity check: must start with an HTTP verb or status line
            first_line = text.split("\n", 1)[0].strip()
            if first_line.startswith("HTTP/") or any(
                first_line.upper().startswith(m)
                for m in (
                    "GET",
                    "POST",
                    "PUT",
                    "DELETE",
                    "PATCH",
                    "HEAD",
                    "OPTIONS",
                    "CONNECT",
                    "TRACE",
                )
            ):
                return text
            return None
        except (UnicodeDecodeError, ValueError):
            continue
    return None


# --------------------------------------------------------------------------- #
#  HTTPSniffer
# --------------------------------------------------------------------------- #


class HTTPSniffer:
    """
    Passively captures plain-text HTTP traffic on common ports (80, 8080, …)
    using Scapy and surfaces structured HTTPRequest / HTTPResponse objects.

    Limitations
    -----------
    - HTTPS (TLS) traffic on port 443 is encrypted and cannot be decoded
      without a separate MITM proxy setup.
    - Requires root / administrator privileges to capture raw packets.
    - Only captures traffic visible to the local interface (broadcast / your
      own machine). For other devices use an ARP-based MITM or a managed
      switch with port mirroring.

    Usage
    -----
        sniffer = HTTPSniffer(interface="en0")
        sniffer.on_request(lambda r: print(r))
        sniffer.start()
        ...
        sniffer.stop()
    """

    def __init__(
        self,
        interface: str,
        ports: Optional[set[int]] = None,
        track_responses: bool = True,
        history_size: int = 500,
    ):
        self.interface = interface
        self.ports = ports or set(HTTP_PORTS)
        self.track_responses = track_responses
        self.history_size = history_size

        # Per-device activity map: ip -> DeviceHTTPActivity
        self._activity: dict[str, DeviceHTTPActivity] = {}

        # Global history queues (newest first)
        self._request_history: Deque[HTTPRequest] = deque(maxlen=history_size)
        self._response_history: Deque[HTTPResponse] = deque(maxlen=history_size)

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        # Callbacks
        self._on_request_cb: Optional[Callable[[HTTPRequest], None]] = None
        self._on_response_cb: Optional[Callable[[HTTPResponse], None]] = None

    # ----------------------------------------------------------------------- #
    #  Callback registration
    # ----------------------------------------------------------------------- #

    def on_request(self, callback: Callable[[HTTPRequest], None]) -> "HTTPSniffer":
        """Register a callback fired for every captured HTTP request."""
        self._on_request_cb = callback
        return self

    def on_response(self, callback: Callable[[HTTPResponse], None]) -> "HTTPSniffer":
        """Register a callback fired for every captured HTTP response."""
        self._on_response_cb = callback
        return self

    # ----------------------------------------------------------------------- #
    #  Lifecycle
    # ----------------------------------------------------------------------- #

    def start(self):
        """Start the HTTP sniffer in a background daemon thread."""
        if self._thread and self._thread.is_alive():
            return

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._sniff_loop,
            daemon=True,
            name="http-sniffer",
        )
        self._thread.start()

    def stop(self):
        """Signal the sniffer to stop and wait for clean shutdown."""
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=5)

    @property
    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    # ----------------------------------------------------------------------- #
    #  Query API
    # ----------------------------------------------------------------------- #

    def get_request_history(self, limit: int = 100) -> list[HTTPRequest]:
        """Return the most recent HTTP requests (newest first)."""
        with self._lock:
            return list(self._request_history)[:limit]

    def get_response_history(self, limit: int = 100) -> list[HTTPResponse]:
        """Return the most recent HTTP responses (newest first)."""
        with self._lock:
            return list(self._response_history)[:limit]

    def get_activity(self) -> list[DeviceHTTPActivity]:
        """Return per-device activity sorted by most recent."""
        with self._lock:
            return sorted(
                self._activity.values(),
                key=lambda d: d.last_seen,
                reverse=True,
            )

    def get_device_activity(self, ip: str) -> Optional[DeviceHTTPActivity]:
        """Return HTTP activity for a specific device IP, or None."""
        with self._lock:
            return self._activity.get(ip)

    def get_stats(self) -> dict:
        """Return aggregate statistics."""
        with self._lock:
            total_requests = sum(d.request_count for d in self._activity.values())
            all_hosts: set[str] = set()
            for d in self._activity.values():
                all_hosts |= d.unique_hosts
            return {
                "total_requests": total_requests,
                "unique_hosts": len(all_hosts),
                "active_devices": len(self._activity),
                "requests_in_history": len(self._request_history),
                "responses_in_history": len(self._response_history),
            }

    def clear(self):
        """Reset all captured data."""
        with self._lock:
            self._activity.clear()
            self._request_history.clear()
            self._response_history.clear()

    # ----------------------------------------------------------------------- #
    #  Internal – sniff loop
    # ----------------------------------------------------------------------- #

    def _build_bpf_filter(self) -> str:
        """Build a BPF filter string for all monitored HTTP ports."""
        port_exprs = " or ".join(f"port {p}" for p in sorted(self.ports))
        return f"tcp and ({port_exprs})"

    def _sniff_loop(self):
        """Run Scapy sniff(), restarting automatically on transient errors."""
        bpf = self._build_bpf_filter()
        while not self._stop_event.is_set():
            try:
                sniff(
                    iface=self.interface,
                    filter=bpf,
                    prn=self._handle_packet,
                    store=False,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
            except Exception:
                self._stop_event.wait(timeout=2)

    # ----------------------------------------------------------------------- #
    #  Internal – packet parsing
    # ----------------------------------------------------------------------- #

    def _handle_packet(self, packet):
        """Dispatch a raw TCP packet to the request or response parser."""
        try:
            if not packet.haslayer(TCP) or not packet.haslayer(Raw):
                return

            tcp = packet[TCP]
            payload = bytes(packet[Raw].load)
            if not payload:
                return

            # Determine source / dest IPs
            if packet.haslayer(IP):
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
            elif packet.haslayer(IPv6):
                src_ip = packet[IPv6].src
                dst_ip = packet[IPv6].dst
            else:
                return

            text = _decode_payload(payload)
            if text is None:
                return

            first_line = text.split("\n", 1)[0].strip()

            if _REQUEST_LINE_RE.match(first_line):
                self._parse_request(text, src_ip, dst_ip, tcp.dport)
            elif _RESPONSE_LINE_RE.match(first_line) and self.track_responses:
                self._parse_response(text, src_ip, dst_ip)

        except Exception:
            # Never let a malformed packet crash the sniffer
            pass

    def _parse_request(
        self, text: str, src_ip: str, dst_ip: str, dst_port: int
    ) -> Optional[HTTPRequest]:
        """Parse an HTTP request from raw text and store it."""
        m = _REQUEST_LINE_RE.match(text.split("\n", 1)[0].strip())
        if not m:
            return None

        method = m.group(1).upper()
        path = m.group(2)
        headers = _parse_headers(text)

        req = HTTPRequest(
            timestamp=datetime.now(),
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            method=method,
            host=headers.get("host", dst_ip),
            path=path,
            user_agent=headers.get("user-agent", "Unknown"),
            referer=headers.get("referer", ""),
            content_type=headers.get("content-type", ""),
            raw_headers=headers,
        )

        self._store_request(req)
        if self._on_request_cb:
            try:
                self._on_request_cb(req)
            except Exception:
                pass

        return req

    def _parse_response(
        self, text: str, src_ip: str, dst_ip: str
    ) -> Optional[HTTPResponse]:
        """Parse an HTTP response from raw text and store it."""
        m = _RESPONSE_LINE_RE.match(text.split("\n", 1)[0].strip())
        if not m:
            return None

        status_code = int(m.group(1))
        status_text = (m.group(2) or "").strip()
        headers = _parse_headers(text)

        content_length = -1
        raw_len = headers.get("content-length", "")
        if raw_len.isdigit():
            content_length = int(raw_len)

        resp = HTTPResponse(
            timestamp=datetime.now(),
            src_ip=src_ip,
            dst_ip=dst_ip,
            status_code=status_code,
            status_text=status_text,
            content_type=headers.get("content-type", ""),
            content_length=content_length,
            server=headers.get("server", ""),
            raw_headers=headers,
        )

        with self._lock:
            self._response_history.appendleft(resp)

        if self._on_response_cb:
            try:
                self._on_response_cb(resp)
            except Exception:
                pass

        return resp

    def _store_request(self, req: HTTPRequest):
        """Persist the request in the global history and per-device activity."""
        with self._lock:
            self._request_history.appendleft(req)

            if req.src_ip not in self._activity:
                self._activity[req.src_ip] = DeviceHTTPActivity(ip=req.src_ip)
            self._activity[req.src_ip].add_request(req)
