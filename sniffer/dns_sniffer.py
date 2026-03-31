"""
DNS Sniffer - Captures DNS queries on the local network to reveal
what domains every device is looking up in real time.
"""

import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Deque, Optional

from scapy.all import DNS, DNSQR, DNSRR, IP, UDP, IPv6, sniff
from scapy.layers.dns import DNS as DNSLayer

# --------------------------------------------------------------------------- #
#  Data models
# --------------------------------------------------------------------------- #


@dataclass
class DNSQuery:
    """Represents a single captured DNS query or response."""

    timestamp: datetime
    src_ip: str
    dst_ip: str
    query_name: str
    query_type: str
    direction: str  # "query" or "response"
    answers: list[str] = field(default_factory=list)
    is_blocked: bool = False

    @property
    def domain(self) -> str:
        """Return the bare domain without the trailing dot."""
        return self.query_name.rstrip(".")

    def __str__(self) -> str:
        answers_str = " -> " + ", ".join(self.answers) if self.answers else ""
        return (
            f"[{self.timestamp:%H:%M:%S}] {self.src_ip:<16} "
            f"{self.query_type:<6} {self.domain}{answers_str}"
        )


@dataclass
class DeviceActivity:
    """Aggregated DNS activity for one device IP."""

    ip: str
    query_count: int = 0
    unique_domains: set = field(default_factory=set)
    recent_queries: Deque[DNSQuery] = field(default_factory=lambda: deque(maxlen=50))
    last_seen: datetime = field(default_factory=datetime.now)

    def add_query(self, query: DNSQuery):
        self.query_count += 1
        self.unique_domains.add(query.domain)
        self.recent_queries.appendleft(query)
        self.last_seen = query.timestamp

    @property
    def top_domains(self) -> list[tuple[str, int]]:
        """Return the most-queried domains sorted by frequency."""
        counts: dict[str, int] = defaultdict(int)
        for q in self.recent_queries:
            counts[q.domain] += 1
        return sorted(counts.items(), key=lambda x: x[1], reverse=True)


# --------------------------------------------------------------------------- #
#  DNS record-type mapping
# --------------------------------------------------------------------------- #

QTYPE_MAP: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}

# Domains that are noisy / internal and can be filtered from display
NOISE_DOMAINS: set[str] = {
    "local",
    "localhost",
    "broadcasthost",
    "_tcp",
    "_udp",
    "_msdcs",
    "wpad",
}


# --------------------------------------------------------------------------- #
#  DNSSniffer
# --------------------------------------------------------------------------- #


class DNSSniffer:
    """
    Passively captures UDP/53 DNS packets using Scapy and surfaces them
    as structured DNSQuery objects.

    Usage
    -----
        sniffer = DNSSniffer(interface="en0")
        sniffer.on_query(lambda q: print(q))
        sniffer.start()
        ...
        sniffer.stop()
    """

    def __init__(
        self,
        interface: str,
        filter_noise: bool = True,
        track_responses: bool = True,
        history_size: int = 500,
    ):
        self.interface = interface
        self.filter_noise = filter_noise
        self.track_responses = track_responses
        self.history_size = history_size

        # Per-device activity map:  ip -> DeviceActivity
        self._activity: dict[str, DeviceActivity] = {}
        # Global query history (newest first)
        self._history: Deque[DNSQuery] = deque(maxlen=history_size)

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        # Callbacks
        self._on_query_cb: Optional[Callable[[DNSQuery], None]] = None
        self._on_response_cb: Optional[Callable[[DNSQuery], None]] = None

    # ----------------------------------------------------------------------- #
    #  Callback registration
    # ----------------------------------------------------------------------- #

    def on_query(self, callback: Callable[[DNSQuery], None]):
        """Called for every outgoing DNS query captured."""
        self._on_query_cb = callback
        return self

    def on_response(self, callback: Callable[[DNSQuery], None]):
        """Called for every incoming DNS response captured."""
        self._on_response_cb = callback
        return self

    # ----------------------------------------------------------------------- #
    #  Lifecycle
    # ----------------------------------------------------------------------- #

    def start(self):
        """Start sniffing DNS traffic in a background thread."""
        if self._thread and self._thread.is_alive():
            return

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._sniff_loop,
            daemon=True,
            name="dns-sniffer",
        )
        self._thread.start()

    def stop(self):
        """Signal the sniffer to stop and wait for the thread to exit."""
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=5)

    @property
    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    # ----------------------------------------------------------------------- #
    #  Query results
    # ----------------------------------------------------------------------- #

    def get_history(self, limit: int = 100) -> list[DNSQuery]:
        """Return the most recent DNS queries (newest first)."""
        with self._lock:
            return list(self._history)[:limit]

    def get_activity(self) -> list[DeviceActivity]:
        """Return per-device activity sorted by most recent."""
        with self._lock:
            return sorted(
                self._activity.values(),
                key=lambda d: d.last_seen,
                reverse=True,
            )

    def get_device_activity(self, ip: str) -> Optional[DeviceActivity]:
        """Return activity for a specific device IP, or None."""
        with self._lock:
            return self._activity.get(ip)

    def get_stats(self) -> dict:
        """Return aggregate statistics."""
        with self._lock:
            total_queries = sum(d.query_count for d in self._activity.values())
            all_domains: set[str] = set()
            for d in self._activity.values():
                all_domains |= d.unique_domains
            return {
                "total_queries": total_queries,
                "unique_domains": len(all_domains),
                "active_devices": len(self._activity),
                "history_size": len(self._history),
            }

    def clear(self):
        """Reset all captured data."""
        with self._lock:
            self._activity.clear()
            self._history.clear()

    # ----------------------------------------------------------------------- #
    #  Internal – sniff loop
    # ----------------------------------------------------------------------- #

    def _sniff_loop(self):
        """Run Scapy's sniff() blocking call, restarting on errors."""
        while not self._stop_event.is_set():
            try:
                sniff(
                    iface=self.interface,
                    filter="udp port 53",
                    prn=self._handle_packet,
                    store=False,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
            except Exception:
                # Brief pause before retrying to avoid a tight error loop
                self._stop_event.wait(timeout=2)

    # ----------------------------------------------------------------------- #
    #  Internal – packet parsing
    # ----------------------------------------------------------------------- #

    def _handle_packet(self, packet):
        """Parse a raw DNS packet into a DNSQuery and store / dispatch it."""
        try:
            if not packet.haslayer(DNS):
                return

            dns = packet[DNS]

            # Determine source IP (prefer IPv4)
            if packet.haslayer(IP):
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
            elif packet.haslayer(IPv6):
                src_ip = packet[IPv6].src
                dst_ip = packet[IPv6].dst
            else:
                return

            is_response = bool(dns.qr)  # 0 = query, 1 = response

            if is_response and not self.track_responses:
                return

            # Parse questions
            if dns.qdcount and dns.qd:
                query_name, query_type = self._parse_question(dns.qd)
            else:
                return

            if not query_name or query_name in (".", ""):
                return

            # Optional: filter internal / noisy domains
            if self.filter_noise and self._is_noise(query_name):
                return

            # Parse answers (only present in responses)
            answers: list[str] = []
            if is_response and dns.ancount and dns.an:
                answers = self._parse_answers(dns.an)

            direction = "response" if is_response else "query"
            dq = DNSQuery(
                timestamp=datetime.now(),
                src_ip=src_ip,
                dst_ip=dst_ip,
                query_name=query_name,
                query_type=query_type,
                direction=direction,
                answers=answers,
            )

            self._store(dq)
            self._dispatch(dq)

        except Exception:
            # Never let a bad packet crash the sniffer
            pass

    def _parse_question(self, qd) -> tuple[str, str]:
        """Extract the query name and type string from a DNSQR layer."""
        try:
            name = (
                qd.qname.decode("utf-8", errors="replace")
                if isinstance(qd.qname, bytes)
                else str(qd.qname)
            )
            qtype_int = getattr(qd, "qtype", 1)
            qtype_str = QTYPE_MAP.get(qtype_int, str(qtype_int))
            return name, qtype_str
        except Exception:
            return "", "?"

    def _parse_answers(self, an) -> list[str]:
        """Walk the DNSRR chain and collect resolved values."""
        results = []
        record = an
        seen = 0
        while record and seen < 20:  # guard against infinite loops
            try:
                rtype = getattr(record, "type", 0)
                if rtype == 1:  # A record → IPv4
                    results.append(str(record.rdata))
                elif rtype == 28:  # AAAA → IPv6
                    results.append(str(record.rdata))
                elif rtype in (5, 2, 12):  # CNAME / NS / PTR → name
                    rdata = record.rdata
                    if isinstance(rdata, bytes):
                        rdata = rdata.decode("utf-8", errors="replace")
                    results.append(str(rdata).rstrip("."))
                elif rtype == 16:  # TXT
                    txt = getattr(record, "rdata", b"")
                    if isinstance(txt, (list, tuple)):
                        txt = b" ".join(txt)
                    if isinstance(txt, bytes):
                        txt = txt.decode("utf-8", errors="replace")
                    results.append(f'"{txt}"')
            except Exception:
                pass

            record = getattr(record, "payload", None)
            if record and not record.haslayer(DNSRR):
                break
            seen += 1

        return results

    def _store(self, dq: DNSQuery):
        """Save the query to the history and per-device activity maps."""
        # For queries: track the asking device.
        # For responses: track the device that asked (dst of the response).
        device_ip = dq.src_ip if dq.direction == "query" else dq.dst_ip

        with self._lock:
            self._history.appendleft(dq)

            if device_ip not in self._activity:
                self._activity[device_ip] = DeviceActivity(ip=device_ip)
            self._activity[device_ip].add_query(dq)

    def _dispatch(self, dq: DNSQuery):
        """Fire registered callbacks outside the lock."""
        if dq.direction == "query" and self._on_query_cb:
            try:
                self._on_query_cb(dq)
            except Exception:
                pass
        elif dq.direction == "response" and self._on_response_cb:
            try:
                self._on_response_cb(dq)
            except Exception:
                pass

    @staticmethod
    def _is_noise(name: str) -> bool:
        """Return True if this domain is internal / noisy and should be skipped."""
        name_lower = name.rstrip(".").lower()
        for noise in NOISE_DOMAINS:
            if name_lower == noise or name_lower.endswith(f".{noise}"):
                return True
        return False
