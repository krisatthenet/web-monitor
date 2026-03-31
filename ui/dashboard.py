"""
Dashboard - A live Rich terminal UI that displays:
  - All devices discovered on the local network (ARP table)
  - Real-time DNS query feed per device
  - Real-time HTTP request feed
  - Aggregate statistics
"""

import threading
import time
from collections import deque
from datetime import datetime
from typing import Deque, Optional

from rich import box
from rich.align import Align
from rich.columns import Columns
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.spinner import Spinner
from rich.style import Style
from rich.table import Table
from rich.text import Text

# --------------------------------------------------------------------------- #
#  Colour palette
# --------------------------------------------------------------------------- #

COLOUR_HEADER = "bold cyan"
COLOUR_NEW_DEVICE = "bold green"
COLOUR_OLD_DEVICE = "white"
COLOUR_IP = "bright_cyan"
COLOUR_MAC = "grey70"
COLOUR_VENDOR = "bright_yellow"
COLOUR_OS = "magenta"
COLOUR_HOSTNAME = "bright_white"
COLOUR_DNS_QUERY = "bright_green"
COLOUR_DNS_RESP = "grey70"
COLOUR_HTTP_GET = "bright_blue"
COLOUR_HTTP_POST = "bright_yellow"
COLOUR_HTTP_OTHER = "bright_magenta"
COLOUR_STATUS_2XX = "green"
COLOUR_STATUS_3XX = "yellow"
COLOUR_STATUS_4XX = "red"
COLOUR_STATUS_5XX = "bold red"
COLOUR_STAT_VAL = "bold bright_white"
COLOUR_BORDER = "grey42"
COLOUR_TIMESTAMP = "grey58"
COLOUR_ALERT = "bold bright_red"
COLOUR_TITLE = "bold bright_cyan"


# --------------------------------------------------------------------------- #
#  Helpers
# --------------------------------------------------------------------------- #


def _method_colour(method: str) -> str:
    method = method.upper()
    if method == "GET":
        return COLOUR_HTTP_GET
    if method in ("POST", "PUT", "PATCH"):
        return COLOUR_HTTP_POST
    return COLOUR_HTTP_OTHER


def _status_colour(code: int) -> str:
    if 200 <= code < 300:
        return COLOUR_STATUS_2XX
    if 300 <= code < 400:
        return COLOUR_STATUS_3XX
    if 400 <= code < 500:
        return COLOUR_STATUS_4XX
    return COLOUR_STATUS_5XX


def _truncate(text: str, max_len: int) -> str:
    return text if len(text) <= max_len else text[: max_len - 1] + "…"


def _since(dt: datetime) -> str:
    """Human-readable time since a datetime, e.g. '3s', '2m', '1h'."""
    delta = int((datetime.now() - dt).total_seconds())
    if delta < 60:
        return f"{delta}s ago"
    if delta < 3600:
        return f"{delta // 60}m ago"
    return f"{delta // 3600}h ago"


# --------------------------------------------------------------------------- #
#  Notification log (alerts shown in the header bar)
# --------------------------------------------------------------------------- #


class NotificationLog:
    def __init__(self, max_items: int = 5):
        self._items: Deque[tuple[datetime, str, str]] = deque(maxlen=max_items)
        self._lock = threading.Lock()

    def add(self, message: str, style: str = COLOUR_ALERT):
        with self._lock:
            self._items.appendleft((datetime.now(), message, style))

    def get_all(self) -> list[tuple[datetime, str, str]]:
        with self._lock:
            return list(self._items)


# --------------------------------------------------------------------------- #
#  Dashboard
# --------------------------------------------------------------------------- #


class Dashboard:
    """
    A full-screen Rich terminal dashboard.

    Expects references to the scanner, dns_sniffer, and http_sniffer so it
    can poll their state every refresh cycle.

    Usage
    -----
        dash = Dashboard(scanner, dns_sniffer, http_sniffer)
        dash.start()          # blocks until Ctrl+C
    """

    REFRESH_RATE = 1.0  # seconds between screen refreshes
    DNS_FEED_ROWS = 20  # max rows shown in DNS live feed
    HTTP_FEED_ROWS = 20  # max rows shown in HTTP live feed

    def __init__(
        self,
        scanner=None,
        dns_sniffer=None,
        http_sniffer=None,
        interface: str = "en0",
    ):
        self.scanner = scanner
        self.dns_sniffer = dns_sniffer
        self.http_sniffer = http_sniffer
        self.interface = interface

        self._console = Console()
        self._start_time = datetime.now()
        self._notifications = NotificationLog()
        self._selected_ip: Optional[str] = None  # drill-down device IP
        self._lock = threading.Lock()

        # Wire callbacks
        if self.scanner:
            self.scanner.on_new_device(self._on_new_device)
        if self.dns_sniffer:
            self.dns_sniffer.on_query(self._on_dns_query)
        if self.http_sniffer:
            self.http_sniffer.on_request(self._on_http_request)

    # ----------------------------------------------------------------------- #
    #  Public entry point
    # ----------------------------------------------------------------------- #

    def start(self):
        """
        Start the scanner / sniffers and render the live dashboard.
        Blocks until the user presses Ctrl+C.
        """
        self._console.clear()
        self._print_banner()

        # Kick off background workers
        if self.scanner:
            self._notifications.add("Starting ARP scanner…", "bright_cyan")
            self.scanner.start_monitor()
            threading.Thread(
                target=self._initial_scan_worker,
                daemon=True,
                name="initial-scan",
            ).start()

        if self.dns_sniffer:
            self._notifications.add("DNS sniffer active on UDP/53", "bright_cyan")
            self.dns_sniffer.start()

        if self.http_sniffer:
            self._notifications.add("HTTP sniffer active on TCP/80+", "bright_cyan")
            self.http_sniffer.start()

        layout = self._build_layout()

        try:
            with Live(
                layout,
                console=self._console,
                refresh_per_second=int(1 / self.REFRESH_RATE),
                screen=True,
            ) as live:
                while True:
                    self._update_layout(layout)
                    time.sleep(self.REFRESH_RATE)

        except KeyboardInterrupt:
            pass
        finally:
            self._shutdown()

    def stop(self):
        """Programmatically stop all background workers."""
        self._shutdown()

    # ----------------------------------------------------------------------- #
    #  Layout construction
    # ----------------------------------------------------------------------- #

    def _build_layout(self) -> Layout:
        layout = Layout(name="root")

        layout.split_column(
            Layout(name="header", size=4),
            Layout(name="body"),
            Layout(name="footer", size=3),
        )

        layout["body"].split_row(
            Layout(name="left", ratio=5),
            Layout(name="right", ratio=7),
        )

        layout["left"].split_column(
            Layout(name="devices"),
            Layout(name="stats", size=8),
        )

        layout["right"].split_column(
            Layout(name="dns_feed"),
            Layout(name="http_feed"),
        )

        return layout

    def _update_layout(self, layout: Layout):
        layout["header"].update(self._render_header())
        layout["devices"].update(self._render_device_table())
        layout["stats"].update(self._render_stats())
        layout["dns_feed"].update(self._render_dns_feed())
        layout["http_feed"].update(self._render_http_feed())
        layout["footer"].update(self._render_footer())

    # ----------------------------------------------------------------------- #
    #  Header
    # ----------------------------------------------------------------------- #

    def _render_header(self) -> Panel:
        uptime = int((datetime.now() - self._start_time).total_seconds())
        h, remainder = divmod(uptime, 3600)
        m, s = divmod(remainder, 60)
        uptime_str = f"{h:02d}:{m:02d}:{s:02d}"

        notifications = self._notifications.get_all()
        if notifications:
            ts, msg, style = notifications[0]
            notif_text = Text(f"  ● {msg}", style=style)
        else:
            notif_text = Text("")

        title = Text()
        title.append("  🛜  WiFi Network Monitor", style=COLOUR_TITLE)
        title.append(f"   │   Interface: ", style="grey58")
        title.append(self.interface, style="bright_yellow")
        title.append(f"   │   Uptime: ", style="grey58")
        title.append(uptime_str, style=COLOUR_STAT_VAL)
        title.append(
            f"   │   {datetime.now():%Y-%m-%d %H:%M:%S}", style=COLOUR_TIMESTAMP
        )

        grid = Table.grid(expand=True)
        grid.add_column()
        grid.add_column(justify="right")
        grid.add_row(title, notif_text)

        return Panel(grid, style=COLOUR_BORDER, box=box.HEAVY_HEAD)

    # ----------------------------------------------------------------------- #
    #  Device table (left-top)
    # ----------------------------------------------------------------------- #

    def _render_device_table(self) -> Panel:
        table = Table(
            box=box.SIMPLE_HEAVY,
            show_header=True,
            header_style=COLOUR_HEADER,
            expand=True,
            border_style=COLOUR_BORDER,
            row_styles=["", "dim"],
            show_edge=True,
            padding=(0, 1),
        )

        table.add_column("#", width=3, no_wrap=True)
        table.add_column("IP Address", width=15, no_wrap=True)
        table.add_column("MAC Address", width=17, no_wrap=True)
        table.add_column("Hostname", min_width=14, max_width=22, no_wrap=True)
        table.add_column("Vendor", min_width=12, max_width=20, no_wrap=True)
        table.add_column("Type / OS", min_width=16, max_width=24, no_wrap=True)
        table.add_column("Last Seen", width=10, no_wrap=True)

        devices = self.scanner.get_devices() if self.scanner else []
        devices.sort(key=lambda d: [int(p) for p in d.ip.split(".")])

        for i, dev in enumerate(devices, start=1):
            row_style = COLOUR_NEW_DEVICE if dev.is_new else COLOUR_OLD_DEVICE
            new_badge = Text("★ ", style="bold green") if dev.is_new else Text("  ")

            ip_text = Text(dev.ip, style=COLOUR_IP)
            mac_text = Text(dev.mac, style=COLOUR_MAC)

            hostname = _truncate(dev.hostname, 22)
            hostname_text = Text(hostname, style=COLOUR_HOSTNAME)

            vendor = _truncate(dev.vendor or "Unknown", 20)
            vendor_text = Text(vendor, style=COLOUR_VENDOR)

            os_text = Text(_truncate(dev.os_guess or "Unknown", 24), style=COLOUR_OS)
            since_text = Text(_since(dev.last_seen), style=COLOUR_TIMESTAMP)

            num_text = Text()
            num_text.append_text(new_badge)
            num_text.append(str(i), style=row_style)

            table.add_row(
                num_text,
                ip_text,
                mac_text,
                hostname_text,
                vendor_text,
                os_text,
                since_text,
            )

        count = len(devices)
        title = Text()
        title.append("📡 Connected Devices", style=COLOUR_TITLE)
        title.append(f"  [{count}]", style="bright_yellow")

        return Panel(
            table,
            title=title,
            border_style=COLOUR_BORDER,
            box=box.ROUNDED,
            padding=(0, 1),
        )

    # ----------------------------------------------------------------------- #
    #  Statistics panel (left-bottom)
    # ----------------------------------------------------------------------- #

    def _render_stats(self) -> Panel:
        dns_stats = self.dns_sniffer.get_stats() if self.dns_sniffer else {}
        http_stats = self.http_sniffer.get_stats() if self.http_sniffer else {}

        device_count = self.scanner.get_device_count() if self.scanner else 0

        def stat(label: str, value) -> Text:
            t = Text()
            t.append(f"  {label}: ", style="grey70")
            t.append(str(value), style=COLOUR_STAT_VAL)
            return t

        grid = Table.grid(expand=True, padding=(0, 2))
        grid.add_column(ratio=1)
        grid.add_column(ratio=1)
        grid.add_column(ratio=1)

        grid.add_row(
            stat("Devices", device_count),
            stat("DNS Queries", dns_stats.get("total_queries", 0)),
            stat("HTTP Requests", http_stats.get("total_requests", 0)),
        )
        grid.add_row(
            stat("DNS Active IPs", dns_stats.get("active_devices", 0)),
            stat("Unique Domains", dns_stats.get("unique_domains", 0)),
            stat("Unique Hosts", http_stats.get("unique_hosts", 0)),
        )

        # DNS sniffer status indicator
        dns_status_style = (
            "bright_green"
            if (self.dns_sniffer and self.dns_sniffer.is_running)
            else "bright_red"
        )
        http_status_style = (
            "bright_green"
            if (self.http_sniffer and self.http_sniffer.is_running)
            else "bright_red"
        )
        dns_status_char = (
            "●" if (self.dns_sniffer and self.dns_sniffer.is_running) else "○"
        )
        http_status_char = (
            "●" if (self.http_sniffer and self.http_sniffer.is_running) else "○"
        )

        status_row = Text()
        status_row.append(f"  DNS sniffer ", style="grey70")
        status_row.append(dns_status_char, style=dns_status_style)
        status_row.append("    HTTP sniffer ", style="grey70")
        status_row.append(http_status_char, style=http_status_style)
        status_row.append("    ARP monitor ", style="grey70")
        arp_active = bool(
            self.scanner
            and self.scanner._monitor_thread
            and self.scanner._monitor_thread.is_alive()
        )
        status_row.append(
            "●" if arp_active else "○",
            style="bright_green" if arp_active else "bright_red",
        )

        grid.add_row(status_row, Text(""), Text(""))

        return Panel(
            grid,
            title=Text("📊 Statistics", style=COLOUR_TITLE),
            border_style=COLOUR_BORDER,
            box=box.ROUNDED,
            padding=(0, 1),
        )

    # ----------------------------------------------------------------------- #
    #  DNS feed (right-top)
    # ----------------------------------------------------------------------- #

    def _render_dns_feed(self) -> Panel:
        table = Table(
            box=box.SIMPLE,
            show_header=True,
            header_style=COLOUR_HEADER,
            expand=True,
            border_style=COLOUR_BORDER,
            show_edge=False,
            padding=(0, 1),
        )

        table.add_column("Time", width=8, no_wrap=True)
        table.add_column("Source", width=15, no_wrap=True)
        table.add_column("Type", width=6, no_wrap=True)
        table.add_column("Domain", min_width=28, no_wrap=True)
        table.add_column("Answer", min_width=16, no_wrap=True)

        queries = (
            self.dns_sniffer.get_history(self.DNS_FEED_ROWS) if self.dns_sniffer else []
        )

        for q in queries:
            ts_text = Text(f"{q.timestamp:%H:%M:%S}", style=COLOUR_TIMESTAMP)
            src_text = Text(q.src_ip, style=COLOUR_IP)
            type_style = COLOUR_DNS_QUERY if q.direction == "query" else COLOUR_DNS_RESP
            type_text = Text(q.query_type, style=type_style)

            domain_text = Text()
            domain_text.append(
                _truncate(q.domain, 45),
                style=COLOUR_DNS_QUERY if q.direction == "query" else "grey70",
            )

            answers_str = ", ".join(q.answers[:3])
            if len(q.answers) > 3:
                answers_str += f" +{len(q.answers) - 3}"
            answer_text = Text(_truncate(answers_str, 30), style="grey62")

            table.add_row(ts_text, src_text, type_text, domain_text, answer_text)

        if not queries:
            placeholder = Align.center(
                Text("Waiting for DNS traffic…", style="grey50 italic"),
                vertical="middle",
            )
            return Panel(
                placeholder,
                title=Text("🔍 DNS Query Feed", style=COLOUR_TITLE),
                border_style=COLOUR_BORDER,
                box=box.ROUNDED,
            )

        return Panel(
            table,
            title=Text("🔍 DNS Query Feed  (real-time)", style=COLOUR_TITLE),
            border_style=COLOUR_BORDER,
            box=box.ROUNDED,
            padding=(0, 1),
        )

    # ----------------------------------------------------------------------- #
    #  HTTP feed (right-bottom)
    # ----------------------------------------------------------------------- #

    def _render_http_feed(self) -> Panel:
        table = Table(
            box=box.SIMPLE,
            show_header=True,
            header_style=COLOUR_HEADER,
            expand=True,
            border_style=COLOUR_BORDER,
            show_edge=False,
            padding=(0, 1),
        )

        table.add_column("Time", width=8, no_wrap=True)
        table.add_column("Source", width=15, no_wrap=True)
        table.add_column("Method", width=7, no_wrap=True)
        table.add_column("Host", width=24, no_wrap=True)
        table.add_column("Path", min_width=20, no_wrap=True)

        requests = (
            self.http_sniffer.get_request_history(self.HTTP_FEED_ROWS)
            if self.http_sniffer
            else []
        )

        for r in requests:
            ts_text = Text(f"{r.timestamp:%H:%M:%S}", style=COLOUR_TIMESTAMP)
            src_text = Text(r.src_ip, style=COLOUR_IP)
            method_text = Text(r.method, style=_method_colour(r.method))
            host_text = Text(_truncate(r.host, 24), style=COLOUR_VENDOR)
            path_text = Text(_truncate(r.path, 40), style="grey70")

            table.add_row(ts_text, src_text, method_text, host_text, path_text)

        if not requests:
            placeholder = Align.center(
                Text("Waiting for HTTP traffic on port 80…", style="grey50 italic"),
                vertical="middle",
            )
            return Panel(
                placeholder,
                title=Text("🌐 HTTP Request Feed", style=COLOUR_TITLE),
                border_style=COLOUR_BORDER,
                box=box.ROUNDED,
            )

        return Panel(
            table,
            title=Text("🌐 HTTP Request Feed  (plain-text only)", style=COLOUR_TITLE),
            border_style=COLOUR_BORDER,
            box=box.ROUNDED,
            padding=(0, 1),
        )

    # ----------------------------------------------------------------------- #
    #  Footer
    # ----------------------------------------------------------------------- #

    def _render_footer(self) -> Panel:
        keys = Text()
        keys.append("  Ctrl+C", style="bold bright_white")
        keys.append(" quit  ", style="grey58")
        keys.append("  Note: ", style="grey50")
        keys.append(
            "HTTPS traffic is encrypted and cannot be decoded. "
            "DNS queries reveal domain names only, not full URLs.",
            style="grey42 italic",
        )

        return Panel(keys, style=COLOUR_BORDER, box=box.HEAVY_HEAD)

    # ----------------------------------------------------------------------- #
    #  Callbacks from scanner / sniffers
    # ----------------------------------------------------------------------- #

    def _on_new_device(self, device):
        self._notifications.add(
            f"New device joined: {device.ip}  ({device.mac})",
            style=COLOUR_NEW_DEVICE,
        )
        # Kick off async enrichment (vendor + OS detection)
        if hasattr(device, "__class__"):
            try:
                from scanner.device_info import DeviceInfo

                di = DeviceInfo(use_nmap=False)
                di.enrich_async(device)
            except Exception:
                pass

    def _on_dns_query(self, query):
        # Optionally hook further logic (e.g. blocklist checks) here
        pass

    def _on_http_request(self, request):
        # Optionally hook further logic here
        pass

    # ----------------------------------------------------------------------- #
    #  Initial scan worker
    # ----------------------------------------------------------------------- #

    def _initial_scan_worker(self):
        """Run the blocking ARP sweep in a background thread."""
        time.sleep(0.5)  # Let the UI render first
        if self.scanner:
            try:
                devices = self.scanner.scan()
                self._notifications.add(
                    f"Initial ARP scan complete — {len(devices)} device(s) found",
                    style="bright_cyan",
                )
                # Enrich all discovered devices asynchronously
                try:
                    from scanner.device_info import DeviceInfo

                    di = DeviceInfo(use_nmap=False)
                    for dev in devices:
                        di.enrich_async(dev)
                except Exception:
                    pass
            except Exception as exc:
                self._notifications.add(f"ARP scan error: {exc}", style=COLOUR_ALERT)

    # ----------------------------------------------------------------------- #
    #  Banner (shown before Live takes over)
    # ----------------------------------------------------------------------- #

    def _print_banner(self):
        self._console.print()
        self._console.print(
            Align.center(
                Text("🛜  WiFi Network Monitor", style="bold bright_cyan"),
            )
        )
        self._console.print(
            Align.center(
                Text(
                    "Scanning your home network — requires root / sudo",
                    style="grey58 italic",
                )
            )
        )
        self._console.print()

    # ----------------------------------------------------------------------- #
    #  Shutdown
    # ----------------------------------------------------------------------- #

    def _shutdown(self):
        if self.dns_sniffer:
            self.dns_sniffer.stop()
        if self.http_sniffer:
            self.http_sniffer.stop()
        if self.scanner:
            self.scanner.stop_monitor()

        self._console.print()
        self._console.print(
            "  [bold bright_cyan]WiFi Monitor stopped.[/bold bright_cyan]  "
            "[grey58]All background workers shut down cleanly.[/grey58]"
        )
