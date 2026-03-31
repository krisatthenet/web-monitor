#!/usr/bin/env python3
"""
wifi-monitor  —  Home Network Monitor
======================================
Discover every device on your local network and watch their DNS queries
and plain-text HTTP requests in real time.

Requires root / sudo to capture raw packets.

Usage examples
--------------
    sudo python main.py
    sudo python main.py --interface en0
    sudo python main.py --interface eth0 --no-http
    sudo python main.py --interface en0 --no-nmap --scan-interval 60
    sudo python main.py --list-interfaces
"""

import argparse
import os
import socket
import sys
import textwrap
from typing import Optional

# ---------------------------------------------------------------------------
# Root privilege guard  (must run before importing Scapy to get a clean error)
# ---------------------------------------------------------------------------


def _check_root() -> None:
    if os.geteuid() != 0:
        print(
            "\n  [ERROR] This tool requires root privileges to capture raw packets.\n"
            "  Please re-run with sudo:\n\n"
            "      sudo python main.py\n",
            file=sys.stderr,
        )
        sys.exit(1)


# ---------------------------------------------------------------------------
# Interface helpers
# ---------------------------------------------------------------------------


def _list_interfaces() -> list[dict]:
    """
    Return a list of dicts describing each active network interface.
    Each dict has keys: name, ip, netmask, mac.
    """
    try:
        import netifaces
        import psutil

        results = []
        stats = psutil.net_if_stats()

        for iface in netifaces.interfaces():
            # Skip loopback and interfaces that are down
            if iface == "lo" or iface.startswith("lo"):
                continue
            if iface in stats and not stats[iface].isup:
                continue

            addrs = netifaces.ifaddresses(iface)
            ipv4_list = addrs.get(netifaces.AF_INET, [])
            link_list = addrs.get(netifaces.AF_LINK, [])

            if not ipv4_list:
                continue

            ipv4 = ipv4_list[0]
            link = link_list[0] if link_list else {}

            results.append(
                {
                    "name": iface,
                    "ip": ipv4.get("addr", "N/A"),
                    "netmask": ipv4.get("netmask", "N/A"),
                    "mac": link.get("addr", "N/A"),
                }
            )

        return results

    except ImportError:
        return []


def _print_interfaces() -> None:
    interfaces = _list_interfaces()
    if not interfaces:
        print("  No active interfaces found (is netifaces installed?)")
        return

    print("\n  Available network interfaces:\n")
    print(f"  {'Interface':<14} {'IP Address':<16} {'Netmask':<16} {'MAC Address'}")
    print("  " + "-" * 68)
    for iface in interfaces:
        print(
            f"  {iface['name']:<14} {iface['ip']:<16} "
            f"{iface['netmask']:<16} {iface['mac']}"
        )
    print()


def _detect_default_interface() -> Optional[str]:
    """Return the name of the default outbound-facing interface."""
    try:
        import netifaces

        gws = netifaces.gateways()
        default = gws.get("default", {})
        entry = default.get(netifaces.AF_INET) or default.get(netifaces.AF_INET6)
        if entry:
            return entry[1]
    except Exception:
        pass

    # Fallback: try connecting to an external address and read the local IP
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]

        import psutil

        for iface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.address == local_ip:
                    return iface
    except Exception:
        pass

    return None


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wifi-monitor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=textwrap.dedent(
            """\
            🛜  WiFi Network Monitor
            ────────────────────────────────────────────────────
            Monitors your HOME network — discovers connected
            devices and shows real-time DNS + HTTP activity.

            Must be run as root / sudo.
            ────────────────────────────────────────────────────
            """
        ),
        epilog=textwrap.dedent(
            """\
            Examples:
              sudo python main.py
              sudo python main.py --interface en0
              sudo python main.py --no-http --no-nmap
              sudo python main.py --list-interfaces
            """
        ),
    )

    parser.add_argument(
        "-i",
        "--interface",
        metavar="IFACE",
        default=None,
        help="Network interface to monitor (default: auto-detect)",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="Print available network interfaces and exit",
    )
    parser.add_argument(
        "--scan-interval",
        type=int,
        default=30,
        metavar="SECONDS",
        help="How often to re-run the full ARP sweep (default: 30s)",
    )
    parser.add_argument(
        "--arp-timeout",
        type=int,
        default=2,
        metavar="SECONDS",
        help="ARP reply timeout during each sweep (default: 2s)",
    )
    parser.add_argument(
        "--no-dns",
        action="store_true",
        help="Disable the DNS sniffer",
    )
    parser.add_argument(
        "--no-http",
        action="store_true",
        help="Disable the HTTP sniffer (port 80 traffic)",
    )
    parser.add_argument(
        "--no-nmap",
        action="store_true",
        help="Skip nmap OS fingerprinting (faster start-up, less detail)",
    )
    parser.add_argument(
        "--filter-noise",
        action="store_true",
        default=True,
        help="Filter out mDNS / LLMNR noise domains (default: on)",
    )
    parser.add_argument(
        "--no-filter-noise",
        dest="filter_noise",
        action="store_false",
        help="Show all DNS traffic including mDNS / LLMNR noise",
    )
    parser.add_argument(
        "--history",
        type=int,
        default=500,
        metavar="N",
        help="Number of DNS/HTTP events to keep in memory (default: 500)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="wifi-monitor 1.0.0",
    )

    return parser


# ---------------------------------------------------------------------------
# Dependency check
# ---------------------------------------------------------------------------

REQUIRED_PACKAGES = {
    "scapy": "scapy",
    "rich": "rich",
    "netifaces": "netifaces",
    "psutil": "psutil",
}

OPTIONAL_PACKAGES = {
    "nmap": "python-nmap",
    "manuf": "manuf",
}


def _check_dependencies() -> bool:
    """
    Verify that all required packages are importable.
    Prints a helpful install command for any that are missing.
    """
    missing_required = []
    missing_optional = []

    for module, pip_name in REQUIRED_PACKAGES.items():
        try:
            __import__(module)
        except ImportError:
            missing_required.append(pip_name)

    for module, pip_name in OPTIONAL_PACKAGES.items():
        try:
            __import__(module)
        except ImportError:
            missing_optional.append(pip_name)

    if missing_optional:
        print(
            f"\n  [WARN] Optional packages not found: {', '.join(missing_optional)}\n"
            f"  Install them for vendor lookup and OS fingerprinting:\n\n"
            f"      pip install {' '.join(missing_optional)}\n",
        )

    if missing_required:
        print(
            f"\n  [ERROR] Required packages not found: {', '.join(missing_required)}\n"
            f"  Install them with:\n\n"
            f"      pip install {' '.join(missing_required)}\n",
            file=sys.stderr,
        )
        return False

    return True


# ---------------------------------------------------------------------------
# Periodic re-scan worker
# ---------------------------------------------------------------------------


def _start_periodic_scan(scanner, interval_seconds: int) -> None:
    """Launch a daemon thread that re-runs the ARP sweep every N seconds."""
    import threading
    import time

    def _loop():
        time.sleep(interval_seconds)  # let the initial scan finish first
        while True:
            try:
                scanner.scan()
            except Exception:
                pass
            time.sleep(interval_seconds)

    t = threading.Thread(target=_loop, daemon=True, name="periodic-scan")
    t.start()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()

    # ── --list-interfaces doesn't need root ──────────────────────────────────
    if args.list_interfaces:
        _print_interfaces()
        sys.exit(0)

    # ── Root check ───────────────────────────────────────────────────────────
    _check_root()

    # ── Dependency check ─────────────────────────────────────────────────────
    if not _check_dependencies():
        sys.exit(1)

    # ── Resolve interface ────────────────────────────────────────────────────
    interface = args.interface or _detect_default_interface()

    if not interface:
        print(
            "\n  [ERROR] Could not auto-detect a network interface.\n"
            "  Please specify one with --interface, e.g.:\n\n"
            "      sudo python main.py --interface en0\n\n"
            "  Run with --list-interfaces to see all available interfaces.\n",
            file=sys.stderr,
        )
        sys.exit(1)

    # Validate the interface exists
    try:
        import netifaces

        if interface not in netifaces.interfaces():
            print(
                f"\n  [ERROR] Interface '{interface}' not found on this system.\n"
                f"  Run with --list-interfaces to see available interfaces.\n",
                file=sys.stderr,
            )
            sys.exit(1)
    except ImportError:
        pass  # netifaces already confirmed installed above, pass here is safe

    print(f"\n  Starting WiFi Monitor on interface: {interface}")
    print("  Press Ctrl+C to stop.\n")

    # ── Build components ─────────────────────────────────────────────────────
    from scanner.arp_scanner import ARPScanner
    from ui.dashboard import Dashboard

    scanner = ARPScanner(interface=interface, timeout=args.arp_timeout)

    dns_sniffer = None
    if not args.no_dns:
        from sniffer.dns_sniffer import DNSSniffer

        dns_sniffer = DNSSniffer(
            interface=interface,
            filter_noise=args.filter_noise,
            track_responses=True,
            history_size=args.history,
        )

    http_sniffer = None
    if not args.no_http:
        from sniffer.http_sniffer import HTTPSniffer

        http_sniffer = HTTPSniffer(
            interface=interface,
            track_responses=True,
            history_size=args.history,
        )

    # ── Wire up the dashboard ────────────────────────────────────────────────
    dashboard = Dashboard(
        scanner=scanner,
        dns_sniffer=dns_sniffer,
        http_sniffer=http_sniffer,
        interface=interface,
    )

    # ── Start periodic re-scan ───────────────────────────────────────────────
    _start_periodic_scan(scanner, interval_seconds=args.scan_interval)

    # ── Launch (blocks until Ctrl+C) ─────────────────────────────────────────
    dashboard.start()


if __name__ == "__main__":
    main()
