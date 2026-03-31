"""
ARP Scanner - Discovers all devices connected to the local network
by sending ARP requests and collecting responses.
"""

import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

import netifaces
import psutil
from scapy.all import ARP, Ether, sniff, srp
from scapy.layers.l2 import ARP as ARPLayer


@dataclass
class Device:
    ip: str
    mac: str
    hostname: str = "Unknown"
    vendor: str = "Unknown"
    os_guess: str = "Unknown"
    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)
    is_new: bool = True

    def update_seen(self):
        self.last_seen = datetime.now()
        self.is_new = False

    def __hash__(self):
        return hash(self.mac)

    def __eq__(self, other):
        return isinstance(other, Device) and self.mac == other.mac


class ARPScanner:
    """
    Scans the local network using ARP requests to identify all connected devices.
    Also passively monitors for new devices joining the network via ARP sniffing.
    """

    def __init__(self, interface: str = None, timeout: int = 2):
        self.interface = interface or self._get_default_interface()
        self.timeout = timeout
        self.devices: dict[str, Device] = {}  # mac -> Device
        self._lock = threading.Lock()
        self._monitor_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._on_new_device: Callable[[Device], None] | None = None
        self._on_device_update: Callable[[Device], None] | None = None

    # ------------------------------------------------------------------ #
    #  Public API
    # ------------------------------------------------------------------ #

    def on_new_device(self, callback: Callable[[Device], None]):
        """Register a callback fired when a brand-new device is found."""
        self._on_new_device = callback

    def on_device_update(self, callback: Callable[[Device], None]):
        """Register a callback fired when an existing device is seen again."""
        self._on_device_update = callback

    def scan(self) -> list[Device]:
        """
        Perform a full ARP sweep of the local subnet and return the
        list of discovered devices.
        """
        network = self._get_network_cidr()
        if not network:
            return []

        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
        answered, _ = srp(
            packet,
            iface=self.interface,
            timeout=self.timeout,
            verbose=False,
        )

        discovered: list[Device] = []
        for _, received in answered:
            device = self._process_arp_reply(received.psrc, received.hwsrc)
            discovered.append(device)

        return discovered

    def start_monitor(self):
        """
        Start a background thread that passively sniffs ARP packets to
        detect new devices joining the network in real time.
        """
        if self._monitor_thread and self._monitor_thread.is_alive():
            return

        self._stop_event.clear()
        self._monitor_thread = threading.Thread(
            target=self._arp_monitor_loop,
            daemon=True,
            name="arp-monitor",
        )
        self._monitor_thread.start()

    def stop_monitor(self):
        """Stop the background ARP monitor thread."""
        self._stop_event.set()
        if self._monitor_thread:
            self._monitor_thread.join(timeout=5)

    def get_devices(self) -> list[Device]:
        """Return a snapshot of all known devices."""
        with self._lock:
            return list(self.devices.values())

    def get_device_count(self) -> int:
        with self._lock:
            return len(self.devices)

    # ------------------------------------------------------------------ #
    #  Internal helpers
    # ------------------------------------------------------------------ #

    def _process_arp_reply(self, ip: str, mac: str) -> Device:
        """Create or update a Device entry from an ARP reply."""
        mac = mac.lower()
        hostname = self._resolve_hostname(ip)

        with self._lock:
            if mac in self.devices:
                device = self.devices[mac]
                device.ip = ip
                device.update_seen()
                if self._on_device_update:
                    self._on_device_update(device)
            else:
                device = Device(ip=ip, mac=mac, hostname=hostname)
                self.devices[mac] = device
                if self._on_new_device:
                    self._on_new_device(device)

        return device

    def _arp_monitor_loop(self):
        """Continuously sniff ARP packets on the interface."""
        sniff(
            iface=self.interface,
            filter="arp",
            prn=self._handle_arp_packet,
            store=False,
            stop_filter=lambda _: self._stop_event.is_set(),
        )

    def _handle_arp_packet(self, packet):
        """Callback for each captured ARP packet."""
        if packet.haslayer(ARPLayer):
            arp = packet[ARPLayer]
            # op == 1 → who-has (request), op == 2 → is-at (reply)
            if arp.op in (1, 2):
                ip = arp.psrc
                mac = arp.hwsrc
                # Ignore broadcast / empty sources
                if ip and ip != "0.0.0.0" and mac and mac != "00:00:00:00:00:00":
                    self._process_arp_reply(ip, mac)

    @staticmethod
    def _resolve_hostname(ip: str) -> str:
        """Try a reverse DNS lookup; fall back to 'Unknown'."""
        try:
            return socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            return "Unknown"

    @staticmethod
    def _get_default_interface() -> str:
        """Return the name of the default network interface."""
        try:
            gws = netifaces.gateways()
            default = gws.get("default", {})
            iface = (
                default.get(netifaces.AF_INET, [None, None])[1]
                or default.get(netifaces.AF_INET6, [None, None])[1]
            )
            if iface:
                return iface
        except Exception:
            pass

        # Fallback: pick the first non-loopback interface with an IPv4 address
        for iface, addrs in psutil.net_if_addrs().items():
            if iface == "lo":
                continue
            for addr in addrs:
                if addr.family == socket.AF_INET:
                    return iface

        return "eth0"

    def _get_network_cidr(self) -> str | None:
        """
        Derive the CIDR subnet for the active interface, e.g. '192.168.1.0/24'.
        """
        try:
            addrs = netifaces.ifaddresses(self.interface)
            ipv4 = addrs.get(netifaces.AF_INET, [{}])[0]
            ip = ipv4.get("addr")
            netmask = ipv4.get("netmask")
            if ip and netmask:
                network = self._ip_netmask_to_cidr(ip, netmask)
                return network
        except Exception:
            pass
        return None

    @staticmethod
    def _ip_netmask_to_cidr(ip: str, netmask: str) -> str:
        """Convert an IP + netmask pair to CIDR notation."""
        ip_int = struct.unpack("!I", socket.inet_aton(ip))[0]
        mask_int = struct.unpack("!I", socket.inet_aton(netmask))[0]
        network_int = ip_int & mask_int
        prefix_len = bin(mask_int).count("1")
        network_ip = socket.inet_ntoa(struct.pack("!I", network_int))
        return f"{network_ip}/{prefix_len}"
