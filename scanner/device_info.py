"""
DeviceInfo - Enriches discovered devices with vendor (OUI) lookup
and OS fingerprinting powered by python-nmap.
"""

import re
import threading
from functools import lru_cache
from typing import Optional

try:
    import nmap

    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False

try:
    from manuf import manuf

    MANUF_AVAILABLE = True
except ImportError:
    MANUF_AVAILABLE = False


# ---------------------------------------------------------------------------
# Device type heuristics based on vendor name / hostname keywords
# ---------------------------------------------------------------------------
DEVICE_TYPE_HINTS: dict[str, list[str]] = {
    "Router / Gateway": [
        "cisco",
        "netgear",
        "asus",
        "tp-link",
        "tplink",
        "linksys",
        "ubiquiti",
        "mikrotik",
        "draytek",
        "zyxel",
        "huawei",
        "router",
        "gateway",
        "ap-",
        "access-point",
    ],
    "Smart TV / Streaming": [
        "samsung",
        "lg electronics",
        "sony",
        "vizio",
        "roku",
        "amazon",
        "firetv",
        "appletv",
        "chromecast",
        "nvidia shield",
        "smarttv",
        "bravia",
    ],
    "Apple Device": [
        "apple",
        "iphone",
        "ipad",
        "macbook",
        "imac",
        "airpods",
        "apple watch",
    ],
    "Android / Mobile": [
        "samsung electronics",
        "xiaomi",
        "oneplus",
        "motorola",
        "oppo",
        "realme",
        "android",
        "phone",
    ],
    "Windows PC": [
        "intel corporate",
        "dell",
        "hp",
        "hewlett",
        "lenovo",
        "acer",
        "asus tek",
        "microsoft",
        "desktop",
        "laptop",
        "workstation",
    ],
    "Linux / Raspberry Pi": [
        "raspberry pi",
        "raspberrypi",
        "pine64",
        "banana pi",
        "linux",
        "ubuntu",
        "debian",
    ],
    "Printer / Scanner": [
        "brother",
        "canon",
        "epson",
        "xerox",
        "lexmark",
        "ricoh",
        "printer",
        "scanner",
    ],
    "Smart Home / IoT": [
        "espressif",
        "tuya",
        "shelly",
        "philips",
        "belkin",
        "wemo",
        "nest",
        "ring",
        "sonos",
        "lifx",
        "ikea",
        "tasmota",
        "iot",
        "smart",
        "sensor",
        "bulb",
        "plug",
    ],
    "Network Storage (NAS)": [
        "synology",
        "qnap",
        "western digital",
        "wd my cloud",
        "seagate",
        "netgear readynas",
        "nas",
    ],
    "Games Console": [
        "sony interactive",
        "microsoft xbox",
        "nintendo",
        "playstation",
        "xbox",
        "switch",
    ],
    "IP Camera": [
        "hikvision",
        "dahua",
        "axis",
        "reolink",
        "amcrest",
        "foscam",
        "camera",
        "ipcam",
        "cam-",
    ],
    "VoIP / Phone": [
        "polycom",
        "yealink",
        "cisco spa",
        "grandstream",
        "snom",
        "voip",
        "sip",
    ],
}


class DeviceInfo:
    """
    Enriches a device entry with:
      - Human-readable vendor name from its MAC OUI (via manuf)
      - Guessed device type (router, phone, PC, IoT, …)
      - OS fingerprint via nmap -O (optional – requires root + nmap binary)
    """

    def __init__(self, use_nmap: bool = True):
        self.use_nmap = use_nmap and NMAP_AVAILABLE
        self._parser = manuf.MacParser() if MANUF_AVAILABLE else None
        self._nm = nmap.PortScanner() if self.use_nmap else None
        self._nmap_lock = threading.Lock()

    # ------------------------------------------------------------------ #
    #  Vendor lookup
    # ------------------------------------------------------------------ #

    def get_vendor(self, mac: str) -> str:
        """
        Return the vendor / manufacturer name for a given MAC address.
        Falls back to the raw OUI prefix if the vendor is unknown.
        """
        if self._parser is None:
            return self._oui_fallback(mac)

        try:
            result = self._parser.get_manuf(mac)
            if result:
                return result
            comment = self._parser.get_comment(mac)
            if comment:
                return comment
        except Exception:
            pass

        return self._oui_fallback(mac)

    # ------------------------------------------------------------------ #
    #  Device type detection
    # ------------------------------------------------------------------ #

    def get_device_type(self, vendor: str, hostname: str) -> str:
        """
        Guess the device category using vendor + hostname keyword matching.
        Returns 'Unknown' when no hint matches.
        """
        combined = f"{vendor} {hostname}".lower()

        for device_type, keywords in DEVICE_TYPE_HINTS.items():
            for kw in keywords:
                if kw.lower() in combined:
                    return device_type

        return "Unknown"

    # ------------------------------------------------------------------ #
    #  OS fingerprinting
    # ------------------------------------------------------------------ #

    def get_os(self, ip: str) -> str:
        """
        Run nmap OS detection (-O) against the given IP and return the
        best OS match string.  Requires root privileges and the nmap binary.
        Falls back gracefully when unavailable.
        """
        if not self.use_nmap or self._nm is None:
            return "Unknown (nmap unavailable)"

        try:
            with self._nmap_lock:
                self._nm.scan(ip, arguments="-O --osscan-guess -T4 --host-timeout 10s")

            if ip not in self._nm.all_hosts():
                return "Unknown"

            host = self._nm[ip]
            osmatch = host.get("osmatch", [])

            if osmatch:
                best = osmatch[0]
                name = best.get("name", "Unknown")
                accuracy = best.get("accuracy", "?")
                return f"{name} ({accuracy}% match)"

            osclass = host.get("osclass", [])
            if osclass:
                cls = osclass[0]
                osfamily = cls.get("osfamily", "")
                osgen = cls.get("osgen", "")
                vendor = cls.get("vendor", "")
                return " ".join(filter(None, [vendor, osfamily, osgen])) or "Unknown"

        except Exception:
            pass

        return "Unknown"

    # ------------------------------------------------------------------ #
    #  Convenience: enrich a Device object in-place
    # ------------------------------------------------------------------ #

    def enrich(self, device) -> None:
        """
        Populate vendor, device type, and (optionally) OS on a Device
        object returned by the ARP scanner.

        Designed to be called from a worker thread so it does not block
        the main scan loop.
        """
        device.vendor = self.get_vendor(device.mac)
        device.os_guess = self.get_device_type(device.vendor, device.hostname)

        if self.use_nmap:
            os_detail = self.get_os(device.ip)
            if os_detail and os_detail != "Unknown":
                device.os_guess = os_detail

    def enrich_async(self, device, callback=None) -> threading.Thread:
        """
        Enrich a device in a background thread and fire an optional
        callback(device) when done.
        """

        def _worker():
            self.enrich(device)
            if callback:
                callback(device)

        t = threading.Thread(target=_worker, daemon=True, name=f"enrich-{device.ip}")
        t.start()
        return t

    # ------------------------------------------------------------------ #
    #  Helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    @lru_cache(maxsize=512)
    def _oui_fallback(mac: str) -> str:
        """Return the OUI prefix (first 3 octets) as a last-resort label."""
        clean = re.sub(r"[^0-9a-fA-F]", "", mac)
        if len(clean) >= 6:
            oui = ":".join(clean[i : i + 2].upper() for i in range(0, 6, 2))
            return f"OUI:{oui}"
        return "Unknown"

    @staticmethod
    def format_mac(mac: str) -> str:
        """Normalize a MAC address to lowercase colon-separated format."""
        clean = re.sub(r"[^0-9a-fA-F]", "", mac)
        if len(clean) == 12:
            return ":".join(clean[i : i + 2].lower() for i in range(0, 12, 2))
        return mac.lower()
