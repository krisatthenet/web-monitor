# 🛜 WiFi Network Monitor

A Python-based home network monitoring tool that discovers every device connected
to your local network and watches their DNS queries and plain-text HTTP requests
in real time — displayed in a beautiful live terminal dashboard.

> **For use on your own home network only.**
> Capturing traffic on networks you do not own or administer is illegal.

---

## Features

| Feature | Description |
|---|---|
| **Device Discovery** | ARP sweep + passive ARP sniffing to detect every device the moment it joins |
| **Vendor Lookup** | Identifies device manufacturer from MAC OUI (Apple, Samsung, TP-Link, etc.) |
| **Device Type Detection** | Heuristic classification: Router, Smart TV, Phone, IoT, NAS, etc. |
| **OS Fingerprinting** | Optional nmap `-O` scan to detect Windows / macOS / Linux / Android |
| **DNS Feed** | Real-time feed of every DNS query made by every device on your network |
| **HTTP Feed** | Captures plain-text HTTP requests on port 80 (method, host, path) |
| **Live Dashboard** | Full-screen Rich terminal UI that refreshes every second |
| **Periodic Re-scan** | Configurable ARP sweep interval to keep the device list fresh |

---

## Architecture

```
wifi-monitor/
├── main.py                  # Entry point, CLI argument parsing, component wiring
├── scanner/
│   ├── arp_scanner.py       # ARP sweep + passive ARP monitor (Scapy)
│   └── device_info.py       # MAC vendor lookup (manuf) + OS fingerprint (nmap)
├── sniffer/
│   ├── dns_sniffer.py       # UDP/53 DNS packet capture and parser (Scapy)
│   └── http_sniffer.py      # TCP/80 HTTP request/response parser (Scapy)
└── ui/
    └── dashboard.py         # Live Rich terminal dashboard
```

### Component overview

```
                        ┌─────────────────────────────────────────┐
                        │               main.py                   │
                        │  (CLI args → wires components together) │
                        └───────┬────────────┬────────────────────┘
                                │            │
              ┌─────────────────▼──┐   ┌─────▼──────────────────┐
              │   scanner/         │   │   sniffer/              │
              │  ARPScanner        │   │  DNSSniffer             │
              │  ├─ ARP sweep      │   │  HTTPSniffer            │
              │  ├─ ARP monitor    │   │  (Scapy packet capture) │
              │  └─ DeviceInfo     │   └─────────────────────────┘
              │    ├─ manuf OUI    │
              │    └─ nmap -O      │
              └─────────┬──────────┘
                        │  callbacks (on_new_device, on_query, on_request)
                        ▼
              ┌─────────────────────┐
              │   ui/Dashboard      │
              │  (Rich Live UI)     │
              │  ├─ Device table    │
              │  ├─ DNS feed        │
              │  ├─ HTTP feed       │
              │  └─ Stats panel     │
              └─────────────────────┘
```

---

## Requirements

### System requirements

| Requirement | Notes |
|---|---|
| **Python 3.11+** | Uses `X \| Y` type union syntax |
| **Root / sudo** | Required for raw packet capture |
| **nmap** *(optional)* | For OS fingerprinting — install via your package manager |

Install `nmap` on macOS:
```sh
brew install nmap
```

Install `nmap` on Linux:
```sh
sudo apt install nmap       # Debian / Ubuntu
sudo dnf install nmap       # Fedora / RHEL
```

### Python dependencies

| Package | Purpose | Required |
|---|---|---|
| `scapy` | ARP scanning, DNS + HTTP packet capture | ✅ Yes |
| `rich` | Terminal dashboard UI | ✅ Yes |
| `netifaces` | Network interface discovery | ✅ Yes |
| `psutil` | Interface stats and fallback detection | ✅ Yes |
| `python-nmap` | OS fingerprinting via nmap | ⚪ Optional |
| `manuf` | MAC OUI vendor lookup | ⚪ Optional |

---

## Installation

### 1. Clone / open the project

```sh
cd wifi-monitor
```

### 2. Create a virtual environment (recommended)

```sh
python -m venv .venv
source .venv/bin/activate       # macOS / Linux
# .venv\Scripts\activate        # Windows (not supported for raw capture)
```

### 3. Install dependencies

Using `pip`:
```sh
pip install scapy rich netifaces psutil python-nmap manuf
```

Or using `uv` (if your project uses it):
```sh
uv sync
```

---

## Usage

### Quick start (auto-detect interface)

```sh
sudo python main.py
```

### Specify a network interface

```sh
sudo python main.py --interface en0       # macOS Wi-Fi
sudo python main.py --interface eth0      # Linux Ethernet
sudo python main.py --interface wlan0     # Linux Wi-Fi
```

### List available interfaces first

```sh
python main.py --list-interfaces
```

Example output:
```
  Available network interfaces:

  Interface      IP Address       Netmask          MAC Address
  --------------------------------------------------------------------
  en0            192.168.1.42     255.255.255.0     a4:83:e7:xx:xx:xx
  en1            10.0.0.5         255.255.0.0       a4:83:e7:xx:xx:xx
```

### Disable HTTP sniffing (DNS + devices only)

```sh
sudo python main.py --no-http
```

### Disable DNS sniffing

```sh
sudo python main.py --no-dns
```

### Skip nmap OS fingerprinting (faster startup)

```sh
sudo python main.py --no-nmap
```

### Show all DNS traffic including mDNS noise

```sh
sudo python main.py --no-filter-noise
```

### Full options

```
usage: wifi-monitor [-h] [-i IFACE] [--list-interfaces] [--scan-interval SECONDS]
                    [--arp-timeout SECONDS] [--no-dns] [--no-http] [--no-nmap]
                    [--filter-noise] [--no-filter-noise] [--history N] [--version]

options:
  -h, --help                  Show this help message and exit
  -i, --interface IFACE       Network interface to monitor (default: auto-detect)
  --list-interfaces           Print available interfaces and exit
  --scan-interval SECONDS     ARP sweep interval in seconds (default: 30)
  --arp-timeout SECONDS       ARP reply timeout per sweep (default: 2)
  --no-dns                    Disable the DNS sniffer
  --no-http                   Disable the HTTP sniffer
  --no-nmap                   Skip nmap OS fingerprinting
  --filter-noise              Filter mDNS / LLMNR noise (default: on)
  --no-filter-noise           Show all DNS traffic including noise
  --history N                 Events to keep in memory (default: 500)
  --version                   Show version and exit
```

---

## Dashboard layout

```
┌──────────────────────────────────────────────────────────────────────────────┐
│  🛜  WiFi Network Monitor   │  Interface: en0  │  Uptime: 00:05:12           │
├──────────────────────────────┬───────────────────────────────────────────────┤
│  📡 Connected Devices  [8]   │  🔍 DNS Query Feed  (real-time)               │
│                              │                                               │
│  # │ IP          │ Vendor    │  Time     Source          Type  Domain        │
│  ─ ┼ ─────────── ┼ ───────── │  ──────── ─────────────── ───── ─────────────│
│  1 │ 192.168.1.1 │ TP-Link   │  14:22:01 192.168.1.55   A     google.com    │
│  2 │ 192.168.1.5 │ Apple     │  14:22:01 192.168.1.5    AAAA  icloud.com    │
│  ★ │ 192.168.1.9 │ Samsung   │  14:21:59 192.168.1.9    A     youtube.com   │
│  …                           │  …                                            │
├──────────────────────────────┼───────────────────────────────────────────────┤
│  📊 Statistics               │  🌐 HTTP Request Feed  (plain-text only)      │
│                              │                                               │
│  Devices:        8           │  Time     Source          Method  Host        │
│  DNS Queries:    312         │  ──────── ─────────────── ─────── ────────── │
│  HTTP Requests:  4           │  14:21:44 192.168.1.22   GET     example.com │
│  DNS Active IPs: 5           │  …                                            │
│  Unique Domains: 47          │                                               │
├──────────────────────────────┴───────────────────────────────────────────────┤
│  Ctrl+C  quit   Note: HTTPS is encrypted. DNS shows domain names only.       │
└──────────────────────────────────────────────────────────────────────────────┘
```

- **★** marks newly discovered devices
- **DNS Feed** shows every domain lookup in real time (green = query, grey = response)
- **HTTP Feed** shows plain-text HTTP requests only — HTTPS is encrypted and private
- **Statistics** shows live counters for all activity

---

## Important limitations

### HTTPS traffic

The vast majority of modern web traffic uses **HTTPS (TLS encryption)**. This tool
**cannot** decode HTTPS — you will only see the server's domain name via DNS, not
the full URL or page content. This is by design and is how HTTPS protects user privacy.

### DNS on modern networks

On a standard home WiFi network (WPA2), your WiFi card will only receive packets
addressed to your own machine or broadcast packets. To see DNS traffic from *other*
devices, this tool relies on:

1. **Broadcast DNS traffic** — visible to all devices on the same subnet
2. **Your own machine's traffic** — always visible
3. **Router/gateway DNS forwarding** — if your router forwards DNS to a device
   you control (e.g. Pi-hole), all DNS is visible

For full network-wide visibility without modifying your router, run this tool
**directly on the router** (e.g. an OpenWRT router or a Raspberry Pi acting as gateway).

### HTTP (port 80)

Plain-text HTTP on port 80 is increasingly rare (most sites redirect to HTTPS),
but IoT devices and some local services still use it. The HTTP sniffer captures
these requests with full method, host, and path detail.

---

## Privacy & legal notice

- **Only use this on networks you own or have explicit permission to monitor.**
- Monitoring other people's traffic without consent is illegal in most jurisdictions,
  including under the CFAA (USA), Computer Misuse Act (UK), and GDPR (EU).
- This tool is intended for **home network security, parental controls, and IoT auditing**.

---

## Troubleshooting

| Problem | Solution |
|---|---|
| `Permission denied` on packet capture | Run with `sudo python main.py` |
| No devices found | Check `--interface` matches your active network adapter |
| `ModuleNotFoundError: scapy` | Run `pip install scapy rich netifaces psutil` |
| DNS feed shows nothing | Check your router's DNS isn't using DoH/DoT exclusively |
| nmap errors | Install nmap: `brew install nmap` or `sudo apt install nmap` |
| Interface not found | Run `python main.py --list-interfaces` to see valid names |
| Scapy BPF filter error | Update scapy: `pip install --upgrade scapy` |

---

## License

MIT — use freely on your own network.