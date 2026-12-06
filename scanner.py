"""Network discovery, ping, TCP port scanning, OUI lookup, and device classification."""

from __future__ import annotations

import csv
import errno
import ipaddress
import logging
import os
import re
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterator

from netinfo import (
    NetInfo,
    detect_network,
    normalize_mac,
    subprocess_kwargs,
    validate_cidr,
    validate_private_ip,
)

logger = logging.getLogger("netmap95.scanner")

COMMON_PORTS: tuple[int, ...] = (21, 22, 23, 53, 80, 139, 443, 445, 3389, 8080, 9100)
HINT_PORTS: tuple[int, ...] = (22, 23, 53, 80, 445, 3389, 8080, 9100)

PING_WORKERS = 128
PING_TIMEOUT_MS = 700
PORT_SCAN_WORKERS = 32
PORT_SCAN_TIMEOUT_SEC = 0.6
RDNS_TIMEOUT_SEC = 0.5

TIME_LT_RE = re.compile(r"time\s*<\s*1\s*ms", re.IGNORECASE)
TIME_VAL_RE = re.compile(r"time[=:]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", re.IGNORECASE)
TTL_RE = re.compile(r"\bttl\s*=\s*\d+", re.IGNORECASE)

_CONN_REFUSED_ERRNOS = {
    errno.ECONNREFUSED,
    111,    # Linux ECONNREFUSED
    10061,  # Windows WSAECONNREFUSED
}
_TIMEOUT_ERRNOS = {
    errno.ETIMEDOUT,
    errno.EAGAIN,
    errno.EWOULDBLOCK,
    errno.EHOSTUNREACH,
    errno.ENETUNREACH,
    110,    # Linux ETIMEDOUT
    113,    # Linux EHOSTUNREACH
    10035,  # Windows WSAEWOULDBLOCK
    10051,  # Windows WSAENETUNREACH
    10060,  # Windows WSAETIMEDOUT
    10065,  # Windows WSAEHOSTUNREACH
}


def resource_path(relative_path: str) -> Path:
    """Resolve a bundled resource path in both source and PyInstaller frozen builds."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / relative_path


def is_admin() -> bool:
    """Return True if the current process has Administrator (Windows) or root (Linux) rights."""
    if sys.platform == "win32":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _local_is_laptop() -> bool:
    """Best-effort check whether the host machine has a battery (laptop vs desktop)."""
    if sys.platform == "win32":
        try:
            import ctypes

            class SYSTEM_POWER_STATUS(ctypes.Structure):
                _fields_ = [
                    ("ACLineStatus", ctypes.c_byte),
                    ("BatteryFlag", ctypes.c_byte),
                    ("BatteryLifePercent", ctypes.c_byte),
                    ("SystemStatusFlag", ctypes.c_byte),
                    ("BatteryLifeTime", ctypes.c_ulong),
                    ("BatteryFullLifeTime", ctypes.c_ulong),
                ]

            status = SYSTEM_POWER_STATUS()
            if ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status)):
                # BatteryFlag 128 = no system battery, 255 = unknown
                return status.BatteryFlag not in (128, 255)
        except Exception:
            return False
    elif sys.platform.startswith("linux"):
        ps_dir = Path("/sys/class/power_supply")
        if ps_dir.is_dir():
            return any(p.name.startswith("BAT") for p in ps_dir.iterdir())
    return False


@lru_cache(maxsize=1)
def _load_oui_table() -> dict[str, str]:
    """Load MAC OUI prefix -> vendor mapping from assets/oui.csv."""
    table: dict[str, str] = {}
    oui_file = resource_path("assets/oui.csv")
    if not oui_file.is_file():
        logger.warning("OUI database not found at %s", oui_file)
        return table
    try:
        with oui_file.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.reader(fh)
            for row in reader:
                if len(row) < 2:
                    continue
                prefix = row[0].strip().upper()
                if prefix == "PREFIX" or len(prefix) != 6:
                    continue
                table[prefix] = row[1].strip()
    except OSError as exc:
        logger.warning("Failed to read OUI file %s: %s", oui_file, exc)
    logger.info("Loaded %d OUI vendor prefixes", len(table))
    return table


def lookup_vendor(mac: str | None) -> str:
    """Look up the hardware vendor name from a MAC address prefix."""
    norm = normalize_mac(mac)
    if not norm:
        return ""
    prefix = norm.replace(":", "")[:6]
    return _load_oui_table().get(prefix, "")


def ping_host(ip: str, timeout_ms: int = PING_TIMEOUT_MS) -> int | None:
    """Ping a single IPv4 host using the OS ping utility; return RTT in ms or None."""
    if sys.platform == "win32":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
        sub_timeout = max(1.2, timeout_ms / 1000.0 + 0.8)
    else:
        wait_sec = max(1, round(timeout_ms / 1000.0))
        cmd = ["ping", "-c", "1", "-W", str(wait_sec), ip]
        sub_timeout = max(0.85, timeout_ms / 1000.0 + 0.25)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=sub_timeout,
            check=False,
            **subprocess_kwargs(),
        )
    except (OSError, subprocess.SubprocessError):
        return None

    out = proc.stdout or ""
    low = out.lower()
    if proc.returncode != 0 or "unreachable" in low or "expired" in low:
        return None
    if not TTL_RE.search(out) and not TIME_VAL_RE.search(out) and not TIME_LT_RE.search(out):
        return None

    if TIME_LT_RE.search(out):
        return 1
    match = TIME_VAL_RE.search(out)
    if match:
        return max(1, round(float(match.group(1))))
    return 1


def ping_sequence(ip: str, count: int = 4) -> list[int | None]:
    """Send *count* ICMP pings sequentially to a validated private IPv4 address."""
    addr = validate_private_ip(ip)
    safe_count = max(1, min(int(count), 10))
    return [ping_host(str(addr), timeout_ms=1000) for _ in range(safe_count)]


def _is_unicast_mac(mac: str) -> bool:
    """Return True if *mac* (normalized AA:BB:CC:DD:EE:FF) is a valid non-zero unicast MAC."""
    if not mac or mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
        return False
    try:
        first_octet = int(mac[:2], 16)
    except ValueError:
        return False
    # Bit 0 of first octet is the multicast/broadcast bit
    return (first_octet & 1) == 0


def read_arp_table(network: ipaddress.IPv4Network) -> dict[str, str]:
    """Read the OS ARP/neighbor table and return {ip: mac} for hosts inside *network*."""
    entries: dict[str, str] = {}
    bcast = str(network.broadcast_address)
    net_addr = str(network.network_address)

    if sys.platform == "win32":
        cmd = ["arp", "-a"]
    else:
        cmd = ["ip", "neigh", "show"]

    out = ""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3.0,
            check=False,
            **subprocess_kwargs(),
        )
        out = proc.stdout or ""
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("ARP command %s failed: %s", cmd, exc)

    if not out and sys.platform.startswith("linux"):
        proc_arp = Path("/proc/net/arp")
        if proc_arp.is_file():
            out = proc_arp.read_text(encoding="utf-8", errors="replace")

    ip_mac_re = re.compile(
        r"(\d{1,3}(?:\.\d{1,3}){3}).*?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})"
    )
    for line in out.splitlines():
        low = line.lower()
        if "incomplete" in low or "failed" in low:
            continue
        m = ip_mac_re.search(line)
        if not m:
            continue
        ip_s, raw_mac = m.group(1), m.group(2)
        if ip_s in (bcast, net_addr):
            continue
        try:
            addr = ipaddress.IPv4Address(ip_s)
        except ValueError:
            continue
        if addr not in network:
            continue
        mac = normalize_mac(raw_mac)
        if _is_unicast_mac(mac):
            entries[ip_s] = mac

    return entries


def _try_scapy_arp_scan(network: ipaddress.IPv4Network) -> dict[str, str]:
    """Use scapy L2 ARP scan if scapy is installed and process has admin/root rights."""
    if not is_admin():
        return {}
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore
    except ImportError:
        return {}

    found: dict[str, str] = {}
    try:
        ans, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network)),
            timeout=1.2,
            verbose=False,
        )
        for _, recv in ans:
            ip_s = str(recv.psrc)
            mac = normalize_mac(str(recv.hwsrc))
            if _is_unicast_mac(mac):
                found[ip_s] = mac
        logger.info("Scapy ARP scan discovered %d hosts", len(found))
    except Exception as exc:
        logger.debug("Scapy ARP scan skipped/failed: %s", exc)
    return found


def resolve_hostname(ip: str, timeout: float = RDNS_TIMEOUT_SEC) -> str:
    """Resolve reverse DNS hostname with a short bounded timeout; fall back to *ip*."""
    result: list[str] = []

    def _lookup() -> None:
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            if host:
                result.append(host.rstrip("."))
        except OSError:
            pass

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout=timeout)
    return result[0] if result else ip


def _probe_single_port(ip: str, port: int, timeout: float = PORT_SCAN_TIMEOUT_SEC) -> dict[str, Any]:
    """Perform a TCP connect probe on *ip*:*port* and classify open/closed/filtered."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    t0 = time.perf_counter()
    state = "filtered"
    try:
        err = sock.connect_ex((ip, port))
        if err == 0:
            state = "open"
        elif err in _CONN_REFUSED_ERRNOS:
            state = "closed"
        elif err in _TIMEOUT_ERRNOS:
            state = "filtered"
        else:
            state = "filtered"
    except (socket.timeout, TimeoutError):
        state = "filtered"
    except OSError as exc:
        if exc.errno in _CONN_REFUSED_ERRNOS:
            state = "closed"
        else:
            state = "filtered"
    finally:
        sock.close()

    ms = max(1, round((time.perf_counter() - t0) * 1000))
    return {"port": port, "state": state, "ms": ms}


def scan_ports(ip: str, ports: list[int] | None = None) -> list[dict[str, Any]]:
    """Run a concurrent TCP connect scan (0.6s timeout, max 32 threads) on *ip*."""
    addr = validate_private_ip(ip)
    target_ip = str(addr)

    if ports is None:
        port_list = list(COMMON_PORTS)
    else:
        port_list = []
        seen: set[int] = set()
        for raw_p in ports[:64]:
            p = int(raw_p)
            if not 1 <= p <= 65535:
                raise ValueError(f"Invalid TCP port number: {p}")
            if p not in seen:
                seen.add(p)
                port_list.append(p)

    if not port_list:
        return []

    workers = min(PORT_SCAN_WORKERS, len(port_list))
    results_map: dict[int, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(_probe_single_port, target_ip, port, PORT_SCAN_TIMEOUT_SEC): port
            for port in port_list
        }
        for fut in as_completed(futures):
            res = fut.result()
            results_map[res["port"]] = res

    return [results_map[p] for p in port_list]


def _quick_open_ports(ip: str) -> set[int]:
    """Probe a small set of signature ports with a tight 0.2s timeout to aid classification."""
    open_set: set[int] = set()
    with ThreadPoolExecutor(max_workers=len(HINT_PORTS)) as pool:
        futs = {pool.submit(_probe_single_port, ip, p, 0.2): p for p in HINT_PORTS}
        for fut in as_completed(futs):
            res = fut.result()
            if res["state"] == "open":
                open_set.add(res["port"])
    return open_set


def guess_device_type(
    ip: str,
    gateway_ip: str | None,
    vendor: str,
    hostname: str,
    open_ports: set[int] | list[int] | None = None,
    me: bool = False,
) -> str:
    """Infer device icon type: router, desktop, laptop, phone, tv, printer, or iot."""
    if gateway_ip and ip == gateway_ip:
        return "router"

    ports = set(open_ports or ())
    host_l = (hostname or "").lower()
    vend_l = (vendor or "").lower()
    combined = f"{host_l} {vend_l}"

    if 9100 in ports or any(k in combined for k in ("printer", "laserjet", "deskjet", "officejet", "brother", "epson", "canon", "xerox", "lexmark", "ricoh", "kyocera")):
        return "printer"

    if any(k in host_l for k in ("router", "gateway", "openwrt", "dd-wrt", "pfsense", "opnsense", "fritz", "ubnt", "unifi", "eero", "orbi", "deco")):
        return "router"

    if 53 in ports and any(k in vend_l for k in ("tp-link", "netgear", "asus", "d-link", "linksys", "ubiquiti", "mikrotik", "cisco", "zyxel", "tenda", "arris", "sagemcom", "technicolor")):
        return "router"

    if any(k in combined for k in ("bravia", "smarttv", "smart-tv", "webos", "tizen", "roku", "firetv", "fire-tv", "appletv", "apple-tv", "chromecast", "shield", "vizio", "hisense", "tcl", "lg electronics")) or (
        ("tv" in host_l) and not ("virtual" in host_l)
    ):
        return "tv"

    if any(k in host_l for k in ("iphone", "ipad", "android", "galaxy", "pixel", "oneplus", "redmi", "poco", "phone", "mobile", "tab-")) or any(
        k in vend_l for k in ("oneplus", "oppo", "vivo", "realme", "motorola", "xiaomi")
    ):
        return "phone"

    if any(k in combined for k in ("espressif", "esp32", "esp8266", "tasmota", "shelly", "tuya", "raspberry", "arduino", "sonos", "alexa", "echo", "nest", "ring", "wyze", "wiz", "hue", "camera", "cam-", "sensor", "plug", "bulb", "switch", "iot", "homeassistant")):
        return "iot"

    if 23 in ports and 445 not in ports and 3389 not in ports:
        return "iot"

    if any(k in host_l for k in ("laptop", "macbook", "notebook", "thinkpad", "ideapad", "zenbook", "xps", "surface", "chromebook")):
        return "laptop"

    if any(k in host_l for k in ("desktop", "workstation", "imac", "-pc", "pc-", "tower", "server", "nas", "synology", "qnap", "proxmox")):
        return "desktop"

    if me:
        return "laptop" if _local_is_laptop() else "desktop"

    if 3389 in ports or 445 in ports or 139 in ports:
        return "desktop"

    if 22 in ports:
        return "laptop"

    if "apple" in vend_l:
        return "phone" if not ports else "laptop"

    if "samsung" in vend_l:
        return "tv" if (8080 in ports or 8001 in ports) else "phone"

    if any(k in vend_l for k in ("dell", "lenovo", "hp", "hewlett", "asus", "acer", "msi", "intel", "micro-star", "gigabyte", "microsoft")):
        return "laptop"

    if any(k in vend_l for k in ("vmware", "virtualbox", "qemu", "pcs systemtechnik", "proxmox")):
        return "desktop"

    return "iot"


def _build_device_record(
    ip: str,
    rtt: int | None,
    up: bool,
    mac: str,
    net_info: NetInfo,
    probe_hints: bool = True,
) -> dict[str, Any]:
    """Enrich a discovered IP with rDNS hostname, OUI vendor, and icon type."""
    me = ip == net_info.local_ip
    if me and not mac and net_info.local_mac:
        mac = net_info.local_mac

    host = resolve_hostname(ip)
    if me and host == ip:
        host = socket.gethostname() or ip

    vendor = lookup_vendor(mac)
    open_ports: set[int] = set()
    if up and probe_hints:
        open_ports = _quick_open_ports(ip)

    dev_type = guess_device_type(
        ip=ip,
        gateway_ip=net_info.gateway_ip,
        vendor=vendor,
        hostname=host,
        open_ports=open_ports,
        me=me,
    )

    return {
        "ip": ip,
        "host": host,
        "mac": mac,
        "vendor": vendor,
        "type": dev_type,
        "up": up,
        "me": me,
        "rtt": rtt,
    }


def scan_network(
    cidr_str: str,
    net_info: NetInfo | None = None,
    cancel_event: threading.Event | None = None,
) -> Iterator[dict[str, Any]]:
    """Scan a validated private LAN subnet and yield device dicts as discovered.

    Combines concurrent ICMP ping sweep (128 workers, 700 ms timeout), optional
    Scapy ARP discovery when available with admin rights, and OS ARP table lookup.
    """
    network = validate_cidr(cidr_str)
    info = net_info or detect_network()
    cancel = cancel_event or threading.Event()

    hosts = [str(h) for h in network.hosts()]
    logger.info("Starting scan of %s (%d hosts)", network, len(hosts))

    # Optional fast Layer-2 ARP scan if scapy + elevated privileges are present
    scapy_arp = _try_scapy_arp_scan(network) if not cancel.is_set() else {}

    # Phase 1: Concurrent ping sweep across the subnet
    ping_rtts: dict[str, int | None] = {}
    emitted: set[str] = set()

    def _ping_task(target_ip: str) -> tuple[str, int | None]:
        if cancel.is_set():
            return target_ip, None
        return target_ip, ping_host(target_ip, PING_TIMEOUT_MS)

    pool = ThreadPoolExecutor(max_workers=min(PING_WORKERS, max(1, len(hosts))))
    futures = [pool.submit(_ping_task, h) for h in hosts]
    try:
        for fut in as_completed(futures):
            if cancel.is_set():
                break
            ip, rtt = fut.result()
            if rtt is not None:
                ping_rtts[ip] = rtt
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    if cancel.is_set():
        logger.info("Scan of %s cancelled during ping sweep", network)
        return

    # Phase 2: Read OS ARP table (captures ping-blocking devices too)
    arp_map = read_arp_table(network)
    for ip, mac in scapy_arp.items():
        arp_map.setdefault(ip, mac)

    # Ensure local PC is included if its IP falls inside the target subnet
    try:
        local_in_net = ipaddress.IPv4Address(info.local_ip) in network
    except ValueError:
        local_in_net = False

    if local_in_net and info.local_ip not in ping_rtts:
        ping_rtts[info.local_ip] = 1

    # Merge discovered IPs: ping responders + ARP responders
    all_ips = set(ping_rtts.keys()) | set(arp_map.keys())
    if info.gateway_ip:
        try:
            if ipaddress.IPv4Address(info.gateway_ip) in network:
                if info.gateway_ip in all_ips or info.gateway_ip in arp_map:
                    all_ips.add(info.gateway_ip)
        except ValueError:
            pass

    ordered_ips = sorted(all_ips, key=lambda s: ipaddress.IPv4Address(s))
    if not ordered_ips:
        return

    # Enrich devices concurrently (rDNS + OUI + quick type hint) and stream immediately
    enrich_workers = min(32, len(ordered_ips))
    epool = ThreadPoolExecutor(max_workers=enrich_workers)
    efuts = {}
    for ip in ordered_ips:
        if cancel.is_set():
            break
        up = ip in ping_rtts
        rtt = ping_rtts.get(ip)
        mac = arp_map.get(ip, "")
        efuts[epool.submit(_build_device_record, ip, rtt, up, mac, info, True)] = ip

    try:
        for fut in as_completed(efuts):
            if cancel.is_set():
                break
            dev = fut.result()
            if dev["ip"] not in emitted:
                emitted.add(dev["ip"])
                yield dev
    finally:
        epool.shutdown(wait=False, cancel_futures=True)

    logger.info("Completed scan of %s: %d devices", network, len(emitted))
