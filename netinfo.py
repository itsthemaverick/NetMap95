"""Cross-platform network interface, subnet detection, and CIDR/IP validation."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger("netmap95.netinfo")

PRIVATE_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

VIRTUAL_IFACE_HINTS = (
    "vethernet",
    "hyper-v",
    "wsl",
    "virtualbox",
    "vmware",
    "vbox",
    "docker",
    "br-",
    "veth",
    "virbr",
    "tun",
    "tap",
    "wg",
    "tailscale",
    "zerotier",
    "loopback",
    "teredo",
    "wi-fi direct",
    "hosted network",
    "bluetooth",
)

IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b")


@dataclass(frozen=True)
class NetInfo:
    """Detected active local network configuration."""

    cidr: str
    local_ip: str
    gateway_ip: str | None = None
    interface: str | None = None
    local_mac: str | None = None


def subprocess_kwargs() -> dict[str, Any]:
    """Return platform-specific subprocess options (hides console window on Windows)."""
    if sys.platform == "win32":
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def normalize_mac(mac: str | None) -> str:
    """Normalize a MAC address to uppercase colon-separated format (AA:BB:CC:DD:EE:FF)."""
    if not mac:
        return ""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac).upper()
    if len(cleaned) != 12:
        return ""
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def is_private_rfc1918_network(network: ipaddress.IPv4Network) -> bool:
    """Return True if *network* lies strictly inside 10/8, 172.16/12, or 192.168/16."""
    return any(network.subnet_of(block) for block in PRIVATE_NETWORKS)


def is_private_rfc1918_ip(ip: ipaddress.IPv4Address) -> bool:
    """Return True if *ip* lies inside 10/8, 172.16/12, or 192.168/16."""
    return any(ip in block for block in PRIVATE_NETWORKS)


def validate_cidr(cidr_str: str) -> ipaddress.IPv4Network:
    """Validate and normalize a scan CIDR.

    Refuses non-private ranges and subnets larger than /22 (> 1024 addresses).
    """
    raw = (cidr_str or "").strip()
    if not raw:
        raise ValueError("Please enter a network CIDR such as 192.168.1.0/24.")
    try:
        network = ipaddress.IPv4Network(raw, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 CIDR '{raw}': {exc}") from exc

    if not is_private_rfc1918_network(network):
        raise ValueError(
            f"Refused '{network}': only private LAN ranges "
            "(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) are allowed."
        )
    if network.prefixlen < 22:
        raise ValueError(
            f"Refused '{network}': subnet is larger than /22 "
            f"({network.num_addresses} addresses). Use /22 or smaller."
        )
    return network


def validate_private_ip(ip_str: str) -> ipaddress.IPv4Address:
    """Validate that *ip_str* is a valid private RFC1918 IPv4 address."""
    raw = (ip_str or "").strip()
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 address '{raw}'.") from exc
    if not is_private_rfc1918_ip(addr):
        raise ValueError(
            f"Refused '{addr}': only private LAN IPv4 addresses are allowed."
        )
    return addr


def _is_virtual_interface(name: str) -> bool:
    low = name.lower()
    return any(hint in low for hint in VIRTUAL_IFACE_HINTS)


def _clamp_cidr(ip_str: str, prefixlen: int) -> str:
    """Build a normalized CIDR string, narrowing subnets larger than /22 to /24."""
    effective_prefix = prefixlen if 22 <= prefixlen <= 32 else 24
    net = ipaddress.IPv4Network(f"{ip_str}/{effective_prefix}", strict=False)
    return str(net)


def _run_cmd(cmd: list[str], timeout: float = 3.0) -> str:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            **subprocess_kwargs(),
        )
        return proc.stdout or ""
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("Command %s failed: %s", cmd, exc)
        return ""


def _detect_windows() -> NetInfo | None:
    """Detect active Wi-Fi/Ethernet adapter with a default gateway on Windows."""
    route_out = _run_cmd(["route", "print", "-4", "0.0.0.0"])
    default_routes: list[tuple[int, str, str]] = []
    for line in route_out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            gw, iface_ip, metric_s = parts[2], parts[3], parts[4]
            try:
                ipaddress.IPv4Address(gw)
                ipaddress.IPv4Address(iface_ip)
                metric = int(metric_s)
            except ValueError:
                continue
            default_routes.append((metric, iface_ip, gw))
    default_routes.sort(key=lambda item: item[0])

    ipconfig_out = _run_cmd(["ipconfig", "/all"])
    adapters: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    last_key: str | None = None

    for raw_line in ipconfig_out.splitlines():
        if not raw_line.strip():
            continue
        if not raw_line[0].isspace() and raw_line.rstrip().endswith(":"):
            current = {"name": raw_line.rstrip(": \r\n")}
            adapters.append(current)
            last_key = None
            continue
        if current is None:
            continue

        if ":" in raw_line:
            key, val = raw_line.split(":", 1)
            key_low = key.strip().lower()
            val = val.strip()
            last_key = key_low
            if "ipv4 address" in key_low:
                m = IPV4_RE.search(val)
                if m:
                    current["ip"] = m.group(1)
            elif "subnet mask" in key_low:
                m = IPV4_RE.search(val)
                if m:
                    current["mask"] = m.group(1)
            elif "default gateway" in key_low:
                m = IPV4_RE.search(val)
                if m:
                    current["gateway"] = m.group(1)
            elif "physical address" in key_low:
                m = MAC_RE.search(val)
                if m:
                    current["mac"] = normalize_mac(m.group(1))
        elif last_key and "default gateway" in last_key and "gateway" not in current:
            m = IPV4_RE.search(raw_line)
            if m:
                current["gateway"] = m.group(1)

    def score_adapter(ad: dict[str, str]) -> tuple[int, int, int]:
        name = ad.get("name", "")
        name_low = name.lower()
        virtual_pen = 1 if _is_virtual_interface(name) else 0
        # Prefer Wi-Fi or Ethernet
        kind_rank = 0 if ("wi-fi" in name_low or "wireless" in name_low or "ethernet" in name_low) else 1
        route_rank = 999
        for idx, (_, r_ip, _) in enumerate(default_routes):
            if ad.get("ip") == r_ip:
                route_rank = idx
                break
        return (virtual_pen, route_rank, kind_rank)

    candidates = [a for a in adapters if a.get("ip") and a.get("gateway")]
    if candidates:
        candidates.sort(key=score_adapter)
        best = candidates[0]
        ip_str = best["ip"]
        mask_str = best.get("mask", "255.255.255.0")
        try:
            prefixlen = ipaddress.IPv4Network(f"0.0.0.0/{mask_str}").prefixlen
        except ValueError:
            prefixlen = 24
        return NetInfo(
            cidr=_clamp_cidr(ip_str, prefixlen),
            local_ip=ip_str,
            gateway_ip=best.get("gateway"),
            interface=best.get("name"),
            local_mac=best.get("mac") or None,
        )

    if default_routes:
        _, iface_ip, gw = default_routes[0]
        return NetInfo(
            cidr=_clamp_cidr(iface_ip, 24),
            local_ip=iface_ip,
            gateway_ip=gw,
        )
    return None


def _detect_linux() -> NetInfo | None:
    """Detect active Wi-Fi/Ethernet interface with a default gateway on Linux."""
    route_out = _run_cmd(["ip", "-4", "route", "show", "default"])
    routes: list[tuple[int, int, str, str | None, str | None]] = []

    for line in route_out.splitlines():
        tokens = line.split()
        if not tokens or tokens[0] != "default":
            continue
        gw = tokens[tokens.index("via") + 1] if "via" in tokens and tokens.index("via") + 1 < len(tokens) else None
        dev = tokens[tokens.index("dev") + 1] if "dev" in tokens and tokens.index("dev") + 1 < len(tokens) else None
        src = tokens[tokens.index("src") + 1] if "src" in tokens and tokens.index("src") + 1 < len(tokens) else None
        metric = 100
        if "metric" in tokens and tokens.index("metric") + 1 < len(tokens):
            try:
                metric = int(tokens[tokens.index("metric") + 1])
            except ValueError:
                pass
        if not dev:
            continue
        virtual_pen = 1 if _is_virtual_interface(dev) else 0
        routes.append((virtual_pen, metric, dev, gw, src))

    routes.sort(key=lambda r: (r[0], r[1]))

    for _, _, dev, gw, src in routes:
        addr_out = _run_cmd(["ip", "-4", "-o", "addr", "show", "dev", dev])
        m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", addr_out)
        if not m and not src:
            continue
        local_ip = m.group(1) if m else src
        prefixlen = int(m.group(2)) if m else 24

        local_mac = None
        sys_mac = Path(f"/sys/class/net/{dev}/address")
        if sys_mac.is_file():
            local_mac = normalize_mac(sys_mac.read_text(encoding="utf-8", errors="ignore").strip()) or None
        if not local_mac:
            link_out = _run_cmd(["ip", "-o", "link", "show", "dev", dev])
            mm = re.search(r"link/ether\s+([0-9a-fA-F:]{17})", link_out)
            if mm:
                local_mac = normalize_mac(mm.group(1)) or None

        if local_ip:
            return NetInfo(
                cidr=_clamp_cidr(local_ip, prefixlen),
                local_ip=local_ip,
                gateway_ip=gw,
                interface=dev,
                local_mac=local_mac,
            )
    return None


def _detect_fallback() -> NetInfo:
    """Fallback local IP detection via UDP socket routing check."""
    local_ip = "192.168.1.100"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        candidate = sock.getsockname()[0]
        addr = ipaddress.IPv4Address(candidate)
        if is_private_rfc1918_ip(addr):
            local_ip = candidate
    except OSError:
        pass
    finally:
        sock.close()

    net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
    gw = str(next(net.hosts()))
    return NetInfo(cidr=str(net), local_ip=local_ip, gateway_ip=gw)


def detect_network() -> NetInfo:
    """Auto-detect the active LAN interface, local IP, gateway, and subnet CIDR."""
    info: NetInfo | None = None
    if sys.platform == "win32":
        info = _detect_windows()
    elif sys.platform.startswith("linux"):
        info = _detect_linux()

    if info is None:
        info = _detect_fallback()
        logger.warning("Using fallback network detection: %s", info)
    else:
        logger.info("Detected active network: %s", info)

    # Ensure detected CIDR is valid according to scan safety rules; otherwise clamp to /24
    try:
        validate_cidr(info.cidr)
    except ValueError:
        safe_cidr = _clamp_cidr(info.local_ip, 24)
        try:
            validate_cidr(safe_cidr)
            info = NetInfo(
                cidr=safe_cidr,
                local_ip=info.local_ip,
                gateway_ip=info.gateway_ip,
                interface=info.interface,
                local_mac=info.local_mac,
            )
        except ValueError:
            info = NetInfo(
                cidr="192.168.1.0/24",
                local_ip=info.local_ip,
                gateway_ip=info.gateway_ip,
                interface=info.interface,
                local_mac=info.local_mac,
            )
    return info
