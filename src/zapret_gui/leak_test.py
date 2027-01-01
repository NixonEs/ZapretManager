"""VPN IP/IPv6/DNS leak test using pure Python stdlib."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

_USER_AGENT = "ZapretManager/3.5.2 (Windows; VPN-LeakTest)"

_SAFE_DNS_IPS: frozenset[str] = frozenset(
    {
        "127.0.0.1",
        "::1",
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112",
        "94.140.14.14",
        "94.140.15.15",
        "94.140.14.15",
        "94.140.15.16",
        "208.67.222.222",
        "208.67.220.220",
        "76.76.2.0",
        "76.76.10.0",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2620:fe::fe",
        "2620:fe::9",
        "2a10:50c0::ad1:ff",
        "2a10:50c0::ad2:ff",
    }
)

_SAFE_DNS_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("172.29.252.0/24"),
    ipaddress.ip_network("172.19.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fd00::/8"),
)

_LAN_DNS_NETWORKS = (
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("fe80::/10"),
)


@dataclass
class LeakTestResult:
    ipv4: str
    ipv6: str
    country: str
    isp: str
    dns_servers: list[str]
    ipv6_leaked: bool
    dns_leaked: Optional[bool]
    summary: str
    details: list[str] = field(default_factory=list)
    ok: bool = True
    error: str = ""


def _http_get_text(url: str, timeout: float) -> str:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": _USER_AGENT,
            "Accept": "application/json, text/plain;q=0.9, */*;q=0.1",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(65536)
    return raw.decode("utf-8", errors="replace").strip()


def _validate_ip(candidate: str, version: Optional[int] = None) -> str:
    cleaned = (candidate or "").strip()
    if not cleaned:
        return ""
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return ""
    if version is not None and ip_obj.version != version:
        return ""
    return str(ip_obj)


def _probe_ipv4_and_geo(timeout: float) -> tuple[str, str, str, str]:
    """Return (ipv4, country, isp, error)."""
    last_err = ""
    try:
        text = _http_get_text("https://ipwho.is/", timeout=timeout)
        payload = json.loads(text)
        if isinstance(payload, dict) and payload.get("success", True):
            ip_val = _validate_ip(str(payload.get("ip") or ""), version=4)
            if ip_val:
                country = str(payload.get("country") or "").strip()
                conn = payload.get("connection")
                isp = ""
                if isinstance(conn, dict):
                    isp = str(conn.get("isp") or conn.get("org") or "").strip()
                if not isp:
                    isp = str(payload.get("isp") or payload.get("org") or "").strip()
                return ip_val, country, isp, ""
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        last_err = str(exc)

    try:
        text = _http_get_text("https://api.ipify.org?format=json", timeout=timeout)
        payload = json.loads(text)
        if isinstance(payload, dict):
            ip_val = _validate_ip(str(payload.get("ip") or ""), version=4)
            if ip_val:
                return ip_val, "", "", ""
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        last_err = str(exc)

    try:
        text = _http_get_text("https://ifconfig.me/ip", timeout=timeout)
        ip_val = _validate_ip(text, version=4)
        if ip_val:
            return ip_val, "", "", ""
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        last_err = str(exc)

    return "", "", "", last_err or "Не удалось определить внешний IPv4"


def _probe_ipv6(timeout: float) -> str:
    """Probe external IPv6 connectivity. Returns global IPv6 address or ''."""
    short_timeout = max(0.5, min(float(timeout), 3.0))
    try:
        text = _http_get_text("https://api6.ipify.org?format=json", timeout=short_timeout)
        payload = json.loads(text)
        if isinstance(payload, dict):
            ip_val = _validate_ip(str(payload.get("ip") or ""), version=6)
            if ip_val:
                return ip_val
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        pass
    return ""


def _parse_ipconfig_dns(output: str) -> list[str]:
    servers: list[str] = []
    seen: set[str] = set()
    in_dns_block = False

    for line in output.splitlines():
        if not line.strip():
            in_dns_block = False
            continue
        if ":" in line:
            key, val = line.split(":", 1)
            key_low = key.lower()
            if "dns servers" in key_low or "dns-сервер" in key_low or "серверы dns" in key_low:
                in_dns_block = True
                ip_val = _validate_ip(val.strip())
                if ip_val and ip_val not in seen:
                    seen.add(ip_val)
                    servers.append(ip_val)
            else:
                in_dns_block = False
        elif in_dns_block and (line.startswith(" ") or line.startswith("\t")):
            ip_val = _validate_ip(line.strip())
            if ip_val and ip_val not in seen:
                seen.add(ip_val)
                servers.append(ip_val)
        else:
            in_dns_block = False

    return servers


def _get_dns_from_registry() -> list[str]:
    if sys.platform != "win32":
        return []
    try:
        import winreg
    except ImportError:
        return []

    servers: list[str] = []
    seen: set[str] = set()
    base_path = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_path) as base_key:
            idx = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(base_key, idx)
                except OSError:
                    break
                idx += 1
                try:
                    with winreg.OpenKey(base_key, sub_name) as sub_key:
                        for value_name in ("NameServer", "DhcpNameServer"):
                            try:
                                raw_val, _ = winreg.QueryValueEx(sub_key, value_name)
                            except OSError:
                                continue
                            if not isinstance(raw_val, str) or not raw_val.strip():
                                continue
                            for token in re.split(r"[\s,;]+", raw_val.strip()):
                                ip_val = _validate_ip(token)
                                if ip_val and ip_val not in seen:
                                    seen.add(ip_val)
                                    servers.append(ip_val)
                except OSError:
                    continue
    except OSError:
        return []
    return servers


def _get_system_dns_servers(timeout: float = 4.0) -> list[str]:
    """Return active system DNS server IPs via ipconfig /all (fallback: Windows Registry)."""
    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    ipconfig_exe = sys_root / "System32" / "ipconfig.exe"
    exe = str(ipconfig_exe) if ipconfig_exe.is_file() else "ipconfig"
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [exe, "/all"],
            capture_output=True,
            timeout=max(1.0, min(float(timeout), 5.0)),
            creationflags=creationflags,
        )
        if proc.returncode == 0 and proc.stdout:
            for enc in ("cp866", "utf-8", "cp1251"):
                try:
                    decoded = proc.stdout.decode(enc)
                except UnicodeDecodeError:
                    continue
                found = _parse_ipconfig_dns(decoded)
                if found:
                    return found
    except (OSError, subprocess.SubprocessError):
        pass
    return _get_dns_from_registry()


def _classify_dns_server(ip_str: str) -> str:
    """Return 'safe', 'lan', or 'isp' for a DNS IP address."""
    if ip_str in _SAFE_DNS_IPS:
        return "safe"
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return "isp"
    if any(ip_obj in net for net in _SAFE_DNS_NETWORKS if ip_obj.version == net.version):
        return "safe"
    if any(ip_obj in net for net in _LAN_DNS_NETWORKS if ip_obj.version == net.version):
        return "lan"
    return "isp"


def run_vpn_leak_test(timeout: float = 5.0) -> LeakTestResult:
    """Run IPv4/geo, IPv6, and system DNS leak checks within strict timeouts."""
    probe_timeout = max(0.5, min(float(timeout), 5.0))

    with ThreadPoolExecutor(max_workers=3) as pool:
        fut_v4 = pool.submit(_probe_ipv4_and_geo, probe_timeout)
        fut_v6 = pool.submit(_probe_ipv6, probe_timeout)
        fut_dns = pool.submit(_get_system_dns_servers, probe_timeout)

        ipv4, country, isp, v4_err = fut_v4.result()
        ipv6 = fut_v6.result()
        dns_servers = fut_dns.result()

    ipv6_leaked = bool(ipv6)
    safe_dns: list[str] = []
    lan_dns: list[str] = []
    isp_dns: list[str] = []

    for srv in dns_servers:
        kind = _classify_dns_server(srv)
        if kind == "safe":
            safe_dns.append(srv)
        elif kind == "lan":
            lan_dns.append(srv)
        else:
            isp_dns.append(srv)

    if not dns_servers:
        dns_leaked: Optional[bool] = None
    else:
        dns_leaked = bool(lan_dns or isp_dns)

    details: list[str] = []
    if ipv4:
        geo_parts = [p for p in (country, isp) if p]
        geo_suffix = f" ({', '.join(geo_parts)})" if geo_parts else ""
        details.append(f"Внешний IPv4: {ipv4}{geo_suffix}")
    else:
        details.append(f"Внешний IPv4: не определён ({v4_err})")

    if ipv6_leaked:
        details.append(
            f"IPv6: обнаружен внешний адрес {ipv6} — возможна утечка мимо IPv4-туннеля VPN."
        )
    else:
        details.append("IPv6: внешний адрес недоступен (утечки IPv6 нет).")

    if dns_leaked is None:
        details.append("DNS: не удалось определить системные DNS-серверы.")
    elif not dns_leaked:
        details.append(f"DNS: используются безопасные/туннельные серверы ({', '.join(safe_dns)}).")
    else:
        risky_parts: list[str] = []
        if lan_dns:
            risky_parts.append(f"роутер/LAN: {', '.join(lan_dns)}")
        if isp_dns:
            risky_parts.append(f"провайдер/внешний: {', '.join(isp_dns)}")
        if safe_dns:
            risky_parts.append(f"безопасные: {', '.join(safe_dns)}")
        details.append(
            "DNS: обнаружены небезопасные DNS-серверы (" + "; ".join(risky_parts) + ")."
        )

    ok = bool(ipv4)
    error = "" if ok else v4_err

    if not ok:
        summary = "Ошибка проверки утечек: не удалось определить внешний IPv4."
    else:
        issues: list[str] = []
        if ipv6_leaked:
            issues.append("IPv6")
        if dns_leaked is True:
            issues.append("DNS")
        if issues:
            summary = f"Обнаружена возможная утечка ({', '.join(issues)}) · IP: {ipv4}"
        else:
            loc = f" · {country}" if country else ""
            summary = f"Утечек не обнаружено · IP: {ipv4}{loc}"

    return LeakTestResult(
        ipv4=ipv4,
        ipv6=ipv6,
        country=country,
        isp=isp,
        dns_servers=dns_servers,
        ipv6_leaked=ipv6_leaked,
        dns_leaked=dns_leaked,
        summary=summary,
        details=details,
        ok=ok,
        error=error,
    )
