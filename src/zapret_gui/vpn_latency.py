"""Concurrent latency probing for VPN profiles."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import re
import socket
import subprocess
import sys
import time
from typing import Optional

_TCP_PROTOCOLS = frozenset(("vless", "vmess", "trojan", "ss", "shadowsocks"))
_UDP_PROTOCOLS = frozenset(("wireguard", "awg", "hysteria", "hysteria2", "tuic"))
_PING_RTT_RE = re.compile(r"(?:time|время)\s*[=<]\s*(\d+(?:\.\d+)?)\s*(?:ms|мс)", re.IGNORECASE)
_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def _extract_endpoint(profile: dict) -> tuple[str, int, str] | None:
    if not isinstance(profile, dict):
        return None
    node = profile.get("node")
    if not isinstance(node, dict):
        return None
    proto = str(node.get("type") or profile.get("kind") or "").strip().lower()
    host = ""
    port = 0

    peers = node.get("peers")
    if isinstance(peers, list) and peers and isinstance(peers[0], dict):
        host = str(peers[0].get("address") or "").strip()
        try:
            port = int(peers[0].get("port") or 0)
        except (TypeError, ValueError):
            port = 0
    else:
        host = str(node.get("server") or "").strip()
        try:
            port = int(node.get("server_port") or 0)
        except (TypeError, ValueError):
            port = 0
        if not port and isinstance(node.get("server_ports"), list) and node["server_ports"]:
            first = str(node["server_ports"][0]).split(":", 1)[0].split("-", 1)[0].strip()
            try:
                port = int(first)
            except ValueError:
                port = 0

    if not host or not (1 <= port <= 65535):
        return None
    return host, port, proto


def _probe_tcp(host: str, port: int, timeout: float) -> Optional[int]:
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return max(1, int(round(elapsed_ms)))
    except OSError:
        return None


def _probe_udp_icmp(host: str, port: int, timeout: float) -> Optional[int]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    except OSError:
        return None
    if not infos:
        return None
    raw_ip = infos[0][4][0]
    try:
        ip_obj = ipaddress.ip_address(raw_ip)
    except ValueError:
        return None
    from . import backend as bk

    timeout_ms = max(200, int(round(timeout * 1000)))
    cmd = [bk._system_exe("ping.exe"), "-n", "1", "-w", str(timeout_ms), str(ip_obj)]
    kwargs: dict = dict(capture_output=True, text=True, check=False, timeout=timeout + 1.5)
    if _CREATE_NO_WINDOW:
        kwargs["creationflags"] = _CREATE_NO_WINDOW
    try:
        proc = subprocess.run(cmd, **kwargs)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    match = _PING_RTT_RE.search((proc.stdout or "") + "\n" + (proc.stderr or ""))
    if not match:
        return None
    return max(1, int(round(float(match.group(1)))))


def probe_node_latency(profile: dict, timeout: float = 3.0) -> Optional[int]:
    """Probe a single VPN node and return latency in ms or None if unreachable."""
    ep = _extract_endpoint(profile)
    if ep is None:
        return None
    host, port, proto = ep
    eff_timeout = max(0.2, float(timeout))
    if proto in _UDP_PROTOCOLS:
        return _probe_udp_icmp(host, port, eff_timeout)
    if proto in _TCP_PROTOCOLS:
        return _probe_tcp(host, port, eff_timeout)
    return _probe_tcp(host, port, eff_timeout)


def probe_nodes_latency(
    profiles: list[dict],
    max_workers: int = 8,
    timeout: float = 3.0,
) -> dict[str, Optional[int]]:
    """Concurrently probe multiple VPN profiles; keys are profile id or name."""
    if not profiles:
        return {}
    results: dict[str, Optional[int]] = {}
    workers = max(1, min(int(max_workers), len(profiles)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {}
        for prof in profiles:
            key = str(prof.get("id") or prof.get("name") or "")
            future_map[pool.submit(probe_node_latency, prof, timeout)] = key
        for fut in as_completed(future_map):
            key = future_map[fut]
            try:
                results[key] = fut.result()
            except Exception:
                results[key] = None
    return results
