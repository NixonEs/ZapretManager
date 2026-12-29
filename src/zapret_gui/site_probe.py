from __future__ import annotations

import ipaddress
import re
import subprocess
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

from . import backend

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

_DEFAULT_MIN_BYTES = 36864
_CURL_FORMAT = (
    "%{http_code}|%{time_namelookup}|%{time_connect}|"
    "%{time_appconnect}|%{time_total}|%{size_download}"
)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\s]")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_QUIC_UNSUPPORTED_HINTS = (
    "unknown option",
    "unrecognized option",
    "http3",
    "not built-in",
    "unsupported protocol",
    "not supported",
)


@dataclass
class StagedProbeResult:
    name: str
    url: str
    domain: str
    ok: bool
    failed_stage: str  # "" | "DNS" | "TCP" | "TLS" | "DATA_36KB" | "HTTP" | "QUIC"
    http_code: str
    bytes_read: int
    dns_ms: float
    tcp_ms: float
    tls_ms: float
    total_ms: float
    quic_ok: Optional[bool]
    detail: str


def _validate_probe_url(url: str) -> tuple[str, str]:
    """Validate URL for safe invocation with curl.exe and return (clean_url, domain)."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string")
    raw = url.strip()
    if not raw:
        raise ValueError("URL must not be empty")
    if raw.startswith("-"):
        raise ValueError(f"Rejected URL starting with '-': {raw!r}")
    if _CTRL_RE.search(raw):
        raise ValueError("Rejected URL containing control characters or whitespace")

    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {scheme!r}")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URLs with embedded credentials are not allowed")

    hostname = parts.hostname
    if not hostname:
        raise ValueError("URL is missing a valid hostname")
    if hostname.startswith("-"):
        raise ValueError(f"Rejected hostname starting with '-': {hostname!r}")

    # Validate IP literal or IDNA hostname
    domain_ascii = hostname.rstrip(".").lower()
    is_ip = False
    try:
        ipaddress.ip_address(domain_ascii)
        is_ip = True
    except ValueError:
        pass

    if not is_ip:
        try:
            domain_ascii = domain_ascii.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError(f"Invalid hostname encoding: {hostname!r}") from exc
        if len(domain_ascii) > 253:
            raise ValueError("Hostname exceeds 253 characters")
        labels = domain_ascii.split(".")
        if not all(_LABEL_RE.match(lbl) for lbl in labels):
            raise ValueError(f"Invalid hostname labels: {hostname!r}")

    # Validate port if explicitly provided
    try:
        _ = parts.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in URL: {raw!r}") from exc

    return raw, domain_ascii


def _parse_float_ms(value: str) -> float:
    try:
        parsed = float(value.strip().replace(",", "."))
        if parsed < 0:
            return 0.0
        return round(parsed * 1000.0, 2)
    except (ValueError, AttributeError):
        return 0.0


def _parse_int(value: str) -> int:
    try:
        return max(0, int(float(value.strip().replace(",", "."))))
    except (ValueError, AttributeError):
        return 0


def _parse_curl_metrics(stdout: str) -> tuple[str, float, float, float, float, int]:
    line = (stdout or "").strip().splitlines()
    raw = line[-1].strip() if line else ""
    parts = raw.split("|")
    if len(parts) != 6:
        return "000", 0.0, 0.0, 0.0, 0.0, 0
    http_code = parts[0].strip() or "000"
    dns_ms = _parse_float_ms(parts[1])
    tcp_ms = _parse_float_ms(parts[2])
    tls_ms = _parse_float_ms(parts[3])
    total_ms = _parse_float_ms(parts[4])
    bytes_read = _parse_int(parts[5])
    return http_code, dns_ms, tcp_ms, tls_ms, total_ms, bytes_read


def _probe_quic_only(curl_exe: str, url: str, timeout_s: float) -> Optional[bool]:
    cmd = [
        str(curl_exe),
        "--noproxy",
        "*",
        "--http3-only",
        "-sS",
        "-o",
        "NUL",
        "--connect-timeout",
        "3",
        "-m",
        f"{timeout_s:.1f}",
        "-w",
        "%{http_code}",
        "--",
        url,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(6.0, timeout_s + 3.0),
            creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False

    stderr_low = (proc.stderr or "").lower()
    if proc.returncode == 2:
        return None
    if proc.returncode in (1, 3) and any(h in stderr_low for h in _QUIC_UNSUPPORTED_HINTS):
        return None
    code = (proc.stdout or "").strip()
    if proc.returncode == 0 and code and code != "000":
        return True
    return False


def probe_url_staged(
    url: str,
    name: str = "",
    min_bytes: int = _DEFAULT_MIN_BYTES,
    timeout: float = 5.0,
    check_quic: bool = False,
    require_min_bytes: bool = False,
) -> StagedProbeResult:
    """Probe a URL via curl.exe and classify the exact failure stage."""
    clean_url, domain = _validate_probe_url(url)
    label = name or domain
    timeout_s = max(0.5, float(timeout))
    is_https = clean_url.lower().startswith("https://")
    curl_exe = backend._system_exe("curl.exe")

    cmd = [
        str(curl_exe),
        "--noproxy",
        "*",
        "-sS",
        "-o",
        "NUL",
        "--connect-timeout",
        "3",
        "-m",
        f"{timeout_s:.1f}",
        "-w",
        _CURL_FORMAT,
        "--",
        clean_url,
    ]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(6.0, timeout_s + 4.0),
            creationflags=CREATE_NO_WINDOW,
        )
        rc = proc.returncode
        stdout = proc.stdout or ""
        stderr = (proc.stderr or "").strip()
    except subprocess.TimeoutExpired:
        return StagedProbeResult(
            name=label,
            url=clean_url,
            domain=domain,
            ok=False,
            failed_stage="HTTP",
            http_code="000",
            bytes_read=0,
            dns_ms=0.0,
            tcp_ms=0.0,
            tls_ms=0.0,
            total_ms=round(timeout_s * 1000.0, 2),
            quic_ok=None,
            detail="Превышено время ожидания ответа curl.exe",
        )
    except OSError as exc:
        return StagedProbeResult(
            name=label,
            url=clean_url,
            domain=domain,
            ok=False,
            failed_stage="HTTP",
            http_code="000",
            bytes_read=0,
            dns_ms=0.0,
            tcp_ms=0.0,
            tls_ms=0.0,
            total_ms=0.0,
            quic_ok=None,
            detail=f"Не удалось запустить curl.exe: {exc}",
        )

    http_code, dns_ms, tcp_ms, tls_ms, total_ms, bytes_read = _parse_curl_metrics(stdout)
    ok = False
    failed_stage = ""
    detail = ""

    if rc == 6 or (rc != 0 and dns_ms == 0):
        failed_stage = "DNS"
        detail = f"Не удалось разрешить домен {domain} (rc={rc})"
        if stderr:
            detail += f": {stderr}"
    elif rc == 7 or (rc != 0 and tcp_ms == 0):
        failed_stage = "TCP"
        detail = f"Не удалось установить TCP-соединение с {domain} (rc={rc})"
        if stderr:
            detail += f": {stderr}"
    elif rc in (35, 56, 60) or (rc != 0 and tls_ms == 0 and is_https):
        failed_stage = "TLS"
        detail = f"Ошибка TLS/SNI-рукопожатия с {domain} (rc={rc})"
        if stderr:
            detail += f": {stderr}"
    elif (rc == 28 and (tls_ms > 0 or not is_https) and 0 < bytes_read < min_bytes) or (
        require_min_bytes and 0 < bytes_read < min_bytes
    ):
        failed_stage = "DATA_36KB"
        detail = (
            f"Зависание / заморозка ТСПУ: получено только {bytes_read} байт из порога "
            f"{min_bytes} байт (HTTP {http_code}, rc={rc})"
        )
    elif http_code == "000" or rc != 0:
        failed_stage = "HTTP"
        detail = f"HTTP-ошибка или пустой ответ от {domain} (HTTP {http_code}, rc={rc})"
        if stderr:
            detail += f": {stderr}"
    else:
        ok = True
        failed_stage = ""
        detail = f"HTTP {http_code}, {bytes_read} байт за {total_ms:.0f} мс"

    quic_ok: Optional[bool] = None
    if check_quic and is_https and failed_stage != "DNS":
        quic_ok = _probe_quic_only(curl_exe, clean_url, timeout_s)
        if quic_ok is False and failed_stage == "":
            failed_stage = "QUIC"
            detail += "; QUIC/HTTP3 (UDP 443) недоступен"

    return StagedProbeResult(
        name=label,
        url=clean_url,
        domain=domain,
        ok=ok,
        failed_stage=failed_stage,
        http_code=http_code,
        bytes_read=bytes_read,
        dns_ms=dns_ms,
        tcp_ms=tcp_ms,
        tls_ms=tls_ms,
        total_ms=total_ms,
        quic_ok=quic_ok,
        detail=detail,
    )


def probe_discord_cdn_freeze(timeout: float = 6.0) -> list[StagedProbeResult]:
    """Check for mid-stream TSPU/DPI freezes (~16-36 KB) on Discord CDN and Cloudflare."""
    return [
        probe_url_staged(
            "https://cdn.discordapp.com/assets/",
            name="Discord CDN",
            min_bytes=_DEFAULT_MIN_BYTES,
            timeout=timeout,
            check_quic=False,
            require_min_bytes=False,
        ),
        probe_url_staged(
            "https://speed.cloudflare.com/__down?bytes=40960",
            name="Cloudflare 40KB",
            min_bytes=_DEFAULT_MIN_BYTES,
            timeout=timeout,
            check_quic=False,
            require_min_bytes=True,
        ),
    ]
