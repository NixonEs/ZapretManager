from __future__ import annotations

import asyncio
import html
import ipaddress
import json
import re
import socket
import subprocess
import threading
import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from . import backend as bk
from . import tg_lan
from .qr_code import render_qr_pixmap

LAN_PROXY_FIREWALL_RULE = "ZapretManager Wi-Fi Proxy LAN"

DEFAULT_PROXY_DOMAINS: tuple[str, ...] = (
    "youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "youtu.be",
    "yt3.ggpht.com",
    "youtubei.googleapis.com",
    "youtube-nocookie.com",
    "ggpht.com",
    "discord.com",
    "discordapp.com",
    "discordapp.net",
    "discord.gg",
    "discord.media",
    "discordcdn.com",
)

_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "proxy-connection",
        "proxy-authorization",
        "keep-alive",
        "te",
        "trailers",
        "upgrade",
    }
)
_MAX_HEADER_BYTES = 16 * 1024
_RELAY_CHUNK = 64 * 1024
_HEADER_TIMEOUT = 15.0
_CONNECT_TIMEOUT = 10.0
_IDLE_TIMEOUT = 120.0
DEFAULT_ALLOWED_CONNECT_PORTS: frozenset[int] = frozenset({80, 443, 8080, 8443})


def _normalize_domain(raw: str) -> Optional[str]:
    clean = str(raw or "").strip().lstrip("^").lstrip(".").lower()
    if not clean or clean.startswith("#") or clean == "domain.example.abc":
        return None
    if not _DOMAIN_RE.fullmatch(clean):
        return None
    return clean


def collect_pac_domains(zdir: str) -> tuple[list[str], list[str]]:
    """Collect ``(proxy_domains, exclude_domains)`` from defaults and Zapret list files."""
    proxy_set: set[str] = set(DEFAULT_PROXY_DOMAINS)
    exclude_set: set[str] = set()

    if zdir and (Path(zdir) / "lists").is_dir():
        for fn in ("list-exclude.txt", "list-exclude-user.txt"):
            for line in bk.read_list_file(zdir, fn).splitlines():
                dom = _normalize_domain(line)
                if dom:
                    exclude_set.add(dom)
        for fn in ("list-general.txt", "list-general-user.txt", "list-google.txt"):
            for line in bk.read_list_file(zdir, fn).splitlines():
                dom = _normalize_domain(line)
                if dom:
                    proxy_set.add(dom)

    if exclude_set:
        proxy_set.difference_update(exclude_set)

    return sorted(proxy_set), sorted(exclude_set)


def _format_host_for_url(host: str) -> str:
    clean = str(host or "").strip()
    if ":" in clean and not clean.startswith("["):
        return f"[{clean}]"
    return clean


def _validate_pac_host(host: str) -> str:
    clean = str(host or "").strip()
    if not clean or any(ch in clean for ch in (" ", "\t", "\r", "\n", '"', "'", ";", "/", "\\", "\x00")):
        raise ValueError(f"Некорректный адрес прокси: {host!r}")
    if clean in ("0.0.0.0", "::", "::0"):
        ips = tg_lan.get_local_lan_ips()
        clean = ips[0] if ips else "127.0.0.1"
    return clean


def build_pac_script(
    proxy_host: str,
    proxy_port: int,
    mode: str = "zapret_lists",
    proxy_domains: Optional[list[str]] = None,
    exclude_domains: Optional[list[str]] = None,
) -> str:
    """Build a fast JavaScript PAC script with O(1) suffix dictionary matching."""
    valid_host = _validate_pac_host(proxy_host)
    valid_port = tg_lan._validate_port_value(proxy_port)
    safe_mode = "all" if mode == "all" else "zapret_lists"
    proxy_expr = f"PROXY {_format_host_for_url(valid_host)}:{valid_port}; DIRECT"

    p_doms = sorted({_normalize_domain(d) for d in (proxy_domains if proxy_domains is not None else DEFAULT_PROXY_DOMAINS)} - {None})
    e_doms = sorted({_normalize_domain(d) for d in (exclude_domains or [])} - {None})

    proxied_json = json.dumps({d: 1 for d in p_doms}, separators=(",", ":"))
    excluded_json = json.dumps({d: 1 for d in e_doms}, separators=(",", ":"))

    lines = [
        f"var PROXY = {json.dumps(proxy_expr)};",
        f"var EXCLUDED = {excluded_json};",
        f"var PROXIED = {proxied_json};",
        "",
        "function hasSuffix(host, table) {",
        "  var h = host;",
        "  while (h) {",
        "    if (Object.prototype.hasOwnProperty.call(table, h)) return true;",
        "    var dot = h.indexOf('.');",
        "    if (dot < 0) break;",
        "    h = h.substring(dot + 1);",
        "  }",
        "  return false;",
        "}",
        "",
        "function isPrivateIPv4(h) {",
        "  return /^127\\./.test(h) || /^10\\./.test(h) || /^192\\.168\\./.test(h) ||",
        "         /^169\\.254\\./.test(h) || /^172\\.(1[6-9]|2[0-9]|3[0-1])\\./.test(h);",
        "}",
        "",
        "function FindProxyForURL(url, host) {",
        "  if (!host) return 'DIRECT';",
        "  var h = host.toLowerCase();",
        "  if (isPlainHostName(h) || h === 'localhost' || shExpMatch(h, '*.local') || isPrivateIPv4(h)) {",
        "    return 'DIRECT';",
        "  }",
    ]
    if safe_mode == "all":
        lines.extend(
            [
                "  if (hasSuffix(h, EXCLUDED)) return 'DIRECT';",
                "  return PROXY;",
                "}",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "  if (shExpMatch(h, '*.ru') || shExpMatch(h, '*.xn--p1ai') || hasSuffix(h, EXCLUDED)) {",
                "    return 'DIRECT';",
                "  }",
                "  if (hasSuffix(h, PROXIED)) return PROXY;",
                "  return 'DIRECT';",
                "}",
                "",
            ]
        )
    return "\n".join(lines)


_TG_HEX_SECRET_RE = re.compile(r"^[0-9a-fA-F]{32}$")


def build_helper_html(
    proxy_host: str,
    proxy_port: int,
    mode: str = "zapret_lists",
    domain_count: int = 0,
    tg_cfg: Optional[dict[str, Any]] = None,
) -> str:
    """Build a mobile-first dark HTML5 setup helper page served at ``GET /``."""
    valid_host = _validate_pac_host(proxy_host)
    valid_port = tg_lan._validate_port_value(proxy_port)
    safe_mode = "all" if mode == "all" else "zapret_lists"
    pac_url = f"http://{_format_host_for_url(valid_host)}:{valid_port}/proxy.pac"
    mode_label = (
        "Весь трафик"
        if safe_mode == "all"
        else f"Только YouTube и списки Zapret (доменов: {max(0, int(domain_count))})"
    )

    esc_host = html.escape(valid_host, quote=True)
    esc_port = html.escape(str(valid_port), quote=True)
    esc_pac = html.escape(pac_url, quote=True)
    esc_mode = html.escape(mode_label, quote=True)

    tg_section = ""
    if isinstance(tg_cfg, dict):
        tg_host = str(tg_cfg.get("host") or "").strip()
        tg_secret = str(tg_cfg.get("secret") or "").strip()
        if tg_host in ("0.0.0.0", "::", "::0") and _TG_HEX_SECRET_RE.fullmatch(tg_secret):
            try:
                tg_port = tg_lan._validate_port_value(tg_cfg.get("port"))
            except ValueError:
                tg_port = None
            if tg_port is not None:
                tg_uri = f"tg://proxy?server={valid_host}&port={tg_port}&secret=dd{tg_secret}"
                tme_uri = f"https://t.me/proxy?server={valid_host}&port={tg_port}&secret=dd{tg_secret}"
                esc_tg_uri = html.escape(tg_uri, quote=True)
                esc_tme_uri = html.escape(tme_uri, quote=True)
                esc_tg_port = html.escape(str(tg_port), quote=True)
                esc_tg_secret = html.escape(f"dd{tg_secret}", quote=True)
                tg_section = f"""
    <section class="card">
      <h2>Telegram Proxy (MTProto)</h2>
      <p class="muted">Обход для Telegram уже открыт в локальной сети на порту {esc_tg_port}.</p>
      <a class="btn primary" href="{esc_tg_uri}">Открыть TG Proxy в Telegram</a>
      <a class="btn" href="{esc_tme_uri}">Открыть через t.me</a>
      <div class="row">
        <div class="label">Порт TG</div>
        <div class="val">{esc_tg_port}</div>
        <button type="button" class="btn small" data-copy="{esc_tg_port}" data-label="Коп.">Коп.</button>
      </div>
      <div class="row">
        <div class="label">Secret</div>
        <div class="val mono">{esc_tg_secret}</div>
        <button type="button" class="btn small" data-copy="{esc_tg_secret}" data-label="Коп.">Коп.</button>
      </div>
    </section>"""

    return f"""<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ZapretManager — Настройка Wi-Fi прокси</title>
  <style>
    :root {{
      color-scheme: dark;
      --bg: #090b0e;
      --card: #12161d;
      --border: #202733;
      --text: #f3f6fa;
      --muted: #8b97a8;
      --accent: #10b981;
      --accent-border: #34d399;
      --btn-bg: #181e28;
      --btn-border: #283242;
      --input-bg: #0d1016;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 16px;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.45;
    }}
    .wrap {{ max-width: 520px; margin: 0 auto; }}
    h1 {{ font-size: 20px; margin: 4px 0 6px; }}
    h2 {{ font-size: 16px; margin: 0 0 8px; }}
    p {{ margin: 0 0 10px; }}
    .muted {{ color: var(--muted); font-size: 13px; }}
    .badge {{
      display: inline-block;
      margin-bottom: 14px;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      background: #0e2720;
      border: 1px solid #1e5c47;
      color: #6ee7b7;
    }}
    .card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 14px;
      margin-bottom: 14px;
    }}
    .code {{
      background: var(--input-bg);
      border: 1px solid #252e3c;
      border-radius: 10px;
      padding: 10px 12px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 13px;
      word-break: break-all;
      margin-bottom: 10px;
      user-select: all;
    }}
    .btn {{
      display: flex;
      align-items: center;
      justify-content: center;
      width: 100%;
      min-height: 46px;
      padding: 10px 14px;
      margin-bottom: 8px;
      border-radius: 11px;
      border: 1px solid var(--btn-border);
      background: var(--btn-bg);
      color: var(--text);
      text-decoration: none;
      font-size: 15px;
      font-weight: 600;
      cursor: pointer;
    }}
    .btn:last-child {{ margin-bottom: 0; }}
    .btn.primary {{
      background: var(--accent);
      border-color: var(--accent-border);
      color: #04130d;
      font-weight: 700;
    }}
    .btn.small {{
      width: auto;
      min-width: 72px;
      padding: 8px 12px;
      margin: 0;
      font-size: 13px;
    }}
    .row {{
      display: flex;
      align-items: center;
      gap: 8px;
      margin-top: 8px;
    }}
    .label {{ width: 64px; font-size: 13px; color: var(--muted); flex-shrink: 0; }}
    .val {{
      flex: 1;
      min-width: 0;
      background: var(--input-bg);
      border: 1px solid #252e3c;
      border-radius: 9px;
      padding: 10px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 13px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      user-select: all;
    }}
    .mono {{ font-size: 12px; }}
    .steps {{ margin: 0; padding-left: 18px; font-size: 14px; color: #d5dde8; }}
    .steps li {{ margin-bottom: 8px; }}
    .steps strong {{ color: #ffffff; }}
  </style>
</head>
<body>
  <main class="wrap">
    <h1>YouTube / Zapret по Wi-Fi</h1>
    <div class="badge">{esc_mode}</div>

    <section class="card">
      <h2>Автонастройка (PAC) — рекомендуется</h2>
      <div class="code">{esc_pac}</div>
      <button type="button" class="btn primary" data-copy="{esc_pac}" data-label="Скопировать PAC URL">Скопировать PAC URL</button>
    </section>

    <section class="card">
      <h2>Ручная настройка (HTTP-прокси)</h2>
      <button type="button" class="btn" data-copy="{esc_host}" data-label="Скопировать Сервер (IP)">Скопировать Сервер (IP)</button>
      <button type="button" class="btn" data-copy="{esc_port}" data-label="Скопировать Порт">Скопировать Порт</button>
      <div class="row">
        <div class="label">Сервер</div>
        <div class="val">{esc_host}</div>
      </div>
      <div class="row">
        <div class="label">Порт</div>
        <div class="val">{esc_port}</div>
      </div>
    </section>
{tg_section}
    <section class="card">
      <h2>Куда вставить (один раз)</h2>
      <ul class="steps">
        <li><strong>Android (OnePlus / ColorOS):</strong> Настройки → Wi-Fi → (i) рядом с сетью → Прокси → <em>Автоматически</em> → вставьте PAC URL (или <em>Вручную</em> → Сервер и Порт).</li>
        <li><strong>iPhone / iPad (iOS):</strong> Настройки → Wi-Fi → (i) → Настройка прокси → <em>Авто</em> → вставьте PAC URL → Сохранить.</li>
        <li><strong>Smart TV / приставки:</strong> Настройки сети → Wi-Fi → Расширенные → Прокси → <em>Вручную</em> → укажите Сервер ({esc_host}) и Порт ({esc_port}).</li>
      </ul>
    </section>
  </main>
  <script>
    function fallbackCopy(text) {{
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.left = '-9999px';
      ta.style.top = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      var ok = false;
      try {{
        ok = document.execCommand('copy');
      }} catch (e) {{
        ok = false;
      }}
      document.body.removeChild(ta);
      return ok;
    }}

    function copyText(text, btn) {{
      var orig = btn.getAttribute('data-label') || btn.textContent;
      function done(ok) {{
        btn.textContent = ok ? '✓ Скопировано' : 'Не удалось';
        setTimeout(function() {{ btn.textContent = orig; }}, 1800);
      }}
      if (navigator.clipboard && window.isSecureContext) {{
        navigator.clipboard.writeText(text).then(function() {{
          done(true);
        }}).catch(function() {{
          done(fallbackCopy(text));
        }});
      }} else {{
        done(fallbackCopy(text));
      }}
    }}

    var buttons = document.querySelectorAll('[data-copy]');
    for (var i = 0; i < buttons.length; i++) {{
      buttons[i].addEventListener('click', function() {{
        copyText(this.getAttribute('data-copy') || '', this);
      }});
    }}
  </script>
</body>
</html>
"""


def ensure_lan_proxy_firewall_rule(port: int) -> tuple[bool, str]:
    """Create (or replace) the Windows Firewall rule allowing TCP ``port`` on localsubnet."""
    try:
        valid_port = tg_lan._validate_port_value(port)
    except ValueError as exc:
        return False, str(exc)

    try:
        tg_lan._run_netsh(
            [
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={LAN_PROXY_FIREWALL_RULE}",
            ]
        )
        rc, out, err = tg_lan._run_netsh(
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={LAN_PROXY_FIREWALL_RULE}",
                "dir=in",
                "action=allow",
                "protocol=TCP",
                f"localport={valid_port}",
                "remoteip=localsubnet",
                "profile=private,public",
            ]
        )
    except subprocess.TimeoutExpired:
        return False, "Превышено время ожидания ответа netsh.exe."
    except Exception as exc:
        return False, f"Ошибка запуска netsh.exe: {exc}"

    if rc == 0:
        return True, (
            f"Правило «{LAN_PROXY_FIREWALL_RULE}» добавлено: "
            f"входящий TCP {valid_port} (только локальная подсеть)."
        )
    detail = err or out or f"код {rc}"
    return False, f"Не удалось добавить правило Брандмауэра Windows: {detail}"


def remove_lan_proxy_firewall_rule() -> tuple[bool, str]:
    """Remove the ``ZapretManager Wi-Fi Proxy LAN`` Windows Firewall rule if present."""
    try:
        rc, out, err = tg_lan._run_netsh(
            [
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={LAN_PROXY_FIREWALL_RULE}",
            ]
        )
    except subprocess.TimeoutExpired:
        return False, "Превышено время ожидания ответа netsh.exe."
    except Exception as exc:
        return False, f"Ошибка запуска netsh.exe: {exc}"

    combined = f"{out} {err}".strip()
    if rc == 0 or tg_lan._is_rule_not_found_output(combined):
        return True, f"Правило «{LAN_PROXY_FIREWALL_RULE}» удалено (или не существовало)."
    return False, f"Не удалось удалить правило Брандмауэра Windows: {combined or f'код {rc}'}"


def is_lan_proxy_firewall_rule_present(port: int) -> tuple[bool, str]:
    """Check whether ``ZapretManager Wi-Fi Proxy LAN`` is enabled, allows, and opens ``port``."""
    try:
        valid_port = tg_lan._validate_port_value(port)
    except ValueError as exc:
        return False, str(exc)

    try:
        rc, out, err = tg_lan._run_netsh(
            [
                "advfirewall",
                "firewall",
                "show",
                "rule",
                f"name={LAN_PROXY_FIREWALL_RULE}",
            ]
        )
    except subprocess.TimeoutExpired:
        return False, "Превышено время ожидания ответа netsh.exe."
    except Exception as exc:
        return False, f"Ошибка запуска netsh.exe: {exc}"

    if rc != 0 or tg_lan._is_rule_not_found_output(f"{out} {err}"):
        return False, "Правило Брандмауэра не найдено."

    port_str = str(valid_port)
    blocks = [b for b in tg_lan._FW_BLOCK_SPLIT_RE.split(out or "") if b.strip()]
    if not blocks:
        blocks = [out or ""]

    for block in blocks:
        m_en = tg_lan._FW_ENABLED_RE.search(block)
        m_ac = tg_lan._FW_ACTION_RE.search(block)
        m_pt = tg_lan._FW_LOCALPORT_RE.search(block)
        if not (m_en and m_ac and m_pt):
            continue
        is_enabled = m_en.group(1).strip().lower() in ("yes", "да", "true")
        is_allow = m_ac.group(1).strip().lower() in ("allow", "разрешить")
        tokens = {tok.strip().lower() for tok in re.split(r"[,\s]+", m_pt.group(1).strip()) if tok.strip()}
        port_ok = port_str in tokens or "any" in tokens or "любой" in tokens
        if is_enabled and is_allow and port_ok:
            return True, f"Правило «{LAN_PROXY_FIREWALL_RULE}» активно (TCP {valid_port})."

    return False, f"Правило Брандмауэра не открывает порт TCP {valid_port}."


def format_bytes(num_bytes: int) -> str:
    val = max(0, int(num_bytes))
    if val < 1024:
        return f"{val} B"
    if val < 1024 * 1024:
        return f"{val / 1024.0:.1f} KB"
    if val < 1024 * 1024 * 1024:
        return f"{val / (1024.0 * 1024.0):.1f} MB"
    return f"{val / (1024.0 * 1024.0 * 1024.0):.2f} GB"


@dataclass
class LanProxyStats:
    running: bool = False
    bind_host: str = "0.0.0.0"
    port: int = 8888
    mode: str = "zapret_lists"
    active_connections: int = 0
    total_connections: int = 0
    pac_requests: int = 0
    bytes_up: int = 0
    bytes_down: int = 0
    domain_count: int = 0
    recent_clients: list[str] = field(default_factory=list)


class LanHttpProxyServer:
    """Lightweight stdlib asyncio HTTP/HTTPS CONNECT + PAC proxy running in a background thread."""

    def __init__(
        self,
        bind_host: str = "0.0.0.0",
        port: int = 8888,
        mode: str = "zapret_lists",
        zdir: str = "",
        allow_private_targets: bool = False,
        max_connections: int = 256,
        allowed_connect_ports: Optional[frozenset[int]] = None,
        allow_all_ports: bool = False,
    ) -> None:
        self.bind_host = str(bind_host or "0.0.0.0").strip() or "0.0.0.0"
        self.port = int(port)
        self.mode = "all" if mode == "all" else "zapret_lists"
        self.zdir = str(zdir or "")
        self.allow_private_targets = bool(allow_private_targets)
        self.max_connections = max(1, int(max_connections))
        self.allowed_connect_ports: frozenset[int] = (
            frozenset(int(p) for p in allowed_connect_ports)
            if allowed_connect_ports is not None
            else DEFAULT_ALLOWED_CONNECT_PORTS
        )
        self.allow_all_ports = bool(allow_all_ports)

        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._conn_sem: Optional[asyncio.Semaphore] = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self._running = False
        self._actual_port = self.port
        self._start_error = ""

        self._proxy_domains: list[str] = list(DEFAULT_PROXY_DOMAINS)
        self._exclude_domains: list[str] = []
        self._active_connections = 0
        self._total_connections = 0
        self._pac_requests = 0
        self._bytes_up = 0
        self._bytes_down = 0
        self._recent_clients: deque[str] = deque(maxlen=10)
        self.update_config(mode=self.mode, zdir=self.zdir)

    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def update_config(self, mode: Optional[str] = None, zdir: Optional[str] = None) -> None:
        with self._lock:
            if mode is not None:
                self.mode = "all" if mode == "all" else "zapret_lists"
            if zdir is not None:
                self.zdir = str(zdir or "")
            target_zdir = self.zdir
        p_doms, e_doms = collect_pac_domains(target_zdir)
        with self._lock:
            self._proxy_domains = p_doms
            self._exclude_domains = e_doms

    def get_stats(self) -> LanProxyStats:
        with self._lock:
            return LanProxyStats(
                running=self._running,
                bind_host=self.bind_host,
                port=self._actual_port if self._running else self.port,
                mode=self.mode,
                active_connections=self._active_connections,
                total_connections=self._total_connections,
                pac_requests=self._pac_requests,
                bytes_up=self._bytes_up,
                bytes_down=self._bytes_down,
                domain_count=len(self._proxy_domains),
                recent_clients=list(self._recent_clients),
            )

    def start(
        self,
        port: Optional[int] = None,
        mode: Optional[str] = None,
        zdir: Optional[str] = None,
    ) -> tuple[bool, str]:
        if port is not None:
            try:
                p_val = int(port)
            except (TypeError, ValueError):
                return False, "Порт должен быть целым числом."
            min_port = 0 if self.allow_private_targets else 1024
            if not (min_port <= p_val <= 65535):
                return False, f"Порт должен быть в диапазоне {min_port}–65535."
            self.port = p_val
        else:
            min_port = 0 if self.allow_private_targets else 1024
            if not (min_port <= self.port <= 65535):
                return False, f"Порт должен быть в диапазоне {min_port}–65535."

        self.update_config(mode=mode, zdir=zdir)

        with self._lock:
            if self._running:
                return True, f"Wi-Fi прокси уже запущен на {self.bind_host}:{self._actual_port}."
            self._start_error = ""

        ready = threading.Event()

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            with self._lock:
                self._loop = loop
                self._conn_sem = asyncio.Semaphore(self.max_connections)
            try:
                server = loop.run_until_complete(
                    asyncio.start_server(
                        self._on_client_connected,
                        host=self.bind_host,
                        port=self.port,
                        reuse_address=True,
                    )
                )
                bound_port = self.port
                if server.sockets:
                    try:
                        bound_port = int(server.sockets[0].getsockname()[1])
                    except OSError:
                        bound_port = self.port
                with self._lock:
                    self._server = server
                    self._actual_port = bound_port
                    self._running = True
                ready.set()
                loop.run_forever()
            except Exception as exc:
                with self._lock:
                    self._start_error = str(exc)
                    self._running = False
                ready.set()
            finally:
                try:
                    pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
                    for t in pending:
                        t.cancel()
                    if pending:
                        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                except Exception:
                    pass
                with self._lock:
                    srv = self._server
                    self._server = None
                    self._tasks.clear()
                    self._running = False
                    self._active_connections = 0
                if srv is not None:
                    try:
                        srv.close()
                        loop.run_until_complete(srv.wait_closed())
                    except Exception:
                        pass
                try:
                    loop.run_until_complete(loop.shutdown_asyncgens())
                except Exception:
                    pass
                try:
                    loop.close()
                except Exception:
                    pass
                with self._lock:
                    self._loop = None
                    self._conn_sem = None

        thread = threading.Thread(target=_runner, name="LanHttpProxy", daemon=True)
        with self._lock:
            self._thread = thread
        thread.start()

        if not ready.wait(timeout=3.0):
            self.stop()
            return False, "Превышено время ожидания запуска Wi-Fi прокси."

        with self._lock:
            if not self._running:
                err = self._start_error or "неизвестная ошибка"
                self._thread = None
                return False, f"Не удалось запустить Wi-Fi прокси на {self.bind_host}:{self.port}: {err}"
            actual = self._actual_port
        return True, f"Wi-Fi прокси запущен на {self.bind_host}:{actual}."

    def stop(self) -> None:
        with self._lock:
            loop = self._loop
            server = self._server
            thread = self._thread
            tasks = list(self._tasks)
        if loop is not None and not loop.is_closed():
            def _shutdown() -> None:
                if server is not None:
                    try:
                        server.close()
                    except Exception:
                        pass
                for task in tasks:
                    if not task.done():
                        task.cancel()
                loop.stop()

            try:
                loop.call_soon_threadsafe(_shutdown)
            except RuntimeError:
                pass
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=3.0)
        with self._lock:
            self._thread = None
            self._server = None
            self._loop = None
            self._conn_sem = None
            self._running = False
            self._active_connections = 0
            self._tasks.clear()

    def _on_client_connected(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.create_task(self._handle_client(reader, writer))
        with self._lock:
            self._tasks.add(task)

        def _cleanup(t: asyncio.Task[Any]) -> None:
            with self._lock:
                self._tasks.discard(t)

        task.add_done_callback(_cleanup)

    def _record_client(self, ip_str: str) -> None:
        if not ip_str:
            return
        with self._lock:
            try:
                self._recent_clients.remove(ip_str)
            except ValueError:
                pass
            self._recent_clients.appendleft(ip_str)

    async def _send_simple_response(
        self,
        writer: asyncio.StreamWriter,
        status: str,
        body: bytes = b"",
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: Optional[list[str]] = None,
        head_only: bool = False,
    ) -> None:
        headers = [
            f"HTTP/1.1 {status}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "Connection: close",
        ]
        if extra_headers:
            headers.extend(extra_headers)
        raw = ("\r\n".join(headers) + "\r\n\r\n").encode("latin-1", errors="replace")
        writer.write(raw if head_only else raw + body)
        await writer.drain()

    async def _read_headers(self, reader: asyncio.StreamReader) -> Optional[tuple[str, list[tuple[str, str]]]]:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=_HEADER_TIMEOUT)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
            return None
        if len(raw) > _MAX_HEADER_BYTES:
            return None
        text = raw[:-4].decode("latin-1", errors="replace")
        lines = text.split("\r\n")
        if not lines or not lines[0].strip():
            return None
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            headers.append((k.strip(), v.strip()))
        return lines[0].strip(), headers

    def _pick_pac_host(self, headers: list[tuple[str, str]]) -> str:
        for k, v in headers:
            if k.lower() == "host" and v:
                host_part = v.strip()
                if host_part.startswith("[") and "]" in host_part:
                    cand = host_part[1 : host_part.index("]")]
                elif ":" in host_part:
                    cand = host_part.rsplit(":", 1)[0]
                else:
                    cand = host_part
                try:
                    ipaddress.ip_address(cand)
                    if cand not in ("0.0.0.0", "::", "::0"):
                        return cand
                except ValueError:
                    pass
                break
        ips = tg_lan.get_local_lan_ips()
        return ips[0] if ips else "127.0.0.1"

    @staticmethod
    def _set_tcp_nodelay(writer: asyncio.StreamWriter) -> None:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

    @staticmethod
    def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if (
            ip_obj.is_loopback
            or ip_obj.is_private
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
            or ip_obj.is_reserved
        ):
            return True
        mapped = getattr(ip_obj, "ipv4_mapped", None)
        if mapped is not None and (
            mapped.is_loopback
            or mapped.is_private
            or mapped.is_link_local
            or mapped.is_multicast
            or mapped.is_unspecified
            or mapped.is_reserved
        ):
            return True
        return False

    async def _resolve_and_validate_target(self, host: str, port: int) -> tuple[bool, str]:
        clean_host = str(host or "").strip().strip("[]")
        if not clean_host or "\x00" in clean_host:
            return False, "Invalid host"
        if not (1 <= int(port) <= 65535):
            return False, "Invalid port"

        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(clean_host, int(port), type=socket.SOCK_STREAM),
                timeout=_CONNECT_TIMEOUT,
            )
        except Exception:
            return False, "DNS resolution failed"
        if not infos:
            return False, "No addresses"

        pinned_ip: Optional[str] = None
        for info in infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            raw_ip = str(sockaddr[0])
            try:
                ip_obj = ipaddress.ip_address(raw_ip)
            except ValueError:
                return False, "Invalid resolved IP"
            if not self.allow_private_targets and self._is_forbidden_ip(ip_obj):
                return False, "Forbidden target address"
            if pinned_ip is None:
                pinned_ip = raw_ip
        if not pinned_ip:
            return False, "No addresses"
        return True, pinned_ip

    async def _pipe(
        self,
        src: asyncio.StreamReader,
        dst: asyncio.StreamWriter,
        is_upload: bool,
    ) -> None:
        try:
            while True:
                data = await asyncio.wait_for(src.read(_RELAY_CHUNK), timeout=_IDLE_TIMEOUT)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
                with self._lock:
                    if is_upload:
                        self._bytes_up += len(data)
                    else:
                        self._bytes_down += len(data)
        except (asyncio.CancelledError, asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            try:
                if dst.can_write_eof():
                    dst.write_eof()
            except (OSError, RuntimeError):
                pass

    async def _handle_connect(
        self,
        target: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        if target.startswith("[") and "]:" in target:
            host_part, port_part = target[1:].split("]:", 1)
        elif ":" in target:
            host_part, port_part = target.rsplit(":", 1)
        else:
            await self._send_simple_response(client_writer, "400 Bad Request", b"Bad CONNECT target\n")
            return
        try:
            port = int(port_part)
        except ValueError:
            await self._send_simple_response(client_writer, "400 Bad Request", b"Invalid port\n")
            return
        if not (1 <= port <= 65535):
            await self._send_simple_response(client_writer, "400 Bad Request", b"Invalid port\n")
            return
        if (
            not self.allow_all_ports
            and not self.allow_private_targets
            and port not in self.allowed_connect_ports
        ):
            await self._send_simple_response(client_writer, "403 Forbidden", b"Port not allowed\n")
            return

        ok, detail = await self._resolve_and_validate_target(host_part, port)
        if not ok:
            code = "403 Forbidden" if "Forbidden" in detail else "502 Bad Gateway"
            await self._send_simple_response(client_writer, code, (detail + "\n").encode("utf-8"))
            return
        pinned_ip = detail

        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(pinned_ip, port), timeout=_CONNECT_TIMEOUT
            )
            self._set_tcp_nodelay(up_writer)
        except Exception:
            await self._send_simple_response(client_writer, "502 Bad Gateway", b"Upstream connect failed\n")
            return

        try:
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()
            with self._lock:
                self._active_connections += 1
                self._total_connections += 1
            t_up = asyncio.create_task(self._pipe(client_reader, up_writer, True))
            t_down = asyncio.create_task(self._pipe(up_reader, client_writer, False))
            await asyncio.gather(t_up, t_down, return_exceptions=True)
        finally:
            with self._lock:
                self._active_connections = max(0, self._active_connections - 1)
            up_writer.close()
            try:
                await up_writer.wait_closed()
            except Exception:
                pass

    async def _handle_http_forward(
        self,
        method: str,
        target: str,
        version: str,
        headers: list[tuple[str, str]],
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        parsed = urllib.parse.urlsplit(target)
        if parsed.scheme.lower() != "http" or not parsed.hostname:
            await self._send_simple_response(client_writer, "400 Bad Request", b"Unsupported proxy URL\n")
            return
        port = parsed.port or 80
        ok, detail = await self._resolve_and_validate_target(parsed.hostname, port)
        if not ok:
            code = "403 Forbidden" if "Forbidden" in detail else "502 Bad Gateway"
            await self._send_simple_response(client_writer, code, (detail + "\n").encode("utf-8"))
            return
        pinned_ip = detail

        content_length = 0
        out_headers: list[str] = []
        has_host = False
        for k, v in headers:
            low = k.lower()
            if low in _HOP_BY_HOP_HEADERS or low == "connection":
                continue
            if low == "host":
                has_host = True
            if low == "content-length":
                try:
                    content_length = max(0, int(v))
                except ValueError:
                    content_length = 0
            out_headers.append(f"{k}: {v}")
        if not has_host:
            host_hdr = _format_host_for_url(parsed.hostname)
            if port != 80:
                host_hdr = f"{host_hdr}:{port}"
            out_headers.append(f"Host: {host_hdr}")
        out_headers.append("Connection: close")

        rel_path = parsed.path or "/"
        if parsed.query:
            rel_path = f"{rel_path}?{parsed.query}"

        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(pinned_ip, port), timeout=_CONNECT_TIMEOUT
            )
            self._set_tcp_nodelay(up_writer)
        except Exception:
            await self._send_simple_response(client_writer, "502 Bad Gateway", b"Upstream connect failed\n")
            return

        try:
            req_head = (f"{method} {rel_path} {version}\r\n" + "\r\n".join(out_headers) + "\r\n\r\n").encode(
                "latin-1", errors="replace"
            )
            up_writer.write(req_head)
            remaining = content_length
            while remaining > 0:
                chunk = await asyncio.wait_for(
                    client_reader.read(min(_RELAY_CHUNK, remaining)), timeout=_IDLE_TIMEOUT
                )
                if not chunk:
                    break
                up_writer.write(chunk)
                remaining -= len(chunk)
                with self._lock:
                    self._bytes_up += len(chunk)
            await up_writer.drain()

            with self._lock:
                self._active_connections += 1
                self._total_connections += 1
            await self._pipe(up_reader, client_writer, False)
        finally:
            with self._lock:
                self._active_connections = max(0, self._active_connections - 1)
            up_writer.close()
            try:
                await up_writer.wait_closed()
            except Exception:
                pass

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self._set_tcp_nodelay(writer)
        sem = self._conn_sem
        acquired = False
        try:
            peer = writer.get_extra_info("peername")
            peer_ip_str = str(peer[0]) if isinstance(peer, tuple) and peer else ""
            try:
                if peer_ip_str:
                    ip_obj = ipaddress.ip_address(peer_ip_str)
                    if not (ip_obj.is_private or ip_obj.is_loopback):
                        return
            except ValueError:
                return

            if sem is not None:
                try:
                    await asyncio.wait_for(sem.acquire(), timeout=0.05)
                    acquired = True
                except asyncio.TimeoutError:
                    await self._send_simple_response(
                        writer, "503 Service Unavailable", b"Too many connections\n"
                    )
                    return

            parsed = await self._read_headers(reader)
            if parsed is None:
                return
            req_line, headers = parsed
            parts = req_line.split(" ", 2)
            if len(parts) != 3:
                await self._send_simple_response(writer, "400 Bad Request", b"Malformed request\n")
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]
            if peer_ip_str and peer_ip_str != "127.0.0.1":
                self._record_client(peer_ip_str)

            # Mobile helper page & PAC endpoint
            if method in ("GET", "HEAD") and not target.lower().startswith("http://"):
                clean_path = target.split("?", 1)[0].lower()
                if clean_path in ("/", "/index.html", "/setup"):
                    pac_host = self._pick_pac_host(headers)
                    with self._lock:
                        cur_mode = self.mode
                        cur_port = self._actual_port or self.port
                        dom_count = len(self._proxy_domains)
                    tg_cfg: Optional[dict[str, Any]] = None
                    try:
                        from . import tg_proxy as tg

                        loaded = tg.load_tg_config()
                        if isinstance(loaded, dict):
                            tg_cfg = loaded
                    except Exception:
                        tg_cfg = None
                    page_html = build_helper_html(
                        pac_host,
                        cur_port,
                        mode=cur_mode,
                        domain_count=dom_count,
                        tg_cfg=tg_cfg,
                    )
                    await self._send_simple_response(
                        writer,
                        "200 OK",
                        page_html.encode("utf-8"),
                        content_type="text/html; charset=utf-8",
                        extra_headers=["Cache-Control: no-cache"],
                        head_only=(method == "HEAD"),
                    )
                    return
                if clean_path in ("/proxy.pac", "/wpad.dat"):
                    pac_host = self._pick_pac_host(headers)
                    with self._lock:
                        p_doms = list(self._proxy_domains)
                        e_doms = list(self._exclude_domains)
                        cur_mode = self.mode
                        cur_port = self._actual_port or self.port
                        self._pac_requests += 1
                    pac_text = build_pac_script(
                        pac_host,
                        cur_port,
                        mode=cur_mode,
                        proxy_domains=p_doms,
                        exclude_domains=e_doms,
                    )
                    await self._send_simple_response(
                        writer,
                        "200 OK",
                        pac_text.encode("utf-8"),
                        content_type="application/x-ns-proxy-autoconfig; charset=utf-8",
                        extra_headers=["Cache-Control: no-cache"],
                        head_only=(method == "HEAD"),
                    )
                    return
                await self._send_simple_response(writer, "404 Not Found", b"Not Found\n")
                return

            if method == "CONNECT":
                await self._handle_connect(target, reader, writer)
            else:
                await self._handle_http_forward(method, target, version, headers, reader, writer)
        except Exception:
            pass
        finally:
            if acquired and sem is not None:
                sem.release()
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class LanProxyDialog(QDialog):
    """Dark-themed setup wizard for YouTube / Zapret Wi-Fi proxy (HTTP + PAC)."""

    def __init__(
        self,
        server: LanHttpProxyServer,
        zdir: str = "",
        port: int = 8888,
        mode: str = "zapret_lists",
        on_start: Optional[Callable[[int, str], tuple[bool, str]]] = None,
        on_stop: Optional[Callable[[], tuple[bool, str]]] = None,
        on_open_firewall: Optional[Callable[[int], tuple[bool, str]]] = None,
        check_status: Optional[Callable[[int, str], dict[str, Any]]] = None,
        is_admin: Optional[bool] = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._server = server
        self._zdir = zdir
        self._port = int(port)
        self._mode = "all" if mode == "all" else "zapret_lists"
        self._on_start = on_start
        self._on_stop = on_stop
        self._on_open_firewall = on_open_firewall
        self._check_status = check_status
        self._is_admin = bool(bk.is_admin() if is_admin is None else is_admin)
        self._current_pac_url = ""
        self._current_helper_url = ""

        self.setWindowTitle("YouTube / Zapret по Wi-Fi (HTTP + PAC)")
        self.setMinimumWidth(640)
        self.setStyleSheet(
            """
            QDialog { background-color: #090B0E; color: #F3F6FA; }
            QLabel#DialogTitle { font-size: 16px; font-weight: 700; color: #FFFFFF; }
            QLabel#SectionTitle { font-size: 12px; font-weight: 600; color: #F3F6FA; }
            QLabel#MutedText { font-size: 12px; color: #8B97A8; }
            QLabel#StateBadge {
                background-color: #161C25; border: 1px solid #263142;
                border-radius: 7px; padding: 3px 9px; font-size: 11px;
                color: #D2DCE8; font-weight: 600;
            }
            QLabel#QrFrame {
                background-color: #FFFFFF; border: 2px solid #202733;
                border-radius: 12px; padding: 6px;
            }
            QFrame#ChecksBox, QFrame#ManualBox, QFrame#StepsBox {
                background-color: #12161D; border: 1px solid #202733; border-radius: 10px;
            }
            QComboBox, QLineEdit {
                background-color: #0D1016; border: 1px solid #252E3C;
                border-radius: 8px; padding: 6px 10px; color: #F3F6FA;
            }
            QLineEdit#UriEdit, QLineEdit#MonoEdit {
                font-family: "Cascadia Code", "Consolas", monospace; font-size: 11px;
            }
            QPushButton {
                background-color: #181E28; border: 1px solid #283242;
                border-radius: 9px; padding: 7px 12px; color: #EDF2F7; font-weight: 500;
            }
            QPushButton:hover { background-color: #202836; border-color: #39485E; }
            QPushButton:disabled { background-color: #12161E; color: #556173; border-color: #1C222D; }
            QPushButton#SmallCopyBtn { padding: 5px 10px; font-size: 11px; min-width: 50px; }
            QPushButton#PrimaryBtn {
                background-color: #10B981; border: 1px solid #34D399;
                color: #04130D; font-weight: 700;
            }
            QPushButton#PrimaryBtn:hover { background-color: #18CC8F; }
            QPushButton#DangerBtn {
                background-color: rgba(239, 68, 68, 0.16); border: 1px solid rgba(248, 113, 113, 0.45);
                color: #FCA5A5; font-weight: 600;
            }
            QPushButton#DangerBtn:hover { background-color: rgba(239, 68, 68, 0.28); }
            """
        )

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(12)

        # Header
        hdr = QHBoxLayout()
        title = QLabel("YouTube / Zapret по Wi-Fi (HTTP + PAC)")
        title.setObjectName("DialogTitle")
        hdr.addWidget(title, 1)
        self.lbl_state_badge = QLabel("Выключен")
        self.lbl_state_badge.setObjectName("StateBadge")
        hdr.addWidget(self.lbl_state_badge)
        lay.addLayout(hdr)

        # Readiness checklist card
        checks_box = QFrame()
        checks_box.setObjectName("ChecksBox")
        cl = QVBoxLayout(checks_box)
        cl.setContentsMargins(12, 10, 12, 10)
        cl.setSpacing(5)
        self.lbl_chk_proxy = QLabel()
        self.lbl_chk_fw = QLabel()
        self.lbl_chk_zapret = QLabel()
        for lbl in (self.lbl_chk_proxy, self.lbl_chk_fw, self.lbl_chk_zapret):
            lbl.setWordWrap(True)
            lbl.setStyleSheet("font-size: 12px; color: #8B97A8;")
            cl.addWidget(lbl)

        btn_row = QHBoxLayout()
        btn_row.setContentsMargins(0, 4, 0, 0)
        btn_row.setSpacing(8)
        self.btn_start_proxy = QPushButton("Включить раздачу (Прокси + Брандмауэр)")
        self.btn_start_proxy.setObjectName("PrimaryBtn")
        self.btn_start_proxy.clicked.connect(self._handle_start)
        self.btn_stop_proxy = QPushButton("Остановить")
        self.btn_stop_proxy.setObjectName("DangerBtn")
        self.btn_stop_proxy.clicked.connect(self._handle_stop)
        self.btn_recheck = QPushButton("Проверить")
        self.btn_recheck.clicked.connect(self._refresh_all)
        btn_row.addWidget(self.btn_start_proxy, 1)
        btn_row.addWidget(self.btn_stop_proxy)
        btn_row.addWidget(self.btn_recheck)
        cl.addLayout(btn_row)
        lay.addWidget(checks_box)

        # Config row
        cfg_row = QHBoxLayout()
        cfg_row.setSpacing(8)
        self.ip_combo = QComboBox()
        ips = tg_lan.get_local_lan_ips()
        try:
            entries_map = dict(tg_lan.get_local_lan_entries())
        except Exception:
            entries_map = {}
        if ips:
            for ip in ips:
                adapter = str(entries_map.get(ip) or "").strip()
                display = f"{ip}  ·  {adapter}" if adapter else ip
                self.ip_combo.addItem(display, ip)
        else:
            self.ip_combo.addItem("127.0.0.1", "127.0.0.1")
        self.ip_combo.currentTextChanged.connect(lambda _t: self._update_outputs())

        self.edit_port = QLineEdit(str(self._port))
        self.edit_port.setFixedWidth(74)
        self.edit_port.setToolTip("Порт HTTP + PAC прокси (1024–65535)")
        self.edit_port.textChanged.connect(lambda _t: self._update_outputs())

        self.combo_mode = QComboBox()
        self.combo_mode.addItem("Только YouTube и списки Zapret (PAC)", "zapret_lists")
        self.combo_mode.addItem("Весь трафик", "all")
        self.combo_mode.setCurrentIndex(max(0, self.combo_mode.findData(self._mode)))
        self.combo_mode.currentIndexChanged.connect(self._on_mode_changed)

        cfg_row.addWidget(QLabel("IP:"))
        cfg_row.addWidget(self.ip_combo, 1)
        cfg_row.addWidget(QLabel("Порт:"))
        cfg_row.addWidget(self.edit_port)
        cfg_row.addWidget(self.combo_mode)
        lay.addLayout(cfg_row)

        # Middle 2-column row: QR left, Manual + Steps right
        mid_row = QHBoxLayout()
        mid_row.setSpacing(14)

        left_col = QVBoxLayout()
        left_col.setSpacing(8)
        self.qr_label = QLabel()
        self.qr_label.setObjectName("QrFrame")
        self.qr_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.qr_label.setFixedSize(224, 224)
        qr_wrap = QHBoxLayout()
        qr_wrap.addStretch()
        qr_wrap.addWidget(self.qr_label)
        qr_wrap.addStretch()
        left_col.addLayout(qr_wrap)

        self.lbl_qr_hint = QLabel("Камера телефона откроет страницу с кнопками копирования")
        self.lbl_qr_hint.setObjectName("MutedText")
        self.lbl_qr_hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_qr_hint.setWordWrap(True)
        self.lbl_qr_hint.setFixedWidth(224)
        hint_wrap = QHBoxLayout()
        hint_wrap.addStretch()
        hint_wrap.addWidget(self.lbl_qr_hint)
        hint_wrap.addStretch()
        left_col.addLayout(hint_wrap)

        self.pac_url_edit = QLineEdit()
        self.pac_url_edit.setObjectName("UriEdit")
        self.pac_url_edit.setReadOnly(True)
        left_col.addWidget(self.pac_url_edit)

        self.btn_copy_pac = QPushButton("Скопировать PAC URL")
        self.btn_copy_pac.setObjectName("PrimaryBtn")
        self.btn_copy_pac.clicked.connect(self._copy_pac_url)
        left_col.addWidget(self.btn_copy_pac)
        left_col.addStretch()
        mid_row.addLayout(left_col, 0)

        right_col = QVBoxLayout()
        right_col.setSpacing(10)

        manual_box = QFrame()
        manual_box.setObjectName("ManualBox")
        ml = QVBoxLayout(manual_box)
        ml.setContentsMargins(12, 10, 12, 10)
        ml.setSpacing(7)
        m_title = QLabel("Вручную (для Wi-Fi настроек устройства)")
        m_title.setObjectName("SectionTitle")
        ml.addWidget(m_title)

        def _make_row(caption: str) -> tuple[QLineEdit, QPushButton]:
            row = QHBoxLayout()
            row.setSpacing(6)
            lbl = QLabel(caption)
            lbl.setObjectName("MutedText")
            lbl.setFixedWidth(54)
            edit = QLineEdit()
            edit.setObjectName("MonoEdit")
            edit.setReadOnly(True)
            btn = QPushButton("Коп.")
            btn.setObjectName("SmallCopyBtn")
            row.addWidget(lbl)
            row.addWidget(edit, 1)
            row.addWidget(btn)
            ml.addLayout(row)
            return edit, btn

        self.edit_manual_host, self.btn_copy_host = _make_row("Сервер")
        self.edit_manual_port, self.btn_copy_port = _make_row("Порт")
        self.edit_manual_pac, self.btn_copy_pac_small = _make_row("PAC URL")
        self.btn_copy_host.clicked.connect(
            lambda: self._copy_field(self.edit_manual_host.text(), self.btn_copy_host)
        )
        self.btn_copy_port.clicked.connect(
            lambda: self._copy_field(self.edit_manual_port.text(), self.btn_copy_port)
        )
        self.btn_copy_pac_small.clicked.connect(
            lambda: self._copy_field(self.edit_manual_pac.text(), self.btn_copy_pac_small)
        )
        right_col.addWidget(manual_box)

        steps_box = QFrame()
        steps_box.setObjectName("StepsBox")
        sl = QVBoxLayout(steps_box)
        sl.setContentsMargins(12, 10, 12, 10)
        sl.setSpacing(5)
        st_title = QLabel("Как подключить устройства (один раз):")
        st_title.setObjectName("SectionTitle")
        st_text = QLabel(
            "• iPhone / iPad: Настройки → Wi-Fi → (i) → Настройка прокси → Авто → вставьте PAC URL.\n"
            "• Android: Настройки Wi-Fi → Изменить сеть → Расширенные → Прокси → Авто (PAC) или Вручную (Сервер + Порт).\n"
            "• Smart TV / ПК: укажите Сервер и Порт в настройках HTTP-прокси (или PAC URL в системе)."
        )
        st_text.setWordWrap(True)
        st_text.setObjectName("MutedText")
        sl.addWidget(st_title)
        sl.addWidget(st_text)
        right_col.addWidget(steps_box)
        right_col.addStretch()
        mid_row.addLayout(right_col, 1)
        lay.addLayout(mid_row)

        # Footer
        self.lbl_stats = QLabel("")
        self.lbl_stats.setObjectName("MutedText")
        self.lbl_stats.setWordWrap(True)
        lay.addWidget(self.lbl_stats)

        self.lbl_status_msg = QLabel("")
        self.lbl_status_msg.setObjectName("MutedText")
        self.lbl_status_msg.setWordWrap(True)
        lay.addWidget(self.lbl_status_msg)

        bottom = QHBoxLayout()
        self.btn_firewall = QPushButton("Открыть порт в Брандмауэре Windows")
        self.btn_firewall.setEnabled(self._on_open_firewall is not None or self._is_admin)
        self.btn_firewall.clicked.connect(self._handle_firewall)
        bottom.addWidget(self.btn_firewall)
        bottom.addStretch()
        self.btn_close = QPushButton("Закрыть")
        self.btn_close.clicked.connect(self.accept)
        bottom.addWidget(self.btn_close)
        lay.addLayout(bottom)

        self._update_outputs()
        self._refresh_all()

        self._stats_timer = QTimer(self)
        self._stats_timer.setInterval(1500)
        self._stats_timer.timeout.connect(self._refresh_stats_only)
        self._stats_timer.start()

    def done(self, r: int) -> None:
        if hasattr(self, "_stats_timer"):
            self._stats_timer.stop()
        super().done(r)

    def closeEvent(self, event: Any) -> None:
        if hasattr(self, "_stats_timer"):
            self._stats_timer.stop()
        super().closeEvent(event)

    def _selected_ip(self) -> str:
        text = self.ip_combo.currentText().strip()
        if "·" in text:
            return text.split("·", 1)[0].strip() or "127.0.0.1"
        return text or "127.0.0.1"

    def _parsed_port(self) -> int:
        raw = self.edit_port.text().strip()
        try:
            val = int(raw)
            if 1024 <= val <= 65535:
                return val
        except ValueError:
            pass
        return self._port

    def _copy_field(self, value: str, button: QPushButton) -> None:
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(value)
        for btn in (self.btn_copy_host, self.btn_copy_port, self.btn_copy_pac_small):
            btn.setText("Коп.")
        button.setText("✓")

    def _copy_pac_url(self) -> None:
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(self._current_pac_url)
        self.btn_copy_pac.setText("Скопировано")

    def _on_mode_changed(self) -> None:
        self._mode = str(self.combo_mode.currentData() or "zapret_lists")
        if self._server.is_running():
            self._server.update_config(mode=self._mode, zdir=self._zdir)
        self._refresh_all()

    def _update_outputs(self) -> None:
        ip = self._selected_ip()
        port = self._parsed_port()
        host_fmt = _format_host_for_url(ip)
        helper_url = f"http://{host_fmt}:{port}/"
        pac_url = f"http://{host_fmt}:{port}/proxy.pac"
        self._current_helper_url = helper_url
        self._current_pac_url = pac_url
        self.pac_url_edit.setText(pac_url)
        self.pac_url_edit.setCursorPosition(0)
        self.qr_label.setPixmap(render_qr_pixmap(helper_url, size=208, border=4, ecc="M"))
        self.edit_manual_host.setText(ip)
        self.edit_manual_host.setCursorPosition(0)
        self.edit_manual_port.setText(str(port))
        self.edit_manual_pac.setText(pac_url)
        self.edit_manual_pac.setCursorPosition(0)
        self.btn_copy_pac.setText("Скопировать PAC URL")
        for btn in (self.btn_copy_host, self.btn_copy_port, self.btn_copy_pac_small):
            btn.setText("Коп.")

    def _refresh_all(self) -> None:
        port = self._parsed_port()
        mode = str(self.combo_mode.currentData() or self._mode)
        if self._check_status is not None:
            info = self._check_status(port, mode)
            stats = info.get("stats") or self._server.get_stats()
            fw_ok = bool(info.get("firewall_ok", False))
            zapret_ok = bool(info.get("zapret_running", False))
        else:
            stats = self._server.get_stats()
            fw_ok, _ = is_lan_proxy_firewall_rule_present(port)
            zapret_ok = bk.query_service_state("zapret") == "RUNNING"

        ok_style = "font-size: 12px; color: #4ADE80; font-weight: 500;"
        bad_style = "font-size: 12px; color: #FCA5A5;"
        warn_style = "font-size: 12px; color: #FCD34D;"

        if stats.running:
            self.lbl_state_badge.setText(f"Работает · :{stats.port}")
            self.lbl_state_badge.setStyleSheet(
                "background-color: #0E2720; border: 1px solid #1E5C47; "
                "border-radius: 7px; padding: 3px 9px; font-size: 11px; color: #6EE7B7; font-weight: 600;"
            )
            self.lbl_chk_proxy.setText(f"✓ Прокси слушает 0.0.0.0:{stats.port} (доменов в PAC: {stats.domain_count})")
            self.lbl_chk_proxy.setStyleSheet(ok_style)
            self.btn_start_proxy.setVisible(False)
            self.btn_stop_proxy.setVisible(True)
        else:
            self.lbl_state_badge.setText("Выключен")
            self.lbl_state_badge.setStyleSheet(
                "background-color: #161C25; border: 1px solid #263142; "
                "border-radius: 7px; padding: 3px 9px; font-size: 11px; color: #D2DCE8; font-weight: 600;"
            )
            self.lbl_chk_proxy.setText("✗ Wi-Fi прокси не запущен")
            self.lbl_chk_proxy.setStyleSheet(bad_style)
            self.btn_start_proxy.setVisible(True)
            self.btn_stop_proxy.setVisible(False)

        if fw_ok:
            self.lbl_chk_fw.setText(f"✓ Брандмауэр Windows: порт TCP {port} открыт (localsubnet)")
            self.lbl_chk_fw.setStyleSheet(ok_style)
        else:
            self.lbl_chk_fw.setText(f"✗ Брандмауэр Windows: правило для TCP {port} не найдено")
            self.lbl_chk_fw.setStyleSheet(bad_style)

        if zapret_ok:
            self.lbl_chk_zapret.setText("✓ Служба Zapret работает — обход YouTube активен")
            self.lbl_chk_zapret.setStyleSheet(ok_style)
        else:
            self.lbl_chk_zapret.setText("⚠ Служба Zapret не запущена (трафик пойдёт без обхода)")
            self.lbl_chk_zapret.setStyleSheet(warn_style)

        clients = ", ".join(stats.recent_clients[:4]) if stats.recent_clients else "—"
        self.lbl_stats.setText(self._format_stats_line(stats, clients=clients))

    def _format_stats_line(self, stats: LanProxyStats, clients: Optional[str] = None) -> str:
        if clients is None:
            clients = ", ".join(stats.recent_clients[:4]) if stats.recent_clients else "—"
        return (
            f"Активно: {stats.active_connections}  •  Всего: {stats.total_connections}  •  "
            f"PAC-запросов: {stats.pac_requests}  •  ↑{format_bytes(stats.bytes_up)} ↓{format_bytes(stats.bytes_down)}  •  "
            f"Клиенты: {clients}"
        )

    def _refresh_stats_only(self) -> None:
        if self._check_status is not None:
            return
        stats = self._server.get_stats()
        self.lbl_stats.setText(self._format_stats_line(stats))

    def _handle_start(self) -> None:
        raw = self.edit_port.text().strip()
        try:
            port = int(raw)
            if not (1024 <= port <= 65535):
                raise ValueError
        except ValueError:
            self.lbl_status_msg.setStyleSheet("color: #F87171; font-size: 12px;")
            self.lbl_status_msg.setText("Укажите корректный порт (1024–65535).")
            return
        mode = str(self.combo_mode.currentData() or "zapret_lists")
        self._port = port
        self._mode = mode
        self.btn_start_proxy.setEnabled(False)
        QApplication.processEvents()
        try:
            if self._on_start is not None:
                ok, msg = self._on_start(port, mode)
            else:
                ok, msg = self._server.start(port=port, mode=mode, zdir=self._zdir)
            color = "#4ADE80" if ok else "#F87171"
            self.lbl_status_msg.setStyleSheet(f"color: {color}; font-size: 12px;")
            self.lbl_status_msg.setText(msg)
        finally:
            self.btn_start_proxy.setEnabled(True)
        self._update_outputs()
        self._refresh_all()

    def _handle_stop(self) -> None:
        if self._on_stop is not None:
            ok, msg = self._on_stop()
        else:
            self._server.stop()
            ok, msg = True, "Wi-Fi прокси остановлен."
        color = "#4ADE80" if ok else "#F87171"
        self.lbl_status_msg.setStyleSheet(f"color: {color}; font-size: 12px;")
        self.lbl_status_msg.setText(msg)
        self._refresh_all()

    def _handle_firewall(self) -> None:
        port = self._parsed_port()
        if self._on_open_firewall is not None:
            ok, msg = self._on_open_firewall(port)
        else:
            ok, msg = ensure_lan_proxy_firewall_rule(port)
        color = "#4ADE80" if ok else "#F87171"
        self.lbl_status_msg.setStyleSheet(f"color: {color}; font-size: 12px;")
        self.lbl_status_msg.setText(msg)
        self._refresh_all()
