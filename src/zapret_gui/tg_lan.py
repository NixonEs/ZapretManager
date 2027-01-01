from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

import psutil
from PySide6.QtCore import Qt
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
from .qr_code import render_qr_pixmap

FIREWALL_RULE_NAME = "ZapretManager TG Proxy LAN"
_TUN_SUBNET = ipaddress.IPv4Network("172.29.252.0/24")
_VIRTUAL_IFACE_TOKENS = (
    "vethernet",
    "wsl",
    "hyper-v",
    "docker",
    "vmware",
    "virtualbox",
    "vbox",
    "vgate",
    "wintun",
    "wireguard",
    "amnezia",
    "tailscale",
    "zerotier",
    "radmin",
    "hamachi",
    "openvpn",
)
_UNSAFE_URL_CHARS = re.compile(r"[\s\"'\r\n\x00&?#]")


def _detect_primary_outbound_ip() -> Optional[str]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.2)
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            return str(ip) if ip else None
    except OSError:
        return None


_WIFI_IFACE_TOKENS = ("беспроводн", "wi-fi", "wifi", "wlan")


def _format_iface_label(iface: str) -> str:
    clean = str(iface or "").strip()
    if not clean:
        return ""
    low = clean.lower()
    if any(tok in low for tok in _WIFI_IFACE_TOKENS) and not low.startswith("wi-fi"):
        return f"Wi-Fi ({clean})"
    return clean


def get_local_lan_entries() -> list[tuple[str, str]]:
    """Return active private IPv4 LAN entries as ``(ip, adapter_label)``.

    Excludes loopback, link-local, and TUN subnet. Physical adapters are preferred
    over virtual ones, and the primary outbound IP is placed first.
    """
    stats: dict[str, Any] = {}
    try:
        stats = psutil.net_if_stats()
    except Exception:
        stats = {}

    found_physical: list[tuple[str, str]] = []
    found_virtual: list[tuple[str, str]] = []
    seen: set[str] = set()
    for iface, addrs in (psutil.net_if_addrs() or {}).items():
        if iface in stats and not getattr(stats[iface], "isup", True):
            continue
        low_iface = str(iface or "").lower()
        is_virtual = any(tok in low_iface for tok in _VIRTUAL_IFACE_TOKENS)
        label = _format_iface_label(str(iface or ""))
        for snic in addrs:
            if getattr(snic, "family", None) != socket.AF_INET:
                continue
            raw_addr = str(getattr(snic, "address", "") or "").strip()
            if not raw_addr or raw_addr in seen:
                continue
            try:
                ip = ipaddress.IPv4Address(raw_addr)
            except ipaddress.AddressValueError:
                continue
            if not ip.is_private:
                continue
            if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
                continue
            if ip in _TUN_SUBNET:
                continue
            seen.add(raw_addr)
            entry = (raw_addr, label)
            if is_virtual:
                found_virtual.append(entry)
            else:
                found_physical.append(entry)

    found = found_physical if found_physical else found_virtual
    primary = _detect_primary_outbound_ip()
    if primary:
        for idx, (ip_addr, _) in enumerate(found):
            if ip_addr == primary:
                found.insert(0, found.pop(idx))
                break

    return found


def get_local_lan_ips() -> list[str]:
    """Return active private IPv4 LAN addresses, excluding loopback, link-local, and TUN subnet.

    The primary outbound IP (determined via a non-sending UDP socket connect) is placed first.
    """
    return [ip for ip, _ in get_local_lan_entries()]


def _validate_port_value(port: Any) -> int:
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("Порт должен быть целым числом от 1 до 65535.")
    if not (1 <= port <= 65535):
        raise ValueError(f"Недопустимый порт: {port}. Ожидается значение 1–65535.")
    return port


def build_lan_tg_proxy_url(
    cfg: dict[str, Any],
    lan_ip: Optional[str] = None,
    scheme: str = "tg",
) -> tuple[str, str]:
    """Build a ``tg://proxy`` or ``https://t.me/proxy`` link reachable over the local Wi-Fi LAN.

    Returns ``(url, effective_ip)``. Raises ``ValueError`` if port is invalid.
    """
    raw_port = cfg.get("port", 1443)
    port = _validate_port_value(raw_port)

    candidate = str(lan_ip or "").strip()
    if candidate in ("", "0.0.0.0", "::", "::0"):
        ips = get_local_lan_ips()
        candidate = ips[0] if ips else "127.0.0.1"

    if _UNSAFE_URL_CHARS.search(candidate):
        raise ValueError(f"Некорректный адрес сервера: {candidate!r}")

    secret = str(cfg.get("secret") or "").strip()
    if _UNSAFE_URL_CHARS.search(secret):
        raise ValueError("Секретный ключ TG Proxy содержит недопустимые символы.")

    prefix = "https://t.me/proxy" if scheme == "https" else "tg://proxy"
    url = f"{prefix}?server={candidate}&port={port}&secret=dd{secret}"
    return url, candidate


def _decode_console_output(data: Any) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data.strip()
    if isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
        try:
            return raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            return raw.decode("oem", errors="replace").strip()
    return str(data).strip()


def _run_netsh(args: list[str]) -> tuple[int, str, str]:
    netsh_exe = bk._system_exe("netsh.exe")
    proc = subprocess.run(
        [netsh_exe, *args],
        capture_output=True,
        timeout=10,
        creationflags=bk.CREATE_NO_WINDOW,
    )
    return (
        int(proc.returncode),
        _decode_console_output(proc.stdout),
        _decode_console_output(proc.stderr),
    )


def _is_rule_not_found_output(text: str) -> bool:
    low = (text or "").lower()
    return (
        "no rules match" in low
        or "не найдено ни одного правила" in low
        or "правила не найдены" in low
        or "нет правил" in low
    )


def ensure_tg_firewall_rule(port: int) -> tuple[bool, str]:
    """Create (or replace) the Windows Firewall rule allowing TCP ``port`` on Private networks."""
    try:
        valid_port = _validate_port_value(port)
    except ValueError as exc:
        return False, str(exc)

    try:
        # Remove previous rule first so changing port replaces it instead of duplicating.
        _run_netsh(
            [
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={FIREWALL_RULE_NAME}",
            ]
        )
        rc, out, err = _run_netsh(
            [
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={FIREWALL_RULE_NAME}",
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
            f"Правило «{FIREWALL_RULE_NAME}» добавлено: "
            f"входящий TCP {valid_port} (только локальная подсеть)."
        )
    detail = err or out or f"код {rc}"
    return False, f"Не удалось добавить правило Брандмауэра Windows: {detail}"


def remove_tg_firewall_rule() -> tuple[bool, str]:
    """Remove the ``ZapretManager TG Proxy LAN`` Windows Firewall rule if present."""
    try:
        rc, out, err = _run_netsh(
            [
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={FIREWALL_RULE_NAME}",
            ]
        )
    except subprocess.TimeoutExpired:
        return False, "Превышено время ожидания ответа netsh.exe."
    except Exception as exc:
        return False, f"Ошибка запуска netsh.exe: {exc}"

    combined = f"{out} {err}".strip()
    if rc == 0 or _is_rule_not_found_output(combined):
        return True, f"Правило «{FIREWALL_RULE_NAME}» удалено (или не существовало)."
    return False, f"Не удалось удалить правило Брандмауэра Windows: {combined or f'код {rc}'}"


_FW_ENABLED_RE = re.compile(r"(?im)^\s*(?:Enabled|Включ[её]но?)\s*:\s*(.+?)\s*$")
_FW_ACTION_RE = re.compile(r"(?im)^\s*(?:Action|Действие)\s*:\s*(.+?)\s*$")
_FW_LOCALPORT_RE = re.compile(r"(?im)^\s*(?:LocalPort|Локальный порт)\s*:\s*(.+?)\s*$")
_FW_BLOCK_SPLIT_RE = re.compile(r"(?im)(?=^\s*(?:Rule Name|Имя правила)\s*:)")


def is_tg_firewall_rule_present(port: int) -> tuple[bool, str]:
    """Check whether the ``ZapretManager TG Proxy LAN`` rule is enabled, allows, and opens ``port``."""
    try:
        valid_port = _validate_port_value(port)
    except ValueError as exc:
        return False, str(exc)

    try:
        rc, out, err = _run_netsh(
            [
                "advfirewall",
                "firewall",
                "show",
                "rule",
                f"name={FIREWALL_RULE_NAME}",
            ]
        )
    except subprocess.TimeoutExpired:
        return False, "Превышено время ожидания ответа netsh.exe."
    except Exception as exc:
        return False, f"Ошибка запуска netsh.exe: {exc}"

    if rc != 0 or _is_rule_not_found_output(f"{out} {err}"):
        return False, "Правило Брандмауэра не найдено."

    port_str = str(valid_port)
    blocks = [b for b in _FW_BLOCK_SPLIT_RE.split(out or "") if b.strip()]
    if not blocks:
        blocks = [out or ""]

    for block in blocks:
        m_en = _FW_ENABLED_RE.search(block)
        m_ac = _FW_ACTION_RE.search(block)
        m_pt = _FW_LOCALPORT_RE.search(block)
        if not (m_en and m_ac and m_pt):
            continue
        is_enabled = m_en.group(1).strip().lower() in ("yes", "да", "true")
        is_allow = m_ac.group(1).strip().lower() in ("allow", "разрешить")
        tokens = {tok.strip().lower() for tok in re.split(r"[,\s]+", m_pt.group(1).strip()) if tok.strip()}
        port_ok = port_str in tokens or "any" in tokens or "любой" in tokens
        if is_enabled and is_allow and port_ok:
            return True, f"Правило «{FIREWALL_RULE_NAME}» активно (TCP {valid_port})."

    return False, f"Правило Брандмауэра не открывает порт TCP {valid_port}."


def check_lan_tcp_reachable(ip: str, port: int, timeout: float = 0.25) -> bool:
    """Attempt a short TCP connection to ``(ip, port)`` to verify LAN socket reachability."""
    clean_ip = str(ip or "").strip()
    if clean_ip in ("", "0.0.0.0", "::", "::0"):
        return False
    try:
        valid_port = _validate_port_value(port)
    except ValueError:
        return False
    try:
        with socket.create_connection((clean_ip, valid_port), timeout=timeout):
            return True
    except OSError:
        return False


@dataclass
class TgLanCheckStatus:
    proxy_running: bool
    listening_lan: bool
    cfg_host_lan: bool
    firewall_ok: bool
    firewall_detail: str
    tcp_reachable: bool
    bound_addresses: list[str] = field(default_factory=list)
    port: int = 1443
    lan_ip: str = ""

    @property
    def ready(self) -> bool:
        return bool(self.proxy_running and self.listening_lan and self.firewall_ok and self.tcp_reachable)


def inspect_tg_lan_readiness(
    cfg: dict[str, Any],
    lan_ip: str = "",
    check_firewall: bool = True,
    check_tcp: bool = True,
) -> TgLanCheckStatus:
    """Inspect TG WS Proxy LAN binding, Windows Firewall rule, and optional local TCP reachability."""
    from . import tg_proxy as tg

    try:
        port = _validate_port_value(cfg.get("port", 1443))
    except ValueError:
        port = 1443

    cfg_host = str(cfg.get("host") or "127.0.0.1").strip()
    cfg_host_lan = cfg_host in ("0.0.0.0", "::", "::0")
    clean_ip = str(lan_ip or "").strip()

    pids = [pid for pid, _ in tg.get_tg_pids()]
    proxy_running = bool(pids)
    bound_list: list[str] = []
    if proxy_running:
        bound = tg.get_tg_listening_addresses(pids, port)
        if bound is not None:
            bound_list = list(bound)
            listening_lan = any(
                addr in ("0.0.0.0", "::", "::0") or (clean_ip and addr == clean_ip)
                for addr in bound_list
                if addr
            )
        else:
            listening_lan = cfg_host_lan
    else:
        listening_lan = False

    if check_firewall:
        firewall_ok, firewall_detail = is_tg_firewall_rule_present(port)
    else:
        firewall_ok, firewall_detail = False, "Не проверено"

    if check_tcp and proxy_running and listening_lan and clean_ip not in ("", "127.0.0.1", "0.0.0.0", "::", "::0"):
        tcp_reachable = check_lan_tcp_reachable(clean_ip, port)
    else:
        tcp_reachable = False

    return TgLanCheckStatus(
        proxy_running=proxy_running,
        listening_lan=listening_lan,
        cfg_host_lan=cfg_host_lan,
        firewall_ok=firewall_ok,
        firewall_detail=firewall_detail,
        tcp_reachable=tcp_reachable,
        bound_addresses=bound_list,
        port=port,
        lan_ip=clean_ip,
    )


def detect_tg_proxy_engine(exe_path: str) -> str:
    """Detect the TG WS Proxy implementation from its executable filename."""
    cleaned = str(exe_path or "").strip()
    if not cleaned:
        return "Не найден"

    name = Path(cleaned).name.lower()
    if not name:
        return "Не найден"

    if (
        "tg-ws-proxy-rs" in name
        or "tg_ws_proxy_rs" in name
        or re.search(r"(?:^|[-_.\s])rs(?:[-_.\s]|$)", name)
    ):
        return "tg-ws-proxy-rs"
    if "tgwsproxy" in name or "tg-ws-proxy" in name:
        return "TgWsProxy (Flowseal)"
    return "Неизвестный прокси"


class TgLanQrDialog(QDialog):
    """Dark-themed setup wizard for sharing TG WS Proxy with phones over local Wi-Fi."""

    def __init__(
        self,
        cfg: dict[str, Any],
        exe_path: str = "",
        on_open_firewall: Optional[Callable[[int], tuple[bool, str]]] = None,
        is_admin: Optional[bool] = None,
        parent: QWidget | None = None,
        on_enable_lan: Optional[Callable[[dict[str, Any]], tuple[bool, str, Optional[dict[str, Any]]]]] = None,
        check_readiness: Optional[Callable[[dict[str, Any], str], TgLanCheckStatus]] = None,
    ) -> None:
        super().__init__(parent)
        self._cfg = dict(cfg)
        self._exe_path = exe_path
        self._on_open_firewall = on_open_firewall
        self._on_enable_lan = on_enable_lan
        self._check_readiness = check_readiness
        self._is_admin = bool(bk.is_admin() if is_admin is None else is_admin)
        self._current_url = ""

        try:
            self._port = _validate_port_value(self._cfg.get("port", 1443))
        except ValueError:
            self._port = 1443
            self._cfg["port"] = 1443

        self.setWindowTitle("TG Proxy по Wi-Fi (QR-код)")
        self.setMinimumWidth(620)
        self.setStyleSheet(
            """
            QDialog {
                background-color: #090B0E;
                color: #F3F6FA;
            }
            QLabel#DialogTitle {
                font-size: 16px;
                font-weight: 700;
                color: #FFFFFF;
            }
            QLabel#SectionTitle {
                font-size: 12px;
                font-weight: 600;
                color: #F3F6FA;
            }
            QLabel#MutedText {
                font-size: 12px;
                color: #8B97A8;
            }
            QLabel#ReadyBadge {
                font-size: 12px;
                font-weight: 700;
                color: #4ADE80;
                background-color: rgba(16, 185, 129, 0.14);
                border: 1px solid rgba(52, 211, 153, 0.45);
                border-radius: 8px;
                padding: 6px 10px;
            }
            QLabel#EngineBadge {
                background-color: #161C25;
                border: 1px solid #263142;
                border-radius: 7px;
                padding: 3px 9px;
                font-size: 11px;
                color: #D2DCE8;
                font-weight: 600;
            }
            QLabel#QrFrame {
                background-color: #FFFFFF;
                border: 2px solid #202733;
                border-radius: 12px;
                padding: 6px;
            }
            QFrame#ChecksBox, QFrame#ManualBox, QFrame#StepsBox {
                background-color: #12161D;
                border: 1px solid #202733;
                border-radius: 10px;
            }
            QComboBox, QLineEdit {
                background-color: #0D1016;
                border: 1px solid #252E3C;
                border-radius: 8px;
                padding: 6px 10px;
                color: #F3F6FA;
            }
            QLineEdit#UriEdit, QLineEdit#MonoEdit {
                font-family: "Cascadia Code", "Consolas", monospace;
                font-size: 11px;
            }
            QPushButton {
                background-color: #181E28;
                border: 1px solid #283242;
                border-radius: 9px;
                padding: 7px 12px;
                color: #EDF2F7;
                font-weight: 500;
            }
            QPushButton:hover {
                background-color: #202836;
                border-color: #39485E;
            }
            QPushButton:disabled {
                background-color: #12161E;
                color: #556173;
                border-color: #1C222D;
            }
            QPushButton#SmallCopyBtn {
                padding: 5px 10px;
                font-size: 11px;
                min-width: 50px;
            }
            QPushButton#PrimaryBtn {
                background-color: #10B981;
                border: 1px solid #34D399;
                color: #04130D;
                font-weight: 700;
            }
            QPushButton#PrimaryBtn:hover {
                background-color: #18CC8F;
            }
            QPushButton#AccentBtn {
                background-color: rgba(6, 182, 212, 0.14);
                border: 1px solid rgba(34, 211, 238, 0.45);
                color: #67E8F9;
                font-weight: 600;
            }
            QPushButton#AccentBtn:hover {
                background-color: rgba(6, 182, 212, 0.24);
                border-color: #22D3EE;
            }
            """
        )

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(12)

        # 1. Header row
        header = QHBoxLayout()
        lbl_title = QLabel("Подключение Telegram по Wi-Fi")
        lbl_title.setObjectName("DialogTitle")
        header.addWidget(lbl_title, 1)

        self.lbl_engine = QLabel(f"Движок: {detect_tg_proxy_engine(self._exe_path)}")
        self.lbl_engine.setObjectName("EngineBadge")
        header.addWidget(self.lbl_engine)
        lay.addLayout(header)

        # 2. Live Readiness Checklist card
        checks_box = QFrame()
        checks_box.setObjectName("ChecksBox")
        cl = QVBoxLayout(checks_box)
        cl.setContentsMargins(12, 10, 12, 10)
        cl.setSpacing(5)

        self.lbl_chk_listen = QLabel()
        self.lbl_chk_fw = QLabel()
        self.lbl_chk_tcp = QLabel()
        for chk_lbl in (self.lbl_chk_listen, self.lbl_chk_fw, self.lbl_chk_tcp):
            chk_lbl.setWordWrap(True)
            chk_lbl.setStyleSheet("font-size: 12px; color: #8B97A8;")
            cl.addWidget(chk_lbl)

        fix_row = QHBoxLayout()
        fix_row.setContentsMargins(0, 4, 0, 0)
        fix_row.setSpacing(8)
        self.btn_fix_lan = QPushButton("Включить раздачу по Wi-Fi (0.0.0.0 + Брандмауэр)")
        self.btn_fix_lan.setObjectName("PrimaryBtn")
        self.btn_fix_lan.clicked.connect(self._handle_fix_lan)
        fix_row.addWidget(self.btn_fix_lan, 1)

        self.lbl_ready_badge = QLabel("✓ Готово — можно сканировать QR на телефоне")
        self.lbl_ready_badge.setObjectName("ReadyBadge")
        self.lbl_ready_badge.setVisible(False)
        fix_row.addWidget(self.lbl_ready_badge, 1)

        self.btn_recheck = QPushButton("Проверить")
        self.btn_recheck.clicked.connect(self._refresh_checks)
        fix_row.addWidget(self.btn_recheck)
        cl.addLayout(fix_row)
        lay.addWidget(checks_box)

        # 3. IP selector row with adapter labels
        ip_row = QHBoxLayout()
        ip_lbl = QLabel("IP-адрес ПК в LAN:")
        ip_lbl.setObjectName("MutedText")
        self.ip_combo = QComboBox()
        ips = get_local_lan_ips()
        try:
            entries_map = dict(get_local_lan_entries())
        except Exception:
            entries_map = {}
        if ips:
            for ip in ips:
                adapter = str(entries_map.get(ip) or "").strip()
                display = f"{ip}  ·  {adapter}" if adapter else ip
                self.ip_combo.addItem(display, ip)
        else:
            self.ip_combo.addItem("127.0.0.1", "127.0.0.1")
        self.ip_combo.currentTextChanged.connect(self._update_qr)
        self.qr_scheme_combo = QComboBox()
        self.qr_scheme_combo.addItem("https://t.me (камера)", "https")
        self.qr_scheme_combo.addItem("tg://proxy (прямая)", "tg")
        self.qr_scheme_combo.setToolTip(
            "Стандартная камера телефона лучше открывает https://t.me/proxy"
        )
        self.qr_scheme_combo.currentIndexChanged.connect(
            lambda _i: self._update_qr(self.ip_combo.currentText())
        )
        ip_row.addWidget(ip_lbl)
        ip_row.addWidget(self.ip_combo, 1)
        ip_row.addWidget(self.qr_scheme_combo)
        lay.addLayout(ip_row)

        # 4. Middle 2-column row: QR left, Manual + Steps right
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

        self.uri_edit = QLineEdit()
        self.uri_edit.setObjectName("UriEdit")
        self.uri_edit.setReadOnly(True)
        left_col.addWidget(self.uri_edit)

        self.btn_copy = QPushButton("Скопировать ссылку")
        self.btn_copy.setObjectName("PrimaryBtn")
        self.btn_copy.clicked.connect(self._copy_url)
        left_col.addWidget(self.btn_copy)
        left_col.addStretch()
        mid_row.addLayout(left_col, 0)

        right_col = QVBoxLayout()
        right_col.setSpacing(10)

        manual_box = QFrame()
        manual_box.setObjectName("ManualBox")
        ml = QVBoxLayout(manual_box)
        ml.setContentsMargins(12, 10, 12, 10)
        ml.setSpacing(7)
        manual_title = QLabel("Вручную (если камера не открывает QR)")
        manual_title.setObjectName("SectionTitle")
        ml.addWidget(manual_title)

        def _make_manual_row(caption: str) -> tuple[QLineEdit, QPushButton]:
            row = QHBoxLayout()
            row.setSpacing(6)
            lbl = QLabel(caption)
            lbl.setObjectName("MutedText")
            lbl.setFixedWidth(52)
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

        self.edit_manual_host, self.btn_copy_host = _make_manual_row("Сервер")
        self.edit_manual_port, self.btn_copy_port = _make_manual_row("Порт")
        self.edit_manual_secret, self.btn_copy_secret = _make_manual_row("Secret")
        self.btn_copy_host.clicked.connect(
            lambda: self._copy_manual_field(self.edit_manual_host.text(), self.btn_copy_host)
        )
        self.btn_copy_port.clicked.connect(
            lambda: self._copy_manual_field(self.edit_manual_port.text(), self.btn_copy_port)
        )
        self.btn_copy_secret.clicked.connect(
            lambda: self._copy_manual_field(self.edit_manual_secret.text(), self.btn_copy_secret)
        )
        right_col.addWidget(manual_box)

        steps_box = QFrame()
        steps_box.setObjectName("StepsBox")
        sl = QVBoxLayout(steps_box)
        sl.setContentsMargins(12, 10, 12, 10)
        sl.setSpacing(5)
        steps_title = QLabel("Как подключить телефон (iOS / Android):")
        steps_title.setObjectName("SectionTitle")
        steps_text = QLabel(
            "1. Подключите телефон к той же Wi-Fi сети, что и ПК.\n"
            "2. Наведите камеру на QR-код (или введите поля выше в "
            "Telegram → Настройки → Данные и память → Прокси → MTProto).\n"
            "3. На iPhone проверьте: Настройки → Telegram → Локальная сеть (Вкл)."
        )
        steps_text.setWordWrap(True)
        steps_text.setObjectName("MutedText")
        sl.addWidget(steps_title)
        sl.addWidget(steps_text)
        right_col.addWidget(steps_box)
        right_col.addStretch()
        mid_row.addLayout(right_col, 1)
        lay.addLayout(mid_row)

        # 5. Bottom bar
        can_fw = self._on_open_firewall is not None or self._is_admin
        self.lbl_fw_status = QLabel(
            f"Порт TCP {self._port} (локальная подсеть, правило «{FIREWALL_RULE_NAME}»)."
            if can_fw
            else "Для открытия порта в Брандмауэре Windows требуются права администратора."
        )
        self.lbl_fw_status.setObjectName("MutedText")
        self.lbl_fw_status.setWordWrap(True)
        lay.addWidget(self.lbl_fw_status)

        bottom_row = QHBoxLayout()
        self.btn_firewall = QPushButton("Открыть порт в Брандмауэре Windows")
        self.btn_firewall.setObjectName("AccentBtn")
        self.btn_firewall.setEnabled(can_fw)
        self.btn_firewall.clicked.connect(self._handle_firewall)
        bottom_row.addWidget(self.btn_firewall)
        bottom_row.addStretch()
        self.btn_close = QPushButton("Закрыть")
        self.btn_close.clicked.connect(self.accept)
        bottom_row.addWidget(self.btn_close)
        lay.addLayout(bottom_row)

        self._update_qr(self.ip_combo.currentText())

    def _selected_ip(self) -> str:
        text = self.ip_combo.currentText().strip()
        if "·" in text:
            return text.split("·", 1)[0].strip() or "127.0.0.1"
        return text or "127.0.0.1"

    def _reset_copy_buttons(self) -> None:
        self.btn_copy.setText("Скопировать ссылку")
        for btn in (self.btn_copy_host, self.btn_copy_port, self.btn_copy_secret):
            btn.setText("Коп.")

    def _copy_manual_field(self, value: str, button: QPushButton) -> None:
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(value)
        for btn in (self.btn_copy_host, self.btn_copy_port, self.btn_copy_secret):
            btn.setText("Коп.")
        button.setText("✓")

    def _update_qr(self, _selected_text: str) -> None:
        lan_ip = self._selected_ip()
        scheme = str(self.qr_scheme_combo.currentData() or "https")
        url, effective_ip = build_lan_tg_proxy_url(self._cfg, lan_ip=lan_ip, scheme=scheme)
        self._current_url = url
        self.uri_edit.setText(url)
        self.uri_edit.setCursorPosition(0)
        self.qr_label.setPixmap(render_qr_pixmap(url, size=208, border=4, ecc="M"))

        secret = str(self._cfg.get("secret") or "").strip()
        self.edit_manual_host.setText(effective_ip)
        self.edit_manual_host.setCursorPosition(0)
        self.edit_manual_port.setText(str(self._port))
        self.edit_manual_secret.setText(f"dd{secret}")
        self.edit_manual_secret.setCursorPosition(0)
        self._reset_copy_buttons()
        self._refresh_checks()

    def _refresh_checks(self) -> None:
        lan_ip = self._selected_ip()
        if self._check_readiness is not None:
            status = self._check_readiness(dict(self._cfg), lan_ip)
        else:
            status = inspect_tg_lan_readiness(self._cfg, lan_ip=lan_ip)

        ok_style = "font-size: 12px; color: #4ADE80; font-weight: 500;"
        bad_style = "font-size: 12px; color: #FCA5A5;"

        if not status.proxy_running:
            self.lbl_chk_listen.setText("✗ TG WS Proxy не запущен")
            self.lbl_chk_listen.setStyleSheet(bad_style)
        elif status.listening_lan:
            addr_txt = (
                f"0.0.0.0:{status.port}"
                if not status.bound_addresses or "0.0.0.0" in status.bound_addresses
                else f"{', '.join(status.bound_addresses)}:{status.port}"
            )
            self.lbl_chk_listen.setText(f"✓ Прокси слушает {addr_txt}")
            self.lbl_chk_listen.setStyleSheet(ok_style)
        else:
            self.lbl_chk_listen.setText("✗ Прокси слушает только 127.0.0.1 (нужен 0.0.0.0)")
            self.lbl_chk_listen.setStyleSheet(bad_style)

        if status.firewall_ok:
            self.lbl_chk_fw.setText(f"✓ Брандмауэр Windows: порт TCP {status.port} открыт")
            self.lbl_chk_fw.setStyleSheet(ok_style)
        else:
            self.lbl_chk_fw.setText(f"✗ Брандмауэр Windows: правило для TCP {status.port} не найдено")
            self.lbl_chk_fw.setStyleSheet(bad_style)

        ip_disp = status.lan_ip or lan_ip
        if status.tcp_reachable:
            self.lbl_chk_tcp.setText(f"✓ Локальный TCP-тест {ip_disp}:{status.port}: отвечает")
            self.lbl_chk_tcp.setStyleSheet(ok_style)
        else:
            self.lbl_chk_tcp.setText(f"✗ Локальный TCP-тест {ip_disp}:{status.port}: нет ответа")
            self.lbl_chk_tcp.setStyleSheet(bad_style)

        self.btn_fix_lan.setVisible(not status.ready)
        self.lbl_ready_badge.setVisible(status.ready)

    def _handle_fix_lan(self) -> None:
        self.btn_fix_lan.setEnabled(False)
        self.btn_fix_lan.setText("Включаю...")
        QApplication.processEvents()
        try:
            new_cfg: Optional[dict[str, Any]] = None
            if self._on_enable_lan is not None:
                ok, msg, new_cfg = self._on_enable_lan(dict(self._cfg))
            else:
                from . import tg_proxy as tg

                ok, msg = tg.enable_lan_mode(
                    self._cfg,
                    exe_path=self._exe_path,
                    restart_if_running=True,
                    start_if_stopped=True,
                )
                if ok:
                    new_cfg = tg.load_tg_config()
            if isinstance(new_cfg, dict):
                self._cfg = dict(new_cfg)
                try:
                    self._port = _validate_port_value(self._cfg.get("port", 1443))
                except ValueError:
                    self._port = 1443
                    self._cfg["port"] = 1443
            color = "#4ADE80" if ok else "#F87171"
            self.lbl_fw_status.setStyleSheet(f"color: {color}; font-size: 12px;")
            self.lbl_fw_status.setText(msg)
        finally:
            self.btn_fix_lan.setText("Включить раздачу по Wi-Fi (0.0.0.0 + Брандмауэр)")
            self.btn_fix_lan.setEnabled(True)
        self._update_qr(self.ip_combo.currentText())

    def _copy_url(self) -> None:
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(self._current_url)
        self.btn_copy.setText("Скопировано")

    def _handle_firewall(self) -> None:
        if self._on_open_firewall is not None:
            ok, msg = self._on_open_firewall(self._port)
        else:
            ok, msg = ensure_tg_firewall_rule(self._port)
        color = "#4ADE80" if ok else "#F87171"
        self.lbl_fw_status.setStyleSheet(f"color: {color}; font-size: 12px;")
        self.lbl_fw_status.setText(msg)
        self._refresh_checks()
