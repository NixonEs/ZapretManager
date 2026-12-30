from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
from pathlib import Path
from typing import Any, Callable, Optional

import psutil
from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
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


def get_local_lan_ips() -> list[str]:
    """Return active private IPv4 LAN addresses, excluding loopback, link-local, and TUN subnet.

    The primary outbound IP (determined via a non-sending UDP socket connect) is placed first.
    """
    stats: dict[str, Any] = {}
    try:
        stats = psutil.net_if_stats()
    except Exception:
        stats = {}

    found_physical: list[str] = []
    found_virtual: list[str] = []
    seen: set[str] = set()
    for iface, addrs in (psutil.net_if_addrs() or {}).items():
        if iface in stats and not getattr(stats[iface], "isup", True):
            continue
        low_iface = str(iface or "").lower()
        is_virtual = any(tok in low_iface for tok in _VIRTUAL_IFACE_TOKENS)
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
            if is_virtual:
                found_virtual.append(raw_addr)
            else:
                found_physical.append(raw_addr)

    found = found_physical if found_physical else found_virtual
    primary = _detect_primary_outbound_ip()
    if primary and primary in found:
        found.remove(primary)
        found.insert(0, primary)

    return found


def _validate_port_value(port: Any) -> int:
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("Порт должен быть целым числом от 1 до 65535.")
    if not (1 <= port <= 65535):
        raise ValueError(f"Недопустимый порт: {port}. Ожидается значение 1–65535.")
    return port


def build_lan_tg_proxy_url(cfg: dict[str, Any], lan_ip: Optional[str] = None) -> tuple[str, str]:
    """Build a ``tg://proxy`` link reachable over the local Wi-Fi LAN.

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

    url = f"tg://proxy?server={candidate}&port={port}&secret=dd{secret}"
    return url, candidate


def _run_netsh(args: list[str]) -> tuple[int, str, str]:
    netsh_exe = bk._system_exe("netsh.exe")
    proc = subprocess.run(
        [netsh_exe, *args],
        capture_output=True,
        text=True,
        encoding="oem",
        errors="replace",
        timeout=10,
        creationflags=bk.CREATE_NO_WINDOW,
    )
    return int(proc.returncode), str(proc.stdout or "").strip(), str(proc.stderr or "").strip()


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
    """Dark-themed dialog for sharing TG WS Proxy with phones over local Wi-Fi."""

    def __init__(
        self,
        cfg: dict[str, Any],
        exe_path: str = "",
        on_open_firewall: Optional[Callable[[int], tuple[bool, str]]] = None,
        is_admin: Optional[bool] = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._cfg = dict(cfg)
        self._exe_path = exe_path
        self._on_open_firewall = on_open_firewall
        self._is_admin = bool(bk.is_admin() if is_admin is None else is_admin)
        self._current_url = ""

        try:
            self._port = _validate_port_value(self._cfg.get("port", 1443))
        except ValueError:
            self._port = 1443
            self._cfg["port"] = 1443

        self.setWindowTitle("TG Proxy по Wi-Fi (QR-код)")
        self.setMinimumWidth(440)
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
            QLabel#MutedText {
                font-size: 12px;
                color: #8B97A8;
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
                padding: 8px;
            }
            QFrame#WarnBox {
                background-color: rgba(245, 158, 11, 0.14);
                border: 1px solid rgba(245, 158, 11, 0.45);
                border-radius: 10px;
            }
            QFrame#StepsBox {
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
            QLineEdit#UriEdit {
                font-family: "Cascadia Code", "Consolas", monospace;
                font-size: 12px;
            }
            QPushButton {
                background-color: #181E28;
                border: 1px solid #283242;
                border-radius: 9px;
                padding: 8px 14px;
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
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(12)

        header = QHBoxLayout()
        lbl_title = QLabel("Подключение Telegram по Wi-Fi")
        lbl_title.setObjectName("DialogTitle")
        header.addWidget(lbl_title, 1)

        self.lbl_engine = QLabel(f"Движок: {detect_tg_proxy_engine(self._exe_path)}")
        self.lbl_engine.setObjectName("EngineBadge")
        header.addWidget(self.lbl_engine)
        lay.addLayout(header)

        host = str(self._cfg.get("host") or "127.0.0.1").strip()
        if host in ("127.0.0.1", "localhost", "::1"):
            warn_box = QFrame()
            warn_box.setObjectName("WarnBox")
            wl = QVBoxLayout(warn_box)
            wl.setContentsMargins(10, 8, 10, 8)
            warn_lbl = QLabel(
                "Прокси сейчас слушает только локальный адрес (127.0.0.1). "
                "Чтобы телефон мог подключиться по Wi-Fi, укажите host = 0.0.0.0 и перезапустите прокси."
            )
            warn_lbl.setWordWrap(True)
            warn_lbl.setStyleSheet("color: #FCD34D; font-size: 12px;")
            wl.addWidget(warn_lbl)
            lay.addWidget(warn_box)

        ip_row = QHBoxLayout()
        ip_lbl = QLabel("IP-адрес ПК в LAN:")
        ip_lbl.setObjectName("MutedText")
        self.ip_combo = QComboBox()
        ips = get_local_lan_ips()
        if ips:
            self.ip_combo.addItems(ips)
        else:
            self.ip_combo.addItem("127.0.0.1")
        self.ip_combo.currentTextChanged.connect(self._update_qr)
        ip_row.addWidget(ip_lbl)
        ip_row.addWidget(self.ip_combo, 1)
        lay.addLayout(ip_row)

        self.qr_label = QLabel()
        self.qr_label.setObjectName("QrFrame")
        self.qr_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.qr_label.setFixedSize(260, 260)
        qr_row = QHBoxLayout()
        qr_row.addStretch()
        qr_row.addWidget(self.qr_label)
        qr_row.addStretch()
        lay.addLayout(qr_row)

        self.uri_edit = QLineEdit()
        self.uri_edit.setObjectName("UriEdit")
        self.uri_edit.setReadOnly(True)
        lay.addWidget(self.uri_edit)

        action_row = QHBoxLayout()
        self.btn_copy = QPushButton("Скопировать ссылку")
        self.btn_copy.setObjectName("PrimaryBtn")
        self.btn_copy.clicked.connect(self._copy_url)
        action_row.addWidget(self.btn_copy, 1)

        self.btn_firewall = QPushButton("Открыть порт в Брандмауэре Windows")
        self.btn_firewall.setObjectName("AccentBtn")
        can_fw = self._on_open_firewall is not None or self._is_admin
        self.btn_firewall.setEnabled(can_fw)
        self.btn_firewall.clicked.connect(self._handle_firewall)
        action_row.addWidget(self.btn_firewall)
        lay.addLayout(action_row)

        self.lbl_fw_status = QLabel(
            f"Порт TCP {self._port} (локальная подсеть, правило «{FIREWALL_RULE_NAME}»)."
            if can_fw
            else "Для открытия порта в Брандмауэре Windows требуются права администратора."
        )
        self.lbl_fw_status.setObjectName("MutedText")
        self.lbl_fw_status.setWordWrap(True)
        lay.addWidget(self.lbl_fw_status)

        steps_box = QFrame()
        steps_box.setObjectName("StepsBox")
        sl = QVBoxLayout(steps_box)
        sl.setContentsMargins(12, 10, 12, 10)
        sl.setSpacing(4)
        steps_title = QLabel("Как подключить телефон (iOS / Android):")
        steps_title.setStyleSheet("font-weight: 600; color: #F3F6FA; font-size: 12px;")
        steps_text = QLabel(
            "1. Подключите телефон к той же Wi-Fi сети, что и этот компьютер.\n"
            "2. Наведите камеру телефона на QR-код выше (или откройте скопированную ссылку).\n"
            "3. Подтвердите добавление MTProto-прокси в Telegram."
        )
        steps_text.setWordWrap(True)
        steps_text.setObjectName("MutedText")
        sl.addWidget(steps_title)
        sl.addWidget(steps_text)
        lay.addWidget(steps_box)

        bottom_row = QHBoxLayout()
        bottom_row.addStretch()
        self.btn_close = QPushButton("Закрыть")
        self.btn_close.clicked.connect(self.accept)
        bottom_row.addWidget(self.btn_close)
        lay.addLayout(bottom_row)

        self._update_qr(self.ip_combo.currentText())

    def _update_qr(self, selected_ip: str) -> None:
        url, _ = build_lan_tg_proxy_url(self._cfg, lan_ip=selected_ip)
        self._current_url = url
        self.uri_edit.setText(url)
        self.uri_edit.setCursorPosition(0)
        self.qr_label.setPixmap(render_qr_pixmap(url, size=240, border=4, ecc="M"))
        self.btn_copy.setText("Скопировать ссылку")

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
