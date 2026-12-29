from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from .site_probe import StagedProbeResult, probe_url_staged

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DOH_ENDPOINT = "https://1.1.1.1/dns-query"
_DOH_TIMEOUT = 4.0

_STAGE_ORDER: tuple[tuple[str, str], ...] = (
    ("DNS", "DNS"),
    ("TCP", "TCP"),
    ("TLS", "TLS"),
    ("DATA_36KB", "Данные 36 КБ"),
    ("HTTP", "HTTP"),
    ("QUIC", "QUIC"),
)

_ORPHAN_THREADS: list[QThread] = []


def _detach_thread(thread: QThread) -> None:
    if thread not in _ORPHAN_THREADS:
        _ORPHAN_THREADS.append(thread)

    def _cleanup() -> None:
        if thread in _ORPHAN_THREADS:
            _ORPHAN_THREADS.remove(thread)
        thread.deleteLater()

    thread.finished.connect(_cleanup)


def normalize_domain(raw: str) -> str:
    """Safely normalize user input to an ASCII IDNA domain name."""
    if not isinstance(raw, str):
        raise ValueError("Домен должен быть строкой")
    if _CTRL_RE.search(raw):
        raise ValueError("Домен содержит управляющие символы")

    text = raw.strip()
    if not text:
        raise ValueError("Введите имя домена")

    if "://" in text:
        scheme, rest = text.split("://", 1)
        if scheme.lower() not in ("http", "https"):
            raise ValueError(f"Неподдерживаемая схема: {scheme}")
        text = rest

    # Strip path, query, fragment
    for sep in ("/", "?", "#"):
        if sep in text:
            text = text.split(sep, 1)[0]

    text = text.strip()
    if not text or any(ch.isspace() for ch in text):
        raise ValueError("Некорректное имя домена")
    if "@" in text:
        raise ValueError("Учётные данные в домене не поддерживаются")

    # Strip port if present
    if ":" in text:
        host_part, port_part = text.rsplit(":", 1)
        if not port_part.isdigit():
            raise ValueError("Некорректный порт в адресе")
        port_num = int(port_part)
        if not (1 <= port_num <= 65535):
            raise ValueError("Порт должен быть в диапазоне 1–65535")
        text = host_part

    # Strip wildcard prefix and leading/trailing dots
    while text.startswith("*."):
        text = text[2:]
    text = text.strip(".")
    if not text or "*" in text:
        raise ValueError("Некорректное имя домена")

    text = text.lower()
    try:
        ascii_domain = text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Ошибка кодирования домена: {exc}") from exc

    if len(ascii_domain) > 253:
        raise ValueError("Имя домена слишком длинное")

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise ValueError("Укажите полный домен (например, example.com)")
    if not all(_LABEL_RE.match(lbl) for lbl in labels):
        raise ValueError(f"Недопустимые символы в домене: {raw!r}")
    if labels[-1].isdigit():
        raise ValueError("Недопустимая доменная зона")

    return ascii_domain


@dataclass
class SiteDiagnosis:
    domain: str
    probe: StagedProbeResult
    conflicts: list[str] = field(default_factory=list)
    doh_ok: Optional[bool] = None
    doh_ips: list[str] = field(default_factory=list)
    summary: str = ""
    recommended_actions: list[tuple[str, str]] = field(default_factory=list)


def _clean_list_entry(line: str) -> str:
    text = line.strip()
    if not text or text.startswith("#"):
        return ""
    if "#" in text:
        text = text.split("#", 1)[0].strip()
    text = text.lstrip("^").strip().lower()
    while text.startswith("*."):
        text = text[2:]
    return text.strip(".")


def _domain_matches(domain: str, entry: str) -> bool:
    if not entry:
        return False
    return domain == entry or domain.endswith("." + entry)


def _find_matching_entry(path: Path, domain: str) -> Optional[str]:
    if not path.is_file():
        return None
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in content.splitlines():
        entry = _clean_list_entry(line)
        if _domain_matches(domain, entry):
            return entry
    return None


def _find_hosts_matches(domain: str) -> list[tuple[str, str]]:
    sysroot = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    hosts_path = sysroot / "System32" / "drivers" / "etc" / "hosts"
    if not hosts_path.is_file():
        return []
    try:
        content = hosts_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    matches: list[tuple[str, str]] = []
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        ip_val = parts[0]
        for host in parts[1:]:
            cleaned = host.strip(".").lower()
            if _domain_matches(domain, cleaned):
                matches.append((ip_val, cleaned))
    return matches


def _query_cloudflare_doh(domain: str, timeout: float = _DOH_TIMEOUT) -> tuple[Optional[bool], list[str]]:
    url = f"{_DOH_ENDPOINT}?name={urllib.parse.quote(domain, safe='')}&type=A"
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/dns-json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None, []

    if not isinstance(payload, dict):
        return None, []
    status = payload.get("Status")
    answers = payload.get("Answer") or []
    ips: list[str] = []
    if isinstance(answers, list):
        for item in answers:
            if isinstance(item, dict) and item.get("type") == 1 and item.get("data"):
                ips.append(str(item["data"]))
    if status == 0 and ips:
        return True, ips
    return False, []


def _add_action(actions: list[tuple[str, str]], key: str, label: str) -> None:
    if not any(k == key for k, _ in actions):
        actions.append((key, label))


def diagnose_site(
    domain: str,
    zdir: str,
    vpn_running: bool = False,
    vpn_direct_domains: tuple[str, ...] = (),
    vpn_force_domains: tuple[str, ...] = (),
) -> SiteDiagnosis:
    """Inspect lists/hosts/VPN rules, run staged probe + optional DoH check, and build advice."""
    norm_domain = normalize_domain(domain)
    lists_dir = Path(zdir) / "lists" if zdir else None

    conflicts: list[str] = []
    in_exclude_builtin = False
    in_exclude_user = False
    in_general_user = False

    if lists_dir is not None:
        m_excl = _find_matching_entry(lists_dir / "list-exclude.txt", norm_domain)
        if m_excl:
            in_exclude_builtin = True
            conflicts.append(
                f"Найден в системном списке исключений list-exclude.txt ({m_excl}) — обход DPI отключён."
            )
        m_excl_user = _find_matching_entry(lists_dir / "list-exclude-user.txt", norm_domain)
        if m_excl_user:
            in_exclude_user = True
            conflicts.append(
                f"Найден в пользовательских исключениях list-exclude-user.txt ({m_excl_user})."
            )
        m_gen_user = _find_matching_entry(lists_dir / "list-general-user.txt", norm_domain)
        if m_gen_user:
            in_general_user = True
            if in_exclude_builtin or in_exclude_user:
                conflicts.append(
                    f"Конфликт списков: {m_gen_user} одновременно есть и в list-general-user.txt, и в исключениях."
                )

    hosts_matches = _find_hosts_matches(norm_domain)
    for ip_val, matched_host in hosts_matches:
        if ip_val in ("0.0.0.0", "127.0.0.1", "::1", "::"):
            conflicts.append(
                f"Заблокирован в файле hosts: {matched_host} → {ip_val}."
            )
        else:
            conflicts.append(
                f"Переопределён в файле hosts: {matched_host} → {ip_val}."
            )

    direct_match = next(
        (d for d in vpn_direct_domains if _domain_matches(norm_domain, _clean_list_entry(d))),
        None,
    )
    if direct_match:
        state_note = "VPN запущен" if vpn_running else "при запуске VPN"
        conflicts.append(
            f"В списке прямого обхода VPN ({direct_match}) — трафик идёт мимо VPN ({state_note})."
        )

    force_match = next(
        (d for d in vpn_force_domains if _domain_matches(norm_domain, _clean_list_entry(d))),
        None,
    )
    if force_match:
        if vpn_running:
            conflicts.append(
                f"В принудительном списке VPN ({force_match}) — сейчас направляется через VPN."
            )
        else:
            conflicts.append(
                f"В принудительном списке VPN ({force_match}), но VPN сейчас выключен."
            )

    probe = probe_url_staged(f"https://{norm_domain}", name=norm_domain, check_quic=True)

    doh_ok: Optional[bool] = None
    doh_ips: list[str] = []
    if probe.failed_stage == "DNS":
        doh_ok, doh_ips = _query_cloudflare_doh(norm_domain)

    in_exclude = in_exclude_builtin or in_exclude_user
    actions: list[tuple[str, str]] = []
    summary = ""

    if probe.failed_stage == "DNS":
        if doh_ok is True:
            ips_str = ", ".join(doh_ips[:3])
            summary = (
                f"Системный DNS не смог разрешить {norm_domain}, но Cloudflare DoH вернул IP ({ips_str}). "
                "Похоже на DNS-блокировку или подмену у провайдера."
            )
            _add_action(actions, "enable_doh", "Включить DoH")
            _add_action(actions, "route_via_vpn", "Пустить через VPN")
        elif doh_ok is False:
            summary = (
                f"Домен {norm_domain} не разрешается ни системным DNS, ни через Cloudflare DoH. "
                "Проверьте правильность адреса или доступность домена."
            )
        else:
            summary = (
                f"Сбой DNS для {norm_domain}; проверить через Cloudflare DoH не удалось. "
                "Возможна блокировка DNS или отсутствие интернета."
            )
            _add_action(actions, "enable_doh", "Включить DoH")
            _add_action(actions, "route_via_vpn", "Пустить через VPN")
    elif probe.failed_stage == "TCP":
        summary = (
            f"Не удалось установить TCP-соединение с {norm_domain}. "
            "Возможна блокировка по IP-адресу или сервер недоступен."
        )
        if in_exclude:
            _add_action(actions, "remove_from_exclude", "Убрать из исключений")
        _add_action(actions, "route_via_vpn", "Пустить через VPN")
        if not in_general_user:
            _add_action(actions, "add_to_general", "Добавить в обход DPI")
    elif probe.failed_stage == "TLS":
        summary = (
            f"Сбой TLS/SNI-рукопожатия для {norm_domain}. "
            "Типичный признак блокировки по SNI со стороны ТСПУ/DPI."
        )
        if in_exclude:
            _add_action(actions, "remove_from_exclude", "Убрать из исключений")
        if not in_general_user:
            _add_action(actions, "add_to_general", "Добавить в обход DPI")
        _add_action(actions, "run_auto_strategy", "Подобрать стратегию")
        _add_action(actions, "route_via_vpn", "Пустить через VPN")
    elif probe.failed_stage == "DATA_36KB":
        summary = (
            f"Обнаружено зависание / заморозка ТСПУ на {norm_domain}: "
            f"получено {probe.bytes_read} байт после TLS."
        )
        if in_exclude:
            _add_action(actions, "remove_from_exclude", "Убрать из исключений")
        _add_action(actions, "run_auto_strategy", "Подобрать стратегию")
        if not in_general_user:
            _add_action(actions, "add_to_general", "Добавить в обход DPI")
        _add_action(actions, "route_via_vpn", "Пустить через VPN")
    elif probe.failed_stage == "HTTP":
        summary = (
            f"Соединение установлено, но HTTP-ответ от {norm_domain} некорректен "
            f"(код {probe.http_code})."
        )
        if in_exclude:
            _add_action(actions, "remove_from_exclude", "Убрать из исключений")
        if not in_general_user:
            _add_action(actions, "add_to_general", "Добавить в обход DPI")
        _add_action(actions, "run_auto_strategy", "Подобрать стратегию")
        _add_action(actions, "route_via_vpn", "Пустить через VPN")
    elif probe.failed_stage == "QUIC":
        summary = (
            f"Сайт {norm_domain} доступен по HTTPS (HTTP {probe.http_code}, {probe.total_ms:.0f} мс), "
            "но протокол QUIC/HTTP3 (UDP 443) заблокирован или недоступен."
        )
        _add_action(actions, "run_auto_strategy", "Подобрать стратегию")
        _add_action(actions, "route_via_vpn", "Пустить через VPN")
    else:
        summary = (
            f"Сайт {norm_domain} отвечает нормально (HTTP {probe.http_code}, "
            f"{probe.total_ms:.0f} мс, {probe.bytes_read} байт)."
        )
        if conflicts:
            summary += " Обратите внимание на обнаруженные конфликты ниже."

    return SiteDiagnosis(
        domain=norm_domain,
        probe=probe,
        conflicts=conflicts,
        doh_ok=doh_ok,
        doh_ips=doh_ips,
        summary=summary,
        recommended_actions=actions,
    )


class _DiagnoseWorker(QThread):
    finished_ok = Signal(object)
    finished_err = Signal(str)

    def __init__(
        self,
        domain: str,
        zdir: str,
        vpn_running: bool,
        vpn_direct_domains: tuple[str, ...],
        vpn_force_domains: tuple[str, ...],
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._domain = domain
        self._zdir = zdir
        self._vpn_running = vpn_running
        self._vpn_direct_domains = vpn_direct_domains
        self._vpn_force_domains = vpn_force_domains

    def run(self) -> None:
        try:
            result = diagnose_site(
                self._domain,
                self._zdir,
                vpn_running=self._vpn_running,
                vpn_direct_domains=self._vpn_direct_domains,
                vpn_force_domains=self._vpn_force_domains,
            )
            self.finished_ok.emit(result)
        except Exception as exc:
            self.finished_err.emit(str(exc))


_DIALOG_QSS = """
QDialog#SiteTroubleshooterDialog {
    background-color: #0E1117;
    color: #E6EAF2;
    font-family: "Segoe UI", "Inter", sans-serif;
    font-size: 13px;
}
QFrame#DoctorCard {
    background-color: #161B26;
    border: 1px solid #242C3D;
    border-radius: 12px;
}
QLabel#DoctorTitle {
    font-size: 17px;
    font-weight: 700;
    color: #F3F6FA;
}
QLabel#DoctorMuted {
    color: #8B97A8;
    font-size: 12px;
}
QLineEdit#DoctorInput {
    background-color: #0E1117;
    border: 1px solid #2A3447;
    border-radius: 8px;
    padding: 8px 12px;
    color: #F3F6FA;
}
QLineEdit#DoctorInput:focus {
    border-color: #3B7BFF;
}
QPushButton#DoctorPrimaryBtn {
    background-color: #3B7BFF;
    border: 1px solid #5590FF;
    border-radius: 8px;
    padding: 8px 16px;
    color: #FFFFFF;
    font-weight: 600;
}
QPushButton#DoctorPrimaryBtn:hover {
    background-color: #4C87FF;
}
QPushButton#DoctorPrimaryBtn:disabled {
    background-color: #203152;
    border-color: #283D66;
    color: #7D8BA3;
}
QPushButton#DoctorActionBtn {
    background-color: #1D2535;
    border: 1px solid #303C54;
    border-radius: 8px;
    padding: 7px 12px;
    color: #E6EAF2;
    font-weight: 500;
}
QPushButton#DoctorActionBtn:hover {
    background-color: #253047;
    border-color: #3B7BFF;
}
QPushButton#DoctorActionBtn:disabled {
    color: #5C677A;
    border-color: #222938;
}
QListWidget#DoctorConflicts {
    background-color: #0E1117;
    border: 1px solid #242C3D;
    border-radius: 8px;
    padding: 4px;
    color: #E6EAF2;
}
"""


def _pill_style(state: str) -> str:
    palettes = {
        "ok": ("#0F2A22", "#10B981", "#6EE7B7"),
        "fail": ("#2D161A", "#EF4444", "#FCA5A5"),
        "warn": ("#2C2312", "#F59E0B", "#FCD34D"),
        "idle": ("#161B26", "#2A3447", "#8B97A8"),
    }
    bg, border, fg = palettes.get(state, palettes["idle"])
    return (
        f"background-color: {bg}; border: 1px solid {border}; color: {fg}; "
        "border-radius: 9px; padding: 5px 10px; font-size: 12px; font-weight: 600;"
    )


class SiteTroubleshooterDialog(QDialog):
    """Obsidian dark-themed dialog for staged site diagnostics and 1-click fixes."""

    def __init__(
        self,
        zdir: str,
        initial_domain: str = "",
        vpn_running: bool = False,
        vpn_direct_domains: tuple[str, ...] = (),
        vpn_force_domains: tuple[str, ...] = (),
        on_add_general: Optional[Callable[[str], None]] = None,
        on_remove_exclude: Optional[Callable[[str], None]] = None,
        on_route_vpn: Optional[Callable[[str], None]] = None,
        on_enable_doh: Optional[Callable[[str], None]] = None,
        on_auto_strategy: Optional[Callable[[str], None]] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("SiteTroubleshooterDialog")
        self.setWindowTitle("Диагностика сайта")
        self.resize(660, 500)
        self.setStyleSheet(_DIALOG_QSS)

        self._zdir = zdir
        self._vpn_running = vpn_running
        self._vpn_direct_domains = tuple(vpn_direct_domains)
        self._vpn_force_domains = tuple(vpn_force_domains)
        self._callbacks: dict[str, Optional[Callable[[str], None]]] = {
            "add_to_general": on_add_general,
            "remove_from_exclude": on_remove_exclude,
            "route_via_vpn": on_route_vpn,
            "enable_doh": on_enable_doh,
            "run_auto_strategy": on_auto_strategy,
        }
        self._worker: Optional[_DiagnoseWorker] = None
        self.last_diagnosis: Optional[SiteDiagnosis] = None

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        title = QLabel("Почему не открывается сайт?")
        title.setObjectName("DoctorTitle")
        root.addWidget(title)

        subtitle = QLabel(
            "Пошаговая проверка DNS → TCP → TLS → 36 КБ → HTTP → QUIC и поиск конфликтов в списках."
        )
        subtitle.setObjectName("DoctorMuted")
        subtitle.setWordWrap(True)
        root.addWidget(subtitle)

        input_row = QHBoxLayout()
        input_row.setSpacing(8)
        self.domain_edit = QLineEdit()
        self.domain_edit.setObjectName("DoctorInput")
        self.domain_edit.setPlaceholderText("Например: discord.com или https://youtube.com")
        if initial_domain:
            self.domain_edit.setText(initial_domain)
        self.domain_edit.returnPressed.connect(self.start_diagnosis)

        self.check_btn = QPushButton("Проверить")
        self.check_btn.setObjectName("DoctorPrimaryBtn")
        self.check_btn.clicked.connect(self.start_diagnosis)

        input_row.addWidget(self.domain_edit, 1)
        input_row.addWidget(self.check_btn)
        root.addLayout(input_row)

        stages_card = QFrame()
        stages_card.setObjectName("DoctorCard")
        stages_lay = QHBoxLayout(stages_card)
        stages_lay.setContentsMargins(12, 10, 12, 10)
        stages_lay.setSpacing(8)
        self.stage_pills: dict[str, QLabel] = {}
        for key, label in _STAGE_ORDER:
            pill = QLabel(label)
            pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
            pill.setStyleSheet(_pill_style("idle"))
            self.stage_pills[key] = pill
            stages_lay.addWidget(pill, 1)
        root.addWidget(stages_card)

        summary_card = QFrame()
        summary_card.setObjectName("DoctorCard")
        summary_lay = QVBoxLayout(summary_card)
        summary_lay.setContentsMargins(14, 12, 14, 12)
        summary_lay.setSpacing(8)

        summary_hdr = QLabel("Результат анализа")
        summary_hdr.setStyleSheet("font-weight: 600; color: #F3F6FA;")
        summary_lay.addWidget(summary_hdr)

        self.summary_label = QLabel("Введите домен и нажмите «Проверить».")
        self.summary_label.setWordWrap(True)
        self.summary_label.setStyleSheet("color: #CFD7E6;")
        summary_lay.addWidget(self.summary_label)

        conflicts_hdr = QLabel("Найденные конфликты и записи")
        conflicts_hdr.setObjectName("DoctorMuted")
        summary_lay.addWidget(conflicts_hdr)

        self.conflicts_list = QListWidget()
        self.conflicts_list.setObjectName("DoctorConflicts")
        self.conflicts_list.setMinimumHeight(96)
        summary_lay.addWidget(self.conflicts_list, 1)

        root.addWidget(summary_card, 1)

        self.actions_card = QFrame()
        self.actions_card.setObjectName("DoctorCard")
        self.actions_layout = QHBoxLayout(self.actions_card)
        self.actions_layout.setContentsMargins(12, 10, 12, 10)
        self.actions_layout.setSpacing(8)
        self.action_buttons: dict[str, QPushButton] = {}
        self.actions_card.setVisible(False)
        root.addWidget(self.actions_card)

        bottom_row = QHBoxLayout()
        bottom_row.addStretch()
        self.close_btn = QPushButton("Закрыть")
        self.close_btn.setObjectName("DoctorActionBtn")
        self.close_btn.clicked.connect(self.accept)
        bottom_row.addWidget(self.close_btn)
        root.addLayout(bottom_row)

    def _reset_pills(self) -> None:
        for key, label in _STAGE_ORDER:
            pill = self.stage_pills[key]
            pill.setText(label)
            pill.setStyleSheet(_pill_style("idle"))
            pill.setToolTip("")

    def _clear_actions(self) -> None:
        self.action_buttons.clear()
        while self.actions_layout.count():
            item = self.actions_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        self.actions_card.setVisible(False)

    def start_diagnosis(self) -> None:
        raw = self.domain_edit.text().strip()
        try:
            norm = normalize_domain(raw)
        except ValueError as exc:
            self._reset_pills()
            self._clear_actions()
            self.conflicts_list.clear()
            self.summary_label.setText(f"Ошибка ввода: {exc}")
            return

        if self._worker is not None and self._worker.isRunning():
            return

        self.domain_edit.setText(norm)
        self.check_btn.setEnabled(False)
        self.check_btn.setText("Проверка...")
        self._reset_pills()
        self._clear_actions()
        self.conflicts_list.clear()
        self.summary_label.setText(f"Выполняется пошаговая проверка {norm}...")

        worker = _DiagnoseWorker(
            norm,
            self._zdir,
            self._vpn_running,
            self._vpn_direct_domains,
            self._vpn_force_domains,
            parent=self,
        )
        worker.finished_ok.connect(self._on_diagnosis_done)
        worker.finished_err.connect(self._on_diagnosis_error)
        worker.finished.connect(self._on_worker_finished)
        self._worker = worker
        worker.start()

    def _on_worker_finished(self) -> None:
        self.check_btn.setEnabled(True)
        self.check_btn.setText("Проверить")
        if self._worker is not None:
            self._worker.deleteLater()
            self._worker = None

    def _on_diagnosis_error(self, error_text: str) -> None:
        self.summary_label.setText(f"Ошибка диагностики: {error_text}")

    def _on_diagnosis_done(self, diagnosis: SiteDiagnosis) -> None:
        self.apply_diagnosis(diagnosis)

    def apply_diagnosis(self, diagnosis: SiteDiagnosis) -> None:
        """Render a SiteDiagnosis in the dialog (usable from worker or unit tests)."""
        self.last_diagnosis = diagnosis
        probe = diagnosis.probe
        failed = probe.failed_stage

        linear_stages = ("DNS", "TCP", "TLS", "DATA_36KB", "HTTP")
        failed_idx = linear_stages.index(failed) if failed in linear_stages else -1

        for idx, stage_key in enumerate(linear_stages):
            pill = self.stage_pills[stage_key]
            base_label = dict(_STAGE_ORDER)[stage_key]
            if failed_idx == -1:
                pill.setStyleSheet(_pill_style("ok"))
                if stage_key == "DNS" and probe.dns_ms > 0:
                    pill.setText(f"{base_label} · {probe.dns_ms:.0f} мс")
                elif stage_key == "TCP" and probe.tcp_ms > 0:
                    pill.setText(f"{base_label} · {probe.tcp_ms:.0f} мс")
                elif stage_key == "TLS" and probe.tls_ms > 0:
                    pill.setText(f"{base_label} · {probe.tls_ms:.0f} мс")
                elif stage_key == "HTTP" and probe.http_code:
                    pill.setText(f"{base_label} · {probe.http_code}")
                else:
                    pill.setText(base_label)
            elif idx < failed_idx:
                pill.setStyleSheet(_pill_style("ok"))
                pill.setText(base_label)
            elif idx == failed_idx:
                pill.setStyleSheet(_pill_style("fail"))
                pill.setText(f"{base_label} ✕")
            else:
                pill.setStyleSheet(_pill_style("idle"))
                pill.setText(base_label)
            pill.setToolTip(probe.detail)

        quic_pill = self.stage_pills["QUIC"]
        if probe.quic_ok is True:
            quic_pill.setStyleSheet(_pill_style("ok"))
            quic_pill.setText("QUIC ✓")
        elif probe.quic_ok is False:
            quic_pill.setStyleSheet(_pill_style("warn" if failed == "QUIC" else "fail"))
            quic_pill.setText("QUIC ✕")
        else:
            quic_pill.setStyleSheet(_pill_style("idle"))
            quic_pill.setText("QUIC · н/д")

        self.summary_label.setText(diagnosis.summary)

        self.conflicts_list.clear()
        if diagnosis.conflicts:
            for item_text in diagnosis.conflicts:
                self.conflicts_list.addItem(QListWidgetItem(item_text))
        else:
            self.conflicts_list.addItem(QListWidgetItem("Конфликтов не обнаружено."))

        self._clear_actions()
        if diagnosis.recommended_actions:
            for key, label in diagnosis.recommended_actions:
                btn = QPushButton(label)
                btn.setObjectName("DoctorActionBtn")
                cb = self._callbacks.get(key)
                if cb is not None:
                    btn.clicked.connect(lambda _checked=False, f=cb, d=diagnosis.domain: f(d))
                else:
                    btn.setEnabled(False)
                    btn.setToolTip("Действие недоступно в этом контексте")
                self.action_buttons[key] = btn
                self.actions_layout.addWidget(btn)
            self.actions_layout.addStretch()
            self.actions_card.setVisible(True)

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._worker is not None and self._worker.isRunning():
            _detach_thread(self._worker)
            self._worker = None
        super().closeEvent(event)
