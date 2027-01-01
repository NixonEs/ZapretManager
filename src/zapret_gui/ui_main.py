from __future__ import annotations

import datetime
import os
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QPoint, QSize, Qt, QTimer
from PySide6.QtGui import (
    QAction,
    QCloseEvent,
    QColor,
    QHideEvent,
    QKeySequence,
    QResizeEvent,
    QShortcut,
    QShowEvent,
)
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from . import APP_VERSION
from . import backend as bk
from . import backup_zip
from . import lan_proxy as lp
from . import metrics as mt
from . import tg_lan
from . import tg_proxy as tg
from . import watchdog as wd
from .config import (
    AppConfig,
    CONFIG_PATH,
    SAFE_SYSTEM_ZAPRET_DIR,
    get_bundled_zapret_dir,
    is_path_risky_for_service,
    load_config,
    save_config,
    should_run_update_check,
)
from .help_content import HELP_SECTIONS, TOOLTIPS
from .interface_text import translate_widgets
from .network_diagnostics import DIAGNOSTICS as NET_DIAG_PATH, test_network
from .pending_changes import PendingChange, PendingChangeManager, PendingChangesBar
from .site_troubleshooter import SiteTroubleshooterDialog
from .theme import ZapretStyle, create_app_icon, create_nav_icon, interface_stylesheet
from .ui_dialogs import AutoStrategyDialog, BrowserScanDialog, _detach_running_thread
from .vpn_page import DATA as VPN_DATA, VpnPage
from .widgets import (
    Card,
    CollapsibleLogDrawer,
    CollapsibleSection,
    FlowLayout,
    InfoButton,
    MetricTile,
    ModeChip,
    OptionTileGroup,
    PowerOrbButton,
    SparklineMetricTile,
    StatusPill,
    TableWithEmptyState,
    ToastBanner,
    ToggleSwitch,
    WorkerThread,
)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        app = QApplication.instance()
        if app is not None and not isinstance(app.style(), ZapretStyle):
            app.setStyle(ZapretStyle("Fusion"))

        self.cfg: AppConfig = load_config()
        self._workers: list[WorkerThread] = []
        self._busy_workers: list[WorkerThread] = []
        self._loading_lists = False
        self._pending_hosts_remote = ""
        self._pending_app_release: bk.AppReleaseInfo | None = None
        self._pending_release: bk.ReleaseInfo | None = None
        self._pending_tg_release: tg.TgReleaseInfo | None = None
        self._last_diag_items: list[bk.DiagnosticItem] = []
        self._last_test_results: list[bk.ConnectivityResult] = []
        self._force_quit = False
        self._quitting = False
        self._proc_metrics = mt.ProcessMetricsCollector()
        self._proc_metrics_lock = threading.Lock()
        self._tg_tracker = mt.TgTrafficTracker()
        self._metrics_history = mt.MetricsHistory(max_points=30)
        self._pulse_busy = False
        self._status_poll_busy = False
        self._tg_poll_busy = False
        self._refresh_all_busy = False
        self._vpn_tab_index = 6
        self._loading_settings = False
        self._loading_tg_form = False
        self._installed_strategy = ""
        self._saved_yt_mode = ""
        self._saved_ipset_mode = ""
        self._saved_gf_mode = ""
        self._saved_gf_tcp = "1024-65535"
        self._saved_gf_udp = "1024-65535"
        self.pending_changes = PendingChangeManager(self)
        self._watchdog = wd.WatchdogMonitor()
        self._net_tracker = wd.NetworkProfileTracker()
        self._current_network: Optional[str] = None
        self._bg_tick_counter = 0
        self._net_poll_counter = 0
        self._net_switch_busy = False
        self._last_zapret_running = False
        self._last_tg_running = False
        self._last_active_strategy = ""
        self._last_strategies: list[str] = []
        self._watchdog_pending_event: Optional[wd.WatchdogEvent] = None
        self._lan_proxy = lp.LanHttpProxyServer(
            port=self.cfg.lan_proxy_port,
            mode=self.cfg.lan_proxy_mode,
            zdir=self.cfg.zapret_dir,
        )

        if app is not None:
            app.setProperty("interface_language", self.cfg.language)

        self.setWindowTitle(f"Zapret Manager v{APP_VERSION}")
        self.setMinimumSize(960, 640)
        self.resize(self.cfg.window_width, self.cfg.window_height)
        self._restore_window_position()
        self.setStyleSheet(interface_stylesheet(self.cfg.theme))
        self.setWindowIcon(create_app_icon(True))

        self._build_ui()
        if self.cfg.language != "ru":
            translate_widgets(self, self.cfg.language)
            self.vpn_page.sync()
        self.toast = ToastBanner(self)
        self._setup_shortcuts()
        self._setup_tray()
        self._switch_page(self.cfg.last_tab)
        self.refresh_all()

        self._timer = QTimer(self)
        self._timer.setInterval(8000)
        self._timer.timeout.connect(self._on_timer_tick)
        self._timer.start()

        self._pulse_timer = QTimer(self)
        self._pulse_timer.setInterval(60000)
        self._pulse_timer.timeout.connect(self._on_auto_pulse_tick)
        if self.cfg.live_metrics_enabled:
            if not self.cfg.start_minimized:
                self._pulse_timer.start()
            QTimer.singleShot(1800, self, self._on_auto_pulse_tick)

        if self.cfg.auto_check_updates:
            QTimer.singleShot(1400, self, self._auto_check_app_updates_silent)
        if not bk.validate_zapret_dir(self.cfg.zapret_dir):
            QTimer.singleShot(350, self, self._prompt_missing_zapret_dir)
        elif self.cfg.auto_check_updates:
            QTimer.singleShot(2200, self, self._auto_check_updates_silent)
        if self.cfg.auto_check_updates and self.cfg.tg_proxy_exe and Path(self.cfg.tg_proxy_exe).is_file():
            QTimer.singleShot(3200, self, self._auto_check_tg_updates_silent)
        if self.cfg.lan_proxy_enabled:
            QTimer.singleShot(500, self, self._autostart_lan_proxy)

    NAV_SPECS = [
        ("home", "Главная"),
        ("settings", "Настройки 2.0"),
        ("tg", "TG WS Proxy"),
        ("lists", "Списки и исключения"),
        ("diag", "Диагностика и тесты"),
        ("help", "Справка по функциям"),
        ("vpn", "VPN"),
    ]

    # ------------------------------------------------------------------ UI Build
    def _build_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(252)
        sb_lay = QVBoxLayout(sidebar)
        sb_lay.setContentsMargins(14, 18, 14, 14)
        sb_lay.setSpacing(8)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        logo_lbl = QLabel()
        logo_lbl.setPixmap(create_app_icon(True).pixmap(30, 30))
        logo_lbl.setFixedSize(30, 30)
        brand_row.addWidget(logo_lbl)

        brand_txt = QVBoxLayout()
        brand_txt.setContentsMargins(0, 0, 0, 0)
        brand_txt.setSpacing(1)
        title = QLabel("Zapret Manager")
        title.setObjectName("AppTitle")
        self.sb_subtitle = QLabel(f"v{APP_VERSION} • Zapret ...")
        self.sb_subtitle.setObjectName("AppSubtitle")
        brand_txt.addWidget(title)
        brand_txt.addWidget(self.sb_subtitle)
        brand_row.addLayout(brand_txt, 1)
        sb_lay.addLayout(brand_row)
        sb_lay.addSpacing(10)

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav_buttons: list[QPushButton] = []
        for idx, (_icon_name, text) in enumerate(self.NAV_SPECS):
            btn = QPushButton(text)
            btn.setObjectName("NavBtn")
            btn.setCheckable(True)
            btn.setIconSize(QSize(18, 18))
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            if idx == 0:
                btn.setChecked(True)
            btn.clicked.connect(lambda _=False, i=idx: self._switch_page(i))
            self.nav_group.addButton(btn, idx)
            self.nav_buttons.append(btn)
            sb_lay.addWidget(btn)

        self._refresh_nav_icons()
        sb_lay.addStretch()

        # Pending changes bar (above status/footer in left sidebar)
        self.pending_bar = PendingChangesBar(self.pending_changes, sidebar)
        self.pending_bar.apply_requested.connect(self._on_apply_pending_changes)
        sb_lay.addWidget(self.pending_bar)

        # Tray option toggle
        self.chk_tray = ToggleSwitch("Сворачивать в трей")
        self.chk_tray.setChecked(self.cfg.minimize_to_tray)
        self.chk_tray.toggled.connect(self._on_tray_toggle)
        sb_lay.addWidget(self.chk_tray)

        # Sidebar status card
        sb_card = QFrame()
        sb_card.setObjectName("SidebarStatusCard")
        sc_lay = QVBoxLayout(sb_card)
        sc_lay.setContentsMargins(12, 10, 12, 10)
        sc_lay.setSpacing(7)

        row1 = QHBoxLayout()
        row1.addWidget(QLabel("Служба:"))
        row1.addStretch()
        self.sb_svc_pill = StatusPill("...", "muted", min_width=94)
        row1.addWidget(self.sb_svc_pill)
        sc_lay.addLayout(row1)

        self.sb_pid_lbl = QLabel("winws2.exe: —")
        self.sb_pid_lbl.setObjectName("MutedText")
        sc_lay.addWidget(self.sb_pid_lbl)

        row_tg = QHBoxLayout()
        row_tg.addWidget(QLabel("TG Proxy:"))
        row_tg.addStretch()
        self.sb_tg_pill = StatusPill("...", "muted", min_width=94)
        row_tg.addWidget(self.sb_tg_pill)
        sc_lay.addLayout(row_tg)

        self.sb_admin_pill = StatusPill("...", "muted")
        sc_lay.addWidget(self.sb_admin_pill)

        self.btn_elevate = QPushButton("Запустить от админа")
        self.btn_elevate.setObjectName("WarnBtn")
        self.btn_elevate.setIcon(create_nav_icon("warn", "#FCD34D", 16))
        self.btn_elevate.setIconSize(QSize(16, 16))
        self.btn_elevate.setToolTip(
            "Сейчас программа запущена без прав администратора. "
            "Нажмите для перезапуска с запросом UAC — это нужно для управления службой zapret и драйвером WinDivert."
        )
        self.btn_elevate.clicked.connect(self._on_relaunch_admin)
        sc_lay.addWidget(self.btn_elevate)

        sb_lay.addWidget(sb_card)

        btn_dir = QPushButton("Сменить папку Zapret...")
        btn_dir.clicked.connect(self._on_pick_dir)
        sb_lay.addWidget(btn_dir)

        outer.addWidget(sidebar)

        # Right panel: slim fixed-height busy indicator slot + stacked pages
        right_panel = QWidget()
        right_lay = QVBoxLayout(right_panel)
        right_lay.setContentsMargins(0, 0, 0, 0)
        right_lay.setSpacing(0)

        busy_slot = QWidget()
        busy_slot.setFixedHeight(3)
        busy_slot_lay = QVBoxLayout(busy_slot)
        busy_slot_lay.setContentsMargins(0, 0, 0, 0)
        busy_slot_lay.setSpacing(0)

        self.busy_bar = QProgressBar()
        self.busy_bar.setObjectName("BusyBar")
        self.busy_bar.setTextVisible(False)
        self.busy_bar.setRange(0, 0)
        self.busy_bar.hide()
        busy_slot_lay.addWidget(self.busy_bar)
        right_lay.addWidget(busy_slot)

        self.stack = QStackedWidget()
        right_lay.addWidget(self.stack, 1)
        outer.addWidget(right_panel, 1)

        self.stack.addWidget(self._build_page_home())
        self.stack.addWidget(self._build_page_settings())
        self.stack.addWidget(self._build_page_tg_proxy())
        self.stack.addWidget(self._build_page_lists())
        self.stack.addWidget(self._build_page_diag())
        self.stack.addWidget(self._build_page_help())
        self.vpn_page = VpnPage(self, self.btn_home_vpn)
        self._vpn_tab_index = self.stack.addWidget(self._wrap_scroll(self.vpn_page))

    def _wrap_scroll(self, inner: QWidget) -> QScrollArea:
        inner.setObjectName("ScrollPage")
        sa = QScrollArea()
        sa.setWidgetResizable(True)
        sa.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        sa.setFrameShape(QFrame.Shape.NoFrame)
        sa.setWidget(inner)
        return sa

    def _tooltip_html(self, topic_key: str) -> str:
        title, body = TOOLTIPS.get(topic_key, ("", ""))
        if not title:
            return ""
        first_line = body.splitlines()[0] if body else ""
        return f"<b>{title}</b><br>{first_line}"

    def _refresh_nav_icons(self) -> None:
        cur = self.stack.currentIndex() if hasattr(self, "stack") else 0
        for idx, (icon_name, _title) in enumerate(self.NAV_SPECS):
            color = "#FFFFFF" if idx == cur else "#8B97A8"
            has_badge = (
                idx == 0 and (self._pending_release is not None or self._pending_app_release is not None)
            ) or (idx == 2 and self._pending_tg_release is not None)
            self.nav_buttons[idx].setIcon(create_nav_icon(icon_name, color, 18, badge=has_badge))

    def _switch_page(self, index: int) -> None:
        idx = max(0, min(index, len(self.NAV_SPECS) - 1))
        self.stack.setCurrentIndex(idx)
        if 0 <= idx < len(self.nav_buttons):
            self.nav_buttons[idx].setChecked(True)
        self.cfg.last_tab = idx
        self._refresh_nav_icons()

    def show_toast(self, message: str, kind: str = "info", duration_ms: int = 3400) -> None:
        if hasattr(self, "toast"):
            self.toast.show_toast(message, kind, duration_ms)

    def _restore_window_position(self) -> None:
        if self.cfg.window_x is None or self.cfg.window_y is None:
            return
        pt = QPoint(self.cfg.window_x, self.cfg.window_y)
        for scr in QApplication.screens():
            avail = scr.availableGeometry()
            if avail.contains(pt):
                self.move(pt)
                return

    def _save_ui_state(self) -> None:
        if not self.isMaximized() and not self.isMinimized():
            self.cfg.window_width = max(960, self.width())
            self.cfg.window_height = max(640, self.height())
            self.cfg.window_x = self.x()
            self.cfg.window_y = self.y()
        self.cfg.last_tab = self.stack.currentIndex()
        try:
            save_config(self.cfg)
        except OSError:
            pass

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        if hasattr(self, "toast"):
            self.toast.reposition()

    def _setup_shortcuts(self) -> None:
        for idx in range(len(self.NAV_SPECS)):
            sc = QShortcut(QKeySequence(f"Ctrl+{idx + 1}"), self)
            sc.activated.connect(lambda i=idx: self._switch_page(i))
        sc_f5 = QShortcut(QKeySequence(Qt.Key.Key_F5), self)
        sc_f5.activated.connect(self.refresh_all)
        sc_save = QShortcut(QKeySequence("Ctrl+S"), self)
        sc_save.activated.connect(self._on_shortcut_save)
        sc_find = QShortcut(QKeySequence("Ctrl+F"), self)
        sc_find.activated.connect(self._on_shortcut_find)

    def _on_shortcut_save(self) -> None:
        idx = self.stack.currentIndex()
        if idx == 3:
            fn = self.list_tab_filenames[self.list_tabs.currentIndex()]
            if not self.list_editors[fn].isReadOnly():
                self._on_save_list(fn, False)
        elif idx == 2:
            self._on_tg_save_config(False)

    def _on_shortcut_find(self) -> None:
        idx = self.stack.currentIndex()
        if idx == 3:
            fn = self.list_tab_filenames[self.list_tabs.currentIndex()]
            box = self.list_search_edits.get(fn)
            if box is not None:
                box.setFocus()
                box.selectAll()
        elif idx == 5:
            self.edit_help_search.setFocus()
            self.edit_help_search.selectAll()

    def _build_update_banner(
        self,
        object_name: str,
        default_text: str,
        apply_label: str,
        apply_cb: Callable[[], None],
        release_label: str,
        release_cb: Callable[[], None],
        apply_tooltip: str = "",
    ) -> tuple[QFrame, QLabel, QPushButton]:
        banner = QFrame()
        banner.setObjectName(object_name)
        b_lay = QHBoxLayout(banner)
        b_lay.setContentsMargins(14, 10, 14, 10)
        b_lay.setSpacing(8)
        lbl = QLabel(default_text)
        lbl.setWordWrap(True)
        lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        btn_apply = QPushButton(apply_label)
        if apply_tooltip:
            btn_apply.setToolTip(apply_tooltip)
        btn_apply.setObjectName("PrimaryBtn")
        btn_apply.clicked.connect(apply_cb)
        btn_rel = QPushButton(release_label)
        btn_rel.clicked.connect(release_cb)
        btn_hide = QPushButton("Скрыть")
        btn_hide.clicked.connect(banner.hide)
        b_lay.addWidget(lbl, 1)
        b_lay.addWidget(btn_apply)
        b_lay.addWidget(btn_rel)
        b_lay.addWidget(btn_hide)
        banner.hide()
        return banner, lbl, btn_apply

    # ------------------------------------------------------------------ Page 1: Home (Obsidian Bento Dashboard)
    def _build_page_home(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(12)

        # Header + top quick actions
        top_hdr = QHBoxLayout()
        hdr = QLabel("Панель управления")
        hdr.setObjectName("PageTitle")
        top_hdr.addWidget(hdr)
        top_hdr.addStretch()

        self.btn_home_doctor = QPushButton("Сайт не открывается?")
        self.btn_home_doctor.setObjectName("WarnBtn")
        self.btn_home_doctor.setToolTip("Пошаговая диагностика конкретного домена (DNS → TCP → TLS → 36 КБ → HTTP)")
        self.btn_home_doctor.clicked.connect(self._on_open_site_troubleshooter)

        btn_refresh = QPushButton("Обновить")
        btn_refresh.setIcon(create_nav_icon("refresh", "#DCE4EE", 16))
        btn_refresh.setIconSize(QSize(16, 16))
        btn_refresh.setToolTip("Обновить статус служб и параметров (F5)")
        btn_refresh.clicked.connect(self.refresh_all)

        top_hdr.addWidget(self.btn_home_doctor)
        top_hdr.addWidget(btn_refresh)
        lay.addLayout(top_hdr)

        self.btn_home_vpn = QPushButton("Включить VPN")
        self.btn_home_vpn.setMinimumHeight(54)
        self.btn_home_vpn.setObjectName("PrimaryBtn")
        self.btn_home_vpn.setStyleSheet("font-size: 15px; font-weight: 600;")
        lay.addWidget(self.btn_home_vpn)
        self.vpn_start_progress = QProgressBar()
        self.vpn_start_progress.setRange(0, 0)
        self.vpn_start_progress.setTextVisible(False)
        self.vpn_start_progress.setFixedHeight(7)
        self.vpn_start_progress.hide()
        lay.addWidget(self.vpn_start_progress)

        # App Self-Update Banner (hidden by default)
        self.banner_app_update, self.lbl_app_banner_update, self.btn_app_banner_update_now = self._build_update_banner(
            "BannerAppUpdate",
            "Доступно обновление ZapretManager",
            "Обновить",
            self._on_apply_app_update,
            "Что нового",
            self._on_open_app_release_page,
            apply_tooltip="Обновить и перезапустить ZapretManager",
        )
        lay.addWidget(self.banner_app_update)

        # Zapret core auto-update banner (hidden by default)
        self.banner_update, self.lbl_banner_update, self.btn_banner_update_now = self._build_update_banner(
            "BannerInfo",
            "Доступно обновление Zapret",
            "Обновить сейчас",
            self._on_apply_zapret_update,
            "Страница релиза",
            self._on_open_release_page,
        )
        lay.addWidget(self.banner_update)

        # Quiet Watchdog Alert Banner (hidden by default)
        self.watchdog_banner = QFrame()
        self.watchdog_banner.setObjectName("WatchdogBanner")
        self.watchdog_banner.setStyleSheet(
            "QFrame#WatchdogBanner { background-color: rgba(245, 158, 11, 0.14); "
            "border: 1px solid rgba(245, 158, 11, 0.45); border-radius: 12px; }"
        )
        wd_lay = QHBoxLayout(self.watchdog_banner)
        wd_lay.setContentsMargins(14, 10, 14, 10)
        wd_lay.setSpacing(10)
        self.lbl_watchdog_msg = QLabel("")
        self.lbl_watchdog_msg.setWordWrap(True)
        self.lbl_watchdog_msg.setStyleSheet("color: #FCD34D; font-weight: 600; font-size: 12px;")
        self.btn_watchdog_primary = QPushButton("Перезапустить")
        self.btn_watchdog_primary.setObjectName("PrimaryBtn")
        self.btn_watchdog_primary.clicked.connect(self._on_watchdog_primary_action)
        self.btn_watchdog_secondary = QPushButton("")
        self.btn_watchdog_secondary.setObjectName("AccentBtn")
        self.btn_watchdog_secondary.clicked.connect(self._on_watchdog_secondary_action)
        self.btn_watchdog_secondary.hide()
        self.btn_watchdog_dismiss = QPushButton("Скрыть")
        self.btn_watchdog_dismiss.clicked.connect(self.watchdog_banner.hide)
        wd_lay.addWidget(self.lbl_watchdog_msg, 1)
        wd_lay.addWidget(self.btn_watchdog_primary)
        wd_lay.addWidget(self.btn_watchdog_secondary)
        wd_lay.addWidget(self.btn_watchdog_dismiss)
        self.watchdog_banner.setVisible(False)
        lay.addWidget(self.watchdog_banner)

        # Hero Protection Card
        self.hero_card = QFrame()
        self.hero_card.setObjectName("HeroCard")
        hero_lay = QHBoxLayout(self.hero_card)
        hero_lay.setContentsMargins(20, 18, 20, 18)
        hero_lay.setSpacing(18)

        self.btn_power_orb = PowerOrbButton()
        self.btn_power_orb.setToolTip("Нажмите, чтобы поставить на паузу (VPN), возобновить или установить службу")
        self.btn_power_orb.clicked.connect(self._on_hero_orb_clicked)
        hero_lay.addWidget(self.btn_power_orb, 0, Qt.AlignmentFlag.AlignVCenter)

        hero_mid = QVBoxLayout()
        hero_mid.setSpacing(7)

        hero_title_row = QHBoxLayout()
        hero_title_row.setSpacing(10)
        self.lbl_hero_title = QLabel("Проверка состояния...")
        self.lbl_hero_title.setObjectName("HeroTitle")
        self.pill_home_state = StatusPill("Проверка...", "muted")
        hero_title_row.addWidget(self.lbl_hero_title)
        hero_title_row.addWidget(self.pill_home_state)
        hero_title_row.addWidget(InfoButton("service_status"))
        hero_title_row.addStretch()
        hero_mid.addLayout(hero_title_row)

        self.lbl_strategy = QLabel("Стратегия: —")
        self.lbl_strategy.setStyleSheet("font-size: 13px; font-weight: 600; color: #67E8F9;")
        hero_mid.addWidget(self.lbl_strategy)

        self.lbl_hero_sub = QLabel("Контроль системной службы zapret и драйвера WinDivert.")
        self.lbl_hero_sub.setObjectName("MutedText")
        self.lbl_hero_sub.setWordWrap(True)
        hero_mid.addWidget(self.lbl_hero_sub)

        chips_row = FlowLayout(h_spacing=6, v_spacing=6)
        self.chip_winws = ModeChip("winws2: —")
        self.chip_windivert = ModeChip("WinDivert: —")
        self.chip_ytws = ModeChip("YouTube WS: —")
        self.chip_ipset = ModeChip("IPSet: —")
        self.chip_gf = ModeChip("GameFilter: —")
        for ch in (self.chip_winws, self.chip_windivert, self.chip_ytws, self.chip_ipset, self.chip_gf):
            chips_row.addWidget(ch)
        hero_mid.addLayout(chips_row)

        hero_actions = QHBoxLayout()
        hero_actions.setSpacing(8)
        self.btn_pause_resume = QPushButton("Пауза (VPN)")
        self.btn_pause_resume.setObjectName("WarnBtn")
        self.btn_pause_resume.setToolTip(self._tooltip_html("pause_service"))
        self.btn_pause_resume.clicked.connect(self._on_pause_resume_service)

        self.btn_restart = QPushButton("Перезапустить")
        self.btn_restart.setObjectName("SuccessBtn")
        self.btn_restart.setToolTip(self._tooltip_html("restart_service"))
        self.btn_restart.clicked.connect(self._on_restart_service)

        self.btn_remove = QPushButton("Удалить службы")
        self.btn_remove.setObjectName("DangerBtn")
        self.btn_remove.setToolTip(self._tooltip_html("remove_service"))
        self.btn_remove.clicked.connect(self._on_remove_service)

        hero_actions.addWidget(self.btn_pause_resume)
        hero_actions.addWidget(self.btn_restart)
        hero_actions.addWidget(self.btn_remove)
        hero_actions.addStretch()
        hero_mid.addLayout(hero_actions)
        hero_lay.addLayout(hero_mid, 1)
        lay.addWidget(self.hero_card)

        # 2-Column Bento Grid
        bento_row = QHBoxLayout()
        bento_row.setSpacing(14)

        # Left Bento Card: Strategy Selector
        strat_card = Card()
        strat_card.add_header(
            "Стратегия обхода",
            "Выберите профиль .bat и примените к службе — или подберите лучший автоматически.",
            "strategy",
        )
        self.combo_strategy = QComboBox()
        self.combo_strategy.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.combo_strategy.setMinimumContentsLength(16)
        self.combo_strategy.currentTextChanged.connect(self._on_strategy_selection_changed)
        strat_card.root.addWidget(self.combo_strategy)

        s_btns = QHBoxLayout()
        s_btns.setSpacing(8)
        self.btn_install = QPushButton("Применить службу")
        self.btn_install.setObjectName("PrimaryBtn")
        self.btn_install.clicked.connect(self._on_install_service)
        self.btn_auto_strategy = QPushButton("Автоподбор")
        self.btn_auto_strategy.setObjectName("AccentBtn")
        self.btn_auto_strategy.setIcon(create_nav_icon("bolt", "#67E8F9", 15))
        self.btn_auto_strategy.setIconSize(QSize(15, 15))
        self.btn_auto_strategy.setToolTip(self._tooltip_html("auto_strategy"))
        self.btn_auto_strategy.clicked.connect(self._on_auto_strategy)
        s_btns.addWidget(self.btn_install, 1)
        s_btns.addWidget(self.btn_auto_strategy)
        strat_card.root.addLayout(s_btns)

        self.lbl_folder = QLabel(self.cfg.zapret_dir)
        self.lbl_folder.setObjectName("MutedText")
        self.lbl_folder.setWordWrap(True)
        self.lbl_folder.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        strat_card.root.addWidget(self.lbl_folder)
        strat_card.root.addStretch()

        # Right Bento Card: TG WS Proxy quick control
        tg_home_card = Card()
        tg_hdr_right = QWidget()
        thr_lay = QHBoxLayout(tg_hdr_right)
        thr_lay.setContentsMargins(0, 0, 0, 0)
        thr_lay.setSpacing(8)
        self.pill_home_tg = StatusPill("...", "muted")
        self.sw_home_tg = ToggleSwitch("")
        self.sw_home_tg.setToolTip("Быстро запустить или остановить TG WS Proxy")
        self.sw_home_tg.toggled.connect(self._on_home_tg_toggle)
        thr_lay.addWidget(self.pill_home_tg)
        thr_lay.addWidget(self.sw_home_tg)
        tg_home_card.add_header(
            "TG WS Proxy",
            "Локальный MTProto-прокси Telegram.",
            "tg_proxy_status",
            tg_hdr_right,
        )

        tg_mini = QGridLayout()
        tg_mini.setHorizontalSpacing(14)
        tg_mini.setVerticalSpacing(6)
        self.home_tg_addr = QLabel("—")
        self.home_tg_addr.setStyleSheet("font-weight: 600; color: #F3F6FA;")
        self.home_tg_active = QLabel("—")
        self.home_tg_active.setStyleSheet("font-weight: 600; color: #6EE7B7;")
        self.home_tg_traffic = QLabel("—")
        self.home_tg_routes = QLabel("—")
        tg_mini.addWidget(QLabel("Адрес:"), 0, 0)
        tg_mini.addWidget(self.home_tg_addr, 0, 1)
        tg_mini.addWidget(QLabel("Активно:"), 0, 2)
        tg_mini.addWidget(self.home_tg_active, 0, 3)
        tg_mini.addWidget(QLabel("Трафик:"), 1, 0)
        tg_mini.addWidget(self.home_tg_traffic, 1, 1)
        tg_mini.addWidget(QLabel("WS / CF:"), 1, 2)
        tg_mini.addWidget(self.home_tg_routes, 1, 3)
        tg_mini.setColumnStretch(1, 1)
        tg_mini.setColumnStretch(3, 1)
        tg_home_card.root.addLayout(tg_mini)

        tg_home_btns = QHBoxLayout()
        tg_home_btns.setSpacing(8)
        btn_home_tg_open = QPushButton("Открыть в Telegram")
        btn_home_tg_open.setObjectName("AccentBtn")
        btn_home_tg_open.setIcon(create_nav_icon("tg", "#67E8F9", 15))
        btn_home_tg_open.setIconSize(QSize(15, 15))
        btn_home_tg_open.clicked.connect(self._on_tg_open_link)
        btn_home_tg_cfg = QPushButton("Настроить")
        btn_home_tg_cfg.setIcon(create_nav_icon("arrow_right", "#DCE4EE", 15))
        btn_home_tg_cfg.setIconSize(QSize(15, 15))
        btn_home_tg_cfg.clicked.connect(lambda: self._switch_page(2))
        tg_home_btns.addWidget(btn_home_tg_open, 1)
        tg_home_btns.addWidget(btn_home_tg_cfg)
        tg_home_card.root.addLayout(tg_home_btns)
        tg_home_card.root.addStretch()

        bento_row.addWidget(strat_card, 1)
        bento_row.addWidget(tg_home_card, 1)
        lay.addLayout(bento_row)

        # Compact Wi-Fi HTTP+PAC Proxy Card (YouTube / Zapret over LAN)
        lan_proxy_card = Card()
        lp_row = QHBoxLayout()
        lp_row.setContentsMargins(0, 0, 0, 0)
        lp_row.setSpacing(12)
        lp_left = QVBoxLayout()
        lp_left.setSpacing(2)
        lp_title_row = QHBoxLayout()
        lp_title_row.setSpacing(8)
        lp_title = QLabel("YouTube / Zapret по Wi-Fi")
        lp_title.setStyleSheet("font-size: 13px; font-weight: 700; color: #F3F6FA;")
        self.pill_lan_proxy = StatusPill("Выкл", "muted")
        lp_title_row.addWidget(lp_title)
        lp_title_row.addWidget(self.pill_lan_proxy)
        lp_title_row.addStretch()
        self.lbl_lan_proxy_info = QLabel("HTTP + proxy.pac для телефонов и ТВ в домашней сети")
        self.lbl_lan_proxy_info.setObjectName("MutedText")
        self.lbl_lan_proxy_info.setWordWrap(True)
        lp_left.addLayout(lp_title_row)
        lp_left.addWidget(self.lbl_lan_proxy_info)

        self.sw_lan_proxy = ToggleSwitch("")
        self.sw_lan_proxy.setToolTip("Включить или выключить HTTP + PAC прокси по Wi-Fi")
        self.sw_lan_proxy.toggled.connect(self._on_lan_proxy_toggled)
        self.btn_lan_proxy_setup = QPushButton("Настроить / QR")
        self.btn_lan_proxy_setup.setObjectName("AccentBtn")
        self.btn_lan_proxy_setup.clicked.connect(self._on_open_lan_proxy_dialog)

        lp_row.addLayout(lp_left, 1)
        lp_row.addWidget(self.sw_lan_proxy)
        lp_row.addWidget(self.btn_lan_proxy_setup)
        lan_proxy_card.root.addLayout(lp_row)
        lay.addWidget(lan_proxy_card)

        # Compact Live Metrics Bento Strip
        metrics_hdr = QHBoxLayout()
        metrics_hdr.setContentsMargins(2, 2, 2, 0)
        metrics_hdr.setSpacing(8)
        m_lbl = QLabel("Живые метрики")
        m_lbl.setObjectName("SectionTitle")
        metrics_hdr.addWidget(m_lbl)
        metrics_hdr.addWidget(InfoButton("live_metrics"))
        metrics_hdr.addStretch()

        btn_open_charts = QPushButton("Графики")
        btn_open_charts.setObjectName("AccentBtn")
        btn_open_charts.clicked.connect(lambda: self._switch_page(4))
        metrics_hdr.addWidget(btn_open_charts)
        lay.addLayout(metrics_hdr)

        metrics_row = QHBoxLayout()
        metrics_row.setSpacing(10)
        self.tile_home_pulse = SparklineMetricTile("Пульс YT / DC", "—", "ожидание", "#10B981", spark_height=26)
        self.tile_home_uptime = SparklineMetricTile("Аптайм Zapret", "—", "выкл", "#06B6D4", spark_height=26)
        self.tile_home_tg_ws = SparklineMetricTile("TG WS маршрут", "—", "WS / CF", "#10B981", spark_height=26)
        self.tile_home_tg_speed = SparklineMetricTile("Скорость TG", "0 B/s", "↑ / ↓", "#06B6D4", spark_height=26)
        for m_tile in (
            self.tile_home_pulse,
            self.tile_home_uptime,
            self.tile_home_tg_ws,
            self.tile_home_tg_speed,
        ):
            metrics_row.addWidget(m_tile, 1)
        lay.addLayout(metrics_row)

        # Compact Collapsible Log Drawer
        self.log_drawer = CollapsibleLogDrawer()
        lay.addWidget(self.log_drawer)
        lay.addStretch(1)

        return self._wrap_scroll(page)

    # ------------------------------------------------------------------ Page 2: Settings 2.0
    def _build_page_settings(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(14)

        hdr = QLabel("Настройки Zapret 2.0.0")
        hdr.setObjectName("PageTitle")
        lay.addWidget(hdr)

        appearance = Card()
        appearance.add_header("Внешний вид")
        app_form = QFormLayout()
        self.theme_choice = QComboBox()
        self.theme_choice.addItem("Тёмная", "dark")
        self.theme_choice.addItem("Чёрная OLED", "oled")
        self.theme_choice.addItem("Индиго", "indigo")
        self.theme_choice.addItem("Сливовая", "plum")
        self.theme_choice.setProperty("translate_items", True)
        self.theme_choice.setCurrentIndex(max(0, self.theme_choice.findData(self.cfg.theme)))
        self.language_choice = QComboBox()
        self.language_choice.addItem("Русский", "ru")
        self.language_choice.addItem("English", "en")
        self.language_choice.addItem("Татарча", "tt")
        self.language_choice.setCurrentIndex(max(0, self.language_choice.findData(self.cfg.language)))
        app_form.addRow("Цветовая тема", self.theme_choice)
        app_form.addRow("Язык интерфейса", self.language_choice)
        appearance.root.addLayout(app_form)
        self.theme_choice.currentIndexChanged.connect(self._apply_appearance)
        self.language_choice.currentIndexChanged.connect(self._apply_appearance)
        lay.addWidget(appearance)

        # Automation Card: Quiet Watchdog + Network-Bound Strategies
        auto_card = Card()
        auto_card.add_header(
            "Автоматизация: Watchdog и профили сетей",
            "Фоновый контроль падений служб / сбоев обхода и автопереключение стратегии при смене Wi-Fi или сети.",
        )
        self.chk_watchdog = ToggleSwitch("Тихий Watchdog (контроль падений и сбоев YouTube/Discord)")
        self.chk_watchdog.setChecked(self.cfg.watchdog_enabled)
        self.chk_watchdog.toggled.connect(self._on_toggle_watchdog)
        self.chk_net_profiles = ToggleSwitch("Привязка стратегии Zapret к Wi-Fi / сети")
        self.chk_net_profiles.setChecked(self.cfg.network_profiles_enabled)
        self.chk_net_profiles.toggled.connect(self._on_toggle_network_profiles)
        auto_card.root.addWidget(self.chk_watchdog)
        auto_card.root.addWidget(self.chk_net_profiles)

        self.lbl_net_profile_status = QLabel("Текущая сеть: определяется...")
        self.lbl_net_profile_status.setObjectName("MutedText")
        self.lbl_net_profile_status.setWordWrap(True)
        auto_card.root.addWidget(self.lbl_net_profile_status)

        net_btns = QHBoxLayout()
        net_btns.setSpacing(8)
        self.btn_bind_network = QPushButton("Привязать текущую сеть")
        self.btn_bind_network.setObjectName("AccentBtn")
        self.btn_bind_network.clicked.connect(self._on_bind_current_network)
        self.btn_clear_net_bindings = QPushButton(
            f"Очистить привязки ({len(self.cfg.network_strategies)})"
        )
        self.btn_clear_net_bindings.clicked.connect(self._on_clear_network_bindings)
        net_btns.addWidget(self.btn_bind_network)
        net_btns.addWidget(self.btn_clear_net_bindings)
        net_btns.addStretch()
        auto_card.root.addLayout(net_btns)
        lay.addWidget(auto_card)

        backup_card = Card()
        backup_card.add_header(
            "Резервная копия и обмен настройками",
            "Экспорт и импорт app_config.json, пользовательских списков и (при желании) профилей VPN в ZIP.",
        )
        backup_btns = QHBoxLayout()
        backup_btns.setSpacing(8)
        self.btn_export_backup = QPushButton("Экспорт бэкапа (.zip)")
        self.btn_export_backup.clicked.connect(self._on_export_backup)
        self.btn_import_backup = QPushButton("Импорт бэкапа (.zip)")
        self.btn_import_backup.clicked.connect(self._on_import_backup)
        backup_btns.addWidget(self.btn_export_backup)
        backup_btns.addWidget(self.btn_import_backup)
        backup_btns.addStretch()
        backup_card.root.addLayout(backup_btns)
        lay.addWidget(backup_card)

        pending_hint = QLabel(
            "Изменения YouTube WS, IPSet и Game Filter автоматически собираются в панели "
            "«Применить / Откатить» внизу левого меню."
        )
        pending_hint.setObjectName("MutedText")
        pending_hint.setWordWrap(True)
        lay.addWidget(pending_hint)

        # 1. YouTube WS
        yt_card = Card()
        self.pill_ytws = StatusPill("...", "info")
        yt_card.add_header(
            "YouTube WS (борьба с замедлением видео googlevideo.com)",
            "Управляет Lua-модулями wssize-compensate / wssize-retry из Zapret 2.0.0. Требует переустановки службы.",
            "youtube_ws",
            self.pill_ytws,
        )
        self.yt_tiles = OptionTileGroup(
            [
                ("ws-disorder", "ws-disorder", "Рекомендуется: плавная фрагментация (multidisorder)"),
                ("ws-disorder2", "ws-disorder2", "Альтернативное разбиение ClientHello"),
                ("ws-fake", "ws-fake", "Комбинация wssize с фейковым пакетом"),
                ("disabled", "Отключено", "Не применять YouTube WS скрипты"),
            ],
            columns=2,
        )
        self.yt_tiles.changed.connect(self._on_yt_selection_changed)
        yt_card.root.addWidget(self.yt_tiles)
        lay.addWidget(yt_card)

        # 2. IPSet Filter
        ip_card = Card()
        self.pill_ipset = StatusPill("...", "info")
        ip_card.add_header(
            "IPSet Filter (фильтрация по списку IP)",
            "Определяет, как winws2.exe применяет правила обхода к IP-адресам.",
            "ipset_filter",
            self.pill_ipset,
        )
        self.ip_tiles = OptionTileGroup(
            [
                ("none", "none (только домены)", "Рекомендуется: обход по доменам"),
                ("loaded", "loaded (список ipset)", "~33 тыс. подсетей ipset-all.txt"),
                ("any", "any (все внешние IP)", "Весь трафик (возможны срабатывания)"),
            ],
            columns=3,
        )
        self.ip_tiles.changed.connect(self._on_ipset_selection_changed)
        ip_card.root.addWidget(self.ip_tiles)
        lay.addWidget(ip_card)

        # 3. Game Filter
        gf_card = Card()
        self.pill_gf = StatusPill("...", "muted")
        gf_card.add_header(
            "Game Filter (расширенный фильтр игровых портов)",
            "Расширяет обход на порты 1024–65535 для игр и голосовых серверов. Требует переустановки службы.",
            "game_filter",
            self.pill_gf,
        )
        self.gf_tiles = OptionTileGroup(
            [
                ("disabled", "Выключен", "Только стандартные веб-порты и Discord"),
                ("all", "TCP и UDP", "Полный игровой трафик (игры + голос)"),
                ("tcp", "Только TCP", "Расширенные TCP-порты"),
                ("udp", "Только UDP", "Голосовой чат и UDP-сессии"),
            ],
            columns=2,
        )
        self.gf_tiles.changed.connect(lambda _k: self._update_game_filter_inputs_state())
        self.gf_tiles.changed.connect(lambda _k: self._on_gf_selection_changed())
        gf_card.root.addWidget(self.gf_tiles)

        gf_ports_row = QHBoxLayout()
        gf_ports_row.addWidget(QLabel("Порты TCP:"))
        self.edit_gf_tcp = QLineEdit("1024-65535")
        self.edit_gf_tcp.setMaximumWidth(210)
        self.edit_gf_tcp.editingFinished.connect(self._on_gf_selection_changed)
        gf_ports_row.addWidget(self.edit_gf_tcp)
        gf_ports_row.addSpacing(12)
        gf_ports_row.addWidget(QLabel("Порты UDP:"))
        self.edit_gf_udp = QLineEdit("1024-65535")
        self.edit_gf_udp.setMaximumWidth(210)
        self.edit_gf_udp.editingFinished.connect(self._on_gf_selection_changed)
        gf_ports_row.addWidget(self.edit_gf_udp)
        gf_ports_row.addStretch()
        gf_card.root.addLayout(gf_ports_row)
        lay.addWidget(gf_card)

        # 4. Active Fakes
        fk_card = Card()
        fk_card.add_header(
            "Replace Active Fakes (подмена .bin фейков)",
            "Позволяет выбрать другой .bin-шаблон для ACTIVE_DISCORD_UDP.bin или ACTIVE_GAME_UDP.bin.",
            "active_fakes",
        )
        fk_grid = QGridLayout()
        fk_grid.addWidget(QLabel("Discord UDP (ACTIVE_DISCORD_UDP.bin):"), 0, 0)
        self.combo_fake_discord = QComboBox()
        btn_apply_disc = QPushButton("Заменить Discord фейк")
        btn_apply_disc.clicked.connect(lambda: self._on_replace_fake("discord"))
        fk_grid.addWidget(self.combo_fake_discord, 0, 1)
        fk_grid.addWidget(btn_apply_disc, 0, 2)

        fk_grid.addWidget(QLabel("GameFilter UDP (ACTIVE_GAME_UDP.bin):"), 1, 0)
        self.combo_fake_game = QComboBox()
        btn_apply_game = QPushButton("Заменить Game фейк")
        btn_apply_game.clicked.connect(lambda: self._on_replace_fake("game"))
        fk_grid.addWidget(self.combo_fake_game, 1, 1)
        fk_grid.addWidget(btn_apply_game, 1, 2)
        fk_grid.setColumnStretch(1, 1)
        fk_card.root.addLayout(fk_grid)
        lay.addWidget(fk_card)

        lay.addStretch()
        return self._wrap_scroll(page)

    # ------------------------------------------------------------------ Page 3: TG WS Proxy
    def _build_page_tg_proxy(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(14)

        hdr = QLabel("TG WS Proxy (Telegram Desktop)")
        hdr.setObjectName("PageTitle")
        lay.addWidget(hdr)

        # TG Update Banner
        self.banner_tg_update, self.lbl_tg_banner_update, self.btn_tg_banner_update_now = self._build_update_banner(
            "BannerInfo",
            "Доступно обновление TG WS Proxy",
            "Обновить TG Proxy",
            self._on_apply_tg_update,
            "Страница релиза",
            self._on_open_tg_release_page,
        )
        lay.addWidget(self.banner_tg_update)

        # Status & Control Card
        st_card = Card()
        self.pill_tg_state = StatusPill("...", "muted")
        st_card.add_header(
            "Состояние TG WS Proxy",
            "Локальный MTProto-прокси от Flowseal: ускоряет Telegram Desktop через WebSocket без сторонних серверов.",
            "tg_proxy_status",
            self.pill_tg_state,
        )

        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(6)
        self.lbl_tg_addr = QLabel("—")
        self.lbl_tg_addr.setStyleSheet("font-weight: 600; color: #FFFFFF;")
        self.lbl_tg_ver = QLabel("—")
        self.lbl_tg_engine = QLabel("—")
        self.lbl_tg_engine.setStyleSheet("color: #67E8F9; font-weight: 600;")
        self.lbl_tg_exe = QLabel("—")
        self.lbl_tg_exe.setObjectName("MutedText")
        self.lbl_tg_exe.setWordWrap(True)

        grid.addWidget(QLabel("Адрес и порт:"), 0, 0)
        grid.addWidget(self.lbl_tg_addr, 0, 1)
        grid.addWidget(QLabel("Версия TG Proxy:"), 1, 0)
        grid.addWidget(self.lbl_tg_ver, 1, 1)
        grid.addWidget(QLabel("Движок:"), 2, 0)
        grid.addWidget(self.lbl_tg_engine, 2, 1)
        grid.addWidget(QLabel("Файл прокси:"), 3, 0)
        grid.addWidget(self.lbl_tg_exe, 3, 1)
        grid.setColumnStretch(1, 1)
        st_card.root.addLayout(grid)

        # 4 KPI metric tiles
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)
        self.tile_tg_active = MetricTile("АКТИВНО", "—")
        self.tile_tg_total = MetricTile("ВСЕГО СЕССИЙ", "—")
        self.tile_tg_routes = MetricTile("WS / CF", "—")
        self.tile_tg_traffic = MetricTile("ТРАФИК ↑ / ↓", "—")
        for tile in (
            self.tile_tg_active,
            self.tile_tg_total,
            self.tile_tg_routes,
            self.tile_tg_traffic,
        ):
            kpi_row.addWidget(tile, 1)
        st_card.root.addLayout(kpi_row)

        row_ctrl = QHBoxLayout()
        row_ctrl.setSpacing(8)
        self.btn_tg_start = QPushButton("Запустить")
        self.btn_tg_start.setObjectName("SuccessBtn")
        self.btn_tg_start.clicked.connect(self._on_tg_start)
        self.btn_tg_restart = QPushButton("Перезапустить")
        self.btn_tg_restart.clicked.connect(self._on_tg_restart)
        self.btn_tg_stop = QPushButton("Остановить")
        self.btn_tg_stop.setObjectName("DangerBtn")
        self.btn_tg_stop.clicked.connect(self._on_tg_stop)
        btn_tg_pick = QPushButton("Выбрать exe...")
        btn_tg_pick.clicked.connect(self._on_tg_pick_exe)

        row_ctrl.addWidget(self.btn_tg_start)
        row_ctrl.addWidget(self.btn_tg_restart)
        row_ctrl.addWidget(self.btn_tg_stop)
        row_ctrl.addStretch()
        row_ctrl.addWidget(btn_tg_pick)
        st_card.root.addLayout(row_ctrl)

        row_connect = QHBoxLayout()
        row_connect.setSpacing(8)
        btn_tg_open = QPushButton("Открыть в Telegram (tg://proxy)")
        btn_tg_open.setObjectName("PrimaryBtn")
        btn_tg_open.clicked.connect(self._on_tg_open_link)
        btn_tg_copy = QPushButton("Скопировать ссылку")
        btn_tg_copy.clicked.connect(self._on_tg_copy_link)
        self.btn_tg_qr = QPushButton("QR-код для телефона")
        self.btn_tg_qr.setObjectName("AccentBtn")
        self.btn_tg_qr.clicked.connect(self._on_tg_open_qr_dialog)
        btn_tg_refresh = QPushButton("Обновить статус")
        btn_tg_refresh.clicked.connect(self._refresh_tg_tab)
        row_connect.addWidget(btn_tg_open)
        row_connect.addWidget(btn_tg_copy)
        row_connect.addWidget(self.btn_tg_qr)
        row_connect.addStretch()
        row_connect.addWidget(btn_tg_refresh)
        st_card.root.addLayout(row_connect)
        lay.addWidget(st_card)

        # Config Card (essential controls visible, secondary inside CollapsibleSection)
        cfg_card = Card()
        cfg_card.add_header(
            "Настройки прокси (%APPDATA%\\TgWsProxy\\config.json)",
            "Изменения сохраняются в общий config.json; нажмите «Сохранить и перезапустить», чтобы применить их.",
            "tg_proxy_settings",
        )

        cgrid = QGridLayout()
        cgrid.setHorizontalSpacing(10)
        cgrid.setVerticalSpacing(8)
        self.edit_tg_host = QLineEdit("127.0.0.1")
        self.edit_tg_port = QLineEdit("1443")
        self.edit_tg_port.setMaximumWidth(120)
        self.edit_tg_secret = QLineEdit()
        self.edit_tg_secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.btn_tg_eye = QToolButton()
        self.btn_tg_eye.setObjectName("GhostIconBtn")
        self.btn_tg_eye.setCheckable(True)
        self.btn_tg_eye.setIcon(create_nav_icon("eye", "#B4C0D4", 16))
        self.btn_tg_eye.setIconSize(QSize(16, 16))
        self.btn_tg_eye.setToolTip("Показать или скрыть Secret")
        self.btn_tg_eye.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_tg_eye.toggled.connect(self._on_tg_toggle_secret_vis)

        btn_gen_secret = QPushButton("Новый secret")
        btn_gen_secret.clicked.connect(lambda: self.edit_tg_secret.setText(tg.generate_secret()))

        cgrid.addWidget(QLabel("Хост:"), 0, 0)
        cgrid.addWidget(self.edit_tg_host, 0, 1, 1, 2)
        cgrid.addWidget(QLabel("Порт:"), 0, 3)
        cgrid.addWidget(self.edit_tg_port, 0, 4)

        cgrid.addWidget(QLabel("Secret (32 hex):"), 1, 0)
        cgrid.addWidget(self.edit_tg_secret, 1, 1, 1, 2)
        cgrid.addWidget(self.btn_tg_eye, 1, 3)
        cgrid.addWidget(btn_gen_secret, 1, 4)
        cgrid.setColumnStretch(1, 1)
        cfg_card.root.addLayout(cgrid)

        main_chk_row = QHBoxLayout()
        main_chk_row.setSpacing(18)
        self.chk_tg_autostart = ToggleSwitch("Автозапуск TG Proxy с Windows")
        self.chk_tg_cfproxy = ToggleSwitch("Cloudflare Proxy fallback (cfproxy)")
        self.chk_tg_cfproxy.setToolTip(self._tooltip_html("tg_proxy_cf"))
        self.chk_tg_lan = ToggleSwitch("Раздавать по Wi-Fi (LAN)")
        self.chk_tg_lan.setToolTip(
            "Переводит прокси на 0.0.0.0 и открывает порт в Брандмауэре Windows для подключения телефонов по Wi-Fi."
        )
        self.chk_tg_lan.toggled.connect(self._on_tg_lan_toggled)
        main_chk_row.addWidget(self.chk_tg_autostart)
        main_chk_row.addWidget(self.chk_tg_cfproxy)
        main_chk_row.addWidget(self.chk_tg_lan)
        main_chk_row.addStretch()
        cfg_card.root.addLayout(main_chk_row)

        self.tg_adv_section = CollapsibleSection(
            "Расширенные настройки (буфер, пул, DC → IP, Cloudflare)",
            expanded=False,
        )
        adv_lay = self.tg_adv_section.content_layout

        adv_grid = QGridLayout()
        adv_grid.setHorizontalSpacing(12)
        adv_grid.setVerticalSpacing(8)
        self.edit_tg_buf = QLineEdit("256")
        self.edit_tg_buf.setMaximumWidth(120)
        self.edit_tg_pool = QLineEdit("4")
        self.edit_tg_pool.setMaximumWidth(120)
        adv_grid.addWidget(QLabel("Буфер (КБ):"), 0, 0)
        adv_grid.addWidget(self.edit_tg_buf, 0, 1)
        adv_grid.addWidget(QLabel("Пул соединений:"), 0, 2)
        adv_grid.addWidget(self.edit_tg_pool, 0, 3)
        adv_grid.setColumnStretch(4, 1)
        adv_lay.addLayout(adv_grid)

        adv_chk = FlowLayout(h_spacing=18, v_spacing=8)
        self.chk_tg_h2 = ToggleSwitch("HTTP/2 транспорт медиа (h2)")
        self.chk_tg_h2.setToolTip(self._tooltip_html("tg_proxy_cf"))
        self.chk_tg_verbose = ToggleSwitch("Подробные логи (verbose)")
        self.chk_tg_updates = ToggleSwitch("Проверять обновления в оригинальном трее")
        adv_chk.addWidget(self.chk_tg_h2)
        adv_chk.addWidget(self.chk_tg_verbose)
        adv_chk.addWidget(self.chk_tg_updates)
        adv_lay.addLayout(adv_chk)

        dc_hdr = QHBoxLayout()
        dc_hdr.addWidget(QLabel("Маршруты DC → IP (по одному на строку):"))
        dc_hdr.addWidget(InfoButton("tg_proxy_dc_ip"))
        dc_hdr.addStretch()
        btn_dc_def = QPushButton("Стандарт (DC2+DC4)")
        btn_dc_def.clicked.connect(lambda: self.edit_tg_dc.setPlainText("2:149.154.167.220\n4:149.154.167.220"))
        btn_dc_4 = QPushButton("Только DC4 (фикс фото/видео)")
        btn_dc_4.clicked.connect(lambda: self.edit_tg_dc.setPlainText("4:149.154.167.220"))
        btn_dc_clr = QPushButton("Очистить (авто)")
        btn_dc_clr.clicked.connect(lambda: self.edit_tg_dc.clear())
        dc_hdr.addWidget(btn_dc_def)
        dc_hdr.addWidget(btn_dc_4)
        dc_hdr.addWidget(btn_dc_clr)
        adv_lay.addLayout(dc_hdr)

        self.edit_tg_dc = QPlainTextEdit()
        self.edit_tg_dc.setObjectName("MonoEditor")
        self.edit_tg_dc.setFixedHeight(74)
        adv_lay.addWidget(self.edit_tg_dc)

        cf_grid = QGridLayout()
        cf_grid.setHorizontalSpacing(10)
        cf_grid.setVerticalSpacing(6)
        self.chk_tg_cf_user = ToggleSwitch("Свои домены CF Proxy:")
        self.edit_tg_cf_user = QLineEdit()
        self.edit_tg_cf_user.setPlaceholderText("через запятую, если настроены свои домены")
        self.chk_tg_cf_worker = ToggleSwitch("Cloudflare Worker:")
        self.edit_tg_cf_worker = QLineEdit()
        self.edit_tg_cf_worker.setPlaceholderText("домен вашего Worker через запятую")
        cf_grid.addWidget(self.chk_tg_cf_user, 0, 0)
        cf_grid.addWidget(self.edit_tg_cf_user, 0, 1)
        cf_grid.addWidget(self.chk_tg_cf_worker, 1, 0)
        cf_grid.addWidget(self.edit_tg_cf_worker, 1, 1)
        cf_grid.setColumnStretch(1, 1)
        adv_lay.addLayout(cf_grid)

        cfg_card.root.addWidget(self.tg_adv_section)

        save_row = QHBoxLayout()
        save_row.addStretch()
        btn_tg_save = QPushButton("Сохранить настройки")
        btn_tg_save.clicked.connect(lambda: self._on_tg_save_config(False))
        btn_tg_save_restart = QPushButton("Сохранить и перезапустить TG Proxy")
        btn_tg_save_restart.setObjectName("SuccessBtn")
        btn_tg_save_restart.clicked.connect(lambda: self._on_tg_save_config(True))
        save_row.addWidget(btn_tg_save)
        save_row.addWidget(btn_tg_save_restart)
        cfg_card.root.addLayout(save_row)
        lay.addWidget(cfg_card)

        # Log Card
        log_card = Card()
        log_btns = QHBoxLayout()
        btn_tg_log_ref = QPushButton("Обновить лог")
        btn_tg_log_ref.clicked.connect(self._refresh_tg_log)
        btn_tg_log_open = QPushButton("Открыть proxy.log")
        btn_tg_log_open.clicked.connect(self._on_tg_open_logfile)
        log_btns.addWidget(btn_tg_log_ref)
        log_btns.addWidget(btn_tg_log_open)
        wrap_tg_lbtns = QWidget()
        wrap_tg_lbtns.setLayout(log_btns)
        log_card.add_header(
            "Журнал TG WS Proxy",
            "Последние строки %APPDATA%\\TgWsProxy\\proxy.log.",
            "tg_proxy_log",
            wrap_tg_lbtns,
        )
        self.tg_log_box = QPlainTextEdit()
        self.tg_log_box.setObjectName("MonoEditor")
        self.tg_log_box.setReadOnly(True)
        self.tg_log_box.setMinimumHeight(140)
        self.tg_log_box.setPlaceholderText("Здесь появятся записи из proxy.log после запуска TG WS Proxy.")
        log_card.root.addWidget(self.tg_log_box)
        lay.addWidget(log_card)

        return self._wrap_scroll(page)

    # ------------------------------------------------------------------ Page 4: Lists
    def _build_page_lists(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(12)

        top = QHBoxLayout()
        hdr = QLabel("Списки доменов и IP")
        hdr.setObjectName("PageTitle")
        top.addWidget(hdr)
        top.addStretch()
        self.btn_scan_browsers = QPushButton("Сканировать браузеры (Chrome / Edge / Comet)")
        self.btn_scan_browsers.setObjectName("PrimaryBtn")
        self.btn_scan_browsers.setToolTip(self._tooltip_html("browser_scan"))
        self.btn_scan_browsers.clicked.connect(self._on_scan_browsers)
        top.addWidget(self.btn_scan_browsers)
        lay.addLayout(top)

        self.list_tabs = QTabWidget()
        self.list_editors: dict[str, QPlainTextEdit] = {}
        self.list_search_edits: dict[str, QLineEdit] = {}
        self.list_count_labels: dict[str, QLabel] = {}
        self.list_tab_titles: dict[str, str] = {}
        self.list_tab_filenames: list[str] = []
        self._list_dirty: dict[str, bool] = {}

        tab_specs = [
            ("list-exclude-user.txt", "Исключения (user)", "lists_exclude", False),
            ("list-general-user.txt", "Обход (user)", "lists_general", False),
            ("ipset-exclude-user.txt", "IP искл. (user)", "ipset_exclude", False),
            ("list-exclude.txt", "Исключения (система)", "lists_exclude", True),
            ("list-general.txt", "Обход (система)", "lists_general", True),
            ("list-google.txt", "YouTube / Google", "youtube_ws", True),
        ]

        for idx, (filename, tab_title, topic_key, readonly) in enumerate(tab_specs):
            self.list_tab_filenames.append(filename)
            self.list_tab_titles[filename] = tab_title
            self._list_dirty[filename] = False

            w = QWidget()
            w_lay = QVBoxLayout(w)
            w_lay.setContentsMargins(12, 12, 12, 12)
            w_lay.setSpacing(8)

            bar = QHBoxLayout()
            bar.setSpacing(8)
            bar.addWidget(QLabel(f"lists\\{filename}"))
            cnt_lbl = QLabel("0 записей")
            cnt_lbl.setObjectName("MutedText")
            self.list_count_labels[filename] = cnt_lbl
            bar.addWidget(cnt_lbl)
            if readonly:
                ro_lbl = QLabel("Только чтение")
                ro_lbl.setObjectName("ReadOnlyBadge")
                bar.addWidget(ro_lbl)
            bar.addWidget(InfoButton(topic_key))
            bar.addStretch()

            search_edit = QLineEdit()
            search_edit.setPlaceholderText("Поиск (Ctrl+F)...")
            search_edit.setFixedWidth(165)
            search_edit.returnPressed.connect(lambda fn=filename: self._find_in_list(fn))
            self.list_search_edits[filename] = search_edit
            bar.addWidget(search_edit)

            if not readonly:
                quick_edit = QLineEdit()
                quick_edit.setPlaceholderText("Домен / IP + Enter...")
                quick_edit.setMinimumWidth(185)
                btn_add = QPushButton("Добавить")
                quick_edit.returnPressed.connect(
                    lambda fn=filename, ed=quick_edit: self._quick_add_list_line(fn, ed)
                )
                btn_add.clicked.connect(
                    lambda _=False, fn=filename, ed=quick_edit: self._quick_add_list_line(fn, ed)
                )
                bar.addWidget(quick_edit)
                bar.addWidget(btn_add)

            w_lay.addLayout(bar)

            editor = QPlainTextEdit()
            editor.setObjectName("MonoEditor")
            editor.setReadOnly(readonly)
            editor.textChanged.connect(lambda fn=filename, ro=readonly: self._on_list_text_changed(fn, ro))
            self.list_editors[filename] = editor
            w_lay.addWidget(editor, 1)

            if not readonly:
                save_row = QHBoxLayout()
                hint_lbl = QLabel("Ctrl+S — сохранить текущий список")
                hint_lbl.setObjectName("MutedText")
                save_row.addWidget(hint_lbl)
                save_row.addStretch()
                btn_save = QPushButton("Сохранить файл")
                btn_save.clicked.connect(lambda _=False, fn=filename: self._on_save_list(fn, False))
                btn_save_restart = QPushButton("Сохранить и перезапустить службу")
                btn_save_restart.setObjectName("SuccessBtn")
                btn_save_restart.clicked.connect(lambda _=False, fn=filename: self._on_save_list(fn, True))
                save_row.addWidget(btn_save)
                save_row.addWidget(btn_save_restart)
                w_lay.addLayout(save_row)

            self.list_tabs.addTab(w, tab_title)

        lay.addWidget(self.list_tabs, 1)
        return page

    # ------------------------------------------------------------------ Page 5: Diagnostics & Tests
    def _build_page_diag(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(14)

        hdr = QLabel("Диагностика, тесты и обновления")
        hdr.setObjectName("PageTitle")
        lay.addWidget(hdr)

        # Diagnostics Card
        diag_card = Card()
        diag_card.add_header(
            "Проверка системы и конфликтов",
            "Ищет конфликтующие программы (GoodbyeDPI, AdGuard, Killer, VPN), проверяет драйвер WinDivert и DNS.",
            "diagnostics",
        )
        diag_btns = QHBoxLayout()
        self.btn_diag = QPushButton("Запустить диагностику")
        self.btn_diag.setObjectName("PrimaryBtn")
        self.btn_diag.clicked.connect(self._on_run_diagnostics)
        self.btn_fix_ts = QPushButton("Включить TCP Timestamps")
        self.btn_fix_ts.clicked.connect(self._on_fix_timestamps)
        btn_discord_cache = QPushButton("Очистить кэш Discord")
        btn_discord_cache.clicked.connect(self._on_clear_discord)
        btn_copy_report = QPushButton("Скопировать отчёт")
        btn_copy_report.setToolTip(self._tooltip_html("diag_report"))
        btn_copy_report.clicked.connect(self._on_copy_report)
        diag_btns.addWidget(self.btn_diag)
        diag_btns.addWidget(self.btn_fix_ts)
        diag_btns.addWidget(btn_discord_cache)
        diag_btns.addStretch()
        diag_btns.addWidget(btn_copy_report)
        diag_card.root.addLayout(diag_btns)

        net_row = QHBoxLayout()
        net_row.setSpacing(8)
        self.btn_network_log = QPushButton("Собрать сетевой журнал")
        self.btn_network_log.clicked.connect(self._collect_network_log)
        btn_open_net_log = QPushButton("Открыть сетевой журнал")
        btn_open_net_log.clicked.connect(self._open_network_log)
        self.btn_vpn_leak_test = QPushButton("Тест утечек VPN (IP / DNS / IPv6)")
        self.btn_vpn_leak_test.setObjectName("AccentBtn")
        self.btn_vpn_leak_test.clicked.connect(self._on_run_vpn_leak_test)
        net_row.addWidget(self.btn_network_log)
        net_row.addWidget(btn_open_net_log)
        net_row.addWidget(self.btn_vpn_leak_test)
        net_row.addStretch()
        diag_card.root.addLayout(net_row)

        self.diag_box = TableWithEmptyState(
            ["Проверка", "Статус", "Детали"],
            "Нажмите «Запустить диагностику», чтобы проверить WinDivert, службу BFE, конфликты VPN и настройки DNS.",
            min_height=210,
        )
        self.diag_table = self.diag_box.table
        self.diag_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.diag_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.diag_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        diag_card.root.addWidget(self.diag_box)

        doh_row = QHBoxLayout()
        doh_row.setSpacing(8)
        doh_row.addWidget(QLabel("Шифрованный DNS (Windows 11 DoH):"))
        self.combo_doh = QComboBox()
        self.combo_doh.addItem("Cloudflare (1.1.1.1)", "cloudflare")
        self.combo_doh.addItem("AdGuard DNS (94.140.14.14)", "adguard")
        self.combo_doh.addItem("Quad9 (9.9.9.9)", "quad9")
        self.combo_doh.addItem("Google (8.8.8.8)", "google")
        btn_apply_doh = QPushButton("Включить DoH")
        btn_apply_doh.setObjectName("PrimaryBtn")
        btn_apply_doh.setToolTip(self._tooltip_html("doh_setup"))
        btn_apply_doh.clicked.connect(self._on_enable_doh)
        btn_reset_doh = QPushButton("Сбросить DNS (DHCP)")
        btn_reset_doh.setToolTip("Вернуть автоматический DNS от роутера/DHCP на активных адаптерах.")
        btn_reset_doh.clicked.connect(self._on_reset_doh)
        doh_row.addWidget(self.combo_doh)
        doh_row.addWidget(btn_apply_doh)
        doh_row.addWidget(btn_reset_doh)
        doh_row.addStretch()
        diag_card.root.addLayout(doh_row)

        self.btn_fix_conflicts = QPushButton("Удалить найденные конфликтующие службы")
        self.btn_fix_conflicts.setObjectName("DangerBtn")
        self.btn_fix_conflicts.hide()
        self.btn_fix_conflicts.clicked.connect(self._on_fix_conflicts)
        diag_card.root.addWidget(self.btn_fix_conflicts)

        self.btn_fix_acl = QPushButton("Защитить права папки службы (ACL)")
        self.btn_fix_acl.setObjectName("WarnBtn")
        self.btn_fix_acl.setToolTip(
            "Ограничить запись в каталоги bin\\ и lua\\ только для SYSTEM и Администраторов."
        )
        self.btn_fix_acl.hide()
        self.btn_fix_acl.clicked.connect(self._on_fix_acl)
        diag_card.root.addWidget(self.btn_fix_acl)
        lay.addWidget(diag_card)

        # Live Metrics & Strategy History Card
        metrics_card = Card()
        m_hdr_right = QWidget()
        mhr_lay = QHBoxLayout(m_hdr_right)
        mhr_lay.setContentsMargins(0, 0, 0, 0)
        mhr_lay.setSpacing(8)
        self.sw_diag_pulse = ToggleSwitch("Авто-пульс 60с")
        self.sw_diag_pulse.setChecked(self.cfg.live_metrics_enabled)
        self.sw_diag_pulse.toggled.connect(self._on_toggle_live_metrics)
        self.btn_diag_pulse = QPushButton("Замерить пульс")
        self.btn_diag_pulse.setObjectName("AccentBtn")
        self.btn_diag_pulse.clicked.connect(lambda: self._on_run_pulse_probe(manual=True))
        mhr_lay.addWidget(self.sw_diag_pulse)
        mhr_lay.addWidget(self.btn_diag_pulse)
        metrics_card.add_header(
            "Локальный мониторинг и графики",
            "Задержки сервисов, аптайм и ресурсы процессов, доля прямого WS-маршрута Telegram и история автоподбора.",
            "live_metrics",
            m_hdr_right,
        )

        pulse_grid = QHBoxLayout()
        pulse_grid.setSpacing(10)
        self.tile_diag_yt = SparklineMetricTile("YouTube (пинг)", "—", "ср. —", "#10B981", spark_height=50, show_grid=True)
        self.tile_diag_dc = SparklineMetricTile("Discord (пинг)", "—", "ср. —", "#06B6D4", spark_height=50, show_grid=True)
        self.tile_diag_cf = SparklineMetricTile("Cloudflare (пинг)", "—", "ср. —", "#34D399", spark_height=50, show_grid=True)
        for ptile in (self.tile_diag_yt, self.tile_diag_dc, self.tile_diag_cf):
            pulse_grid.addWidget(ptile, 1)
        metrics_card.root.addLayout(pulse_grid)

        sys_tg_row = QHBoxLayout()
        sys_tg_row.setSpacing(10)

        proc_box = QFrame()
        proc_box.setObjectName("MetricTile")
        proc_box.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        pb_lay = QVBoxLayout(proc_box)
        pb_lay.setContentsMargins(12, 10, 12, 10)
        pb_lay.setSpacing(6)
        pb_title = QLabel("Процессы (локально)")
        pb_title.setObjectName("MetricLabel")
        self.lbl_diag_winws_res = QLabel("winws2.exe: не запущен")
        self.lbl_diag_winws_res.setWordWrap(True)
        self.lbl_diag_winws_res.setStyleSheet("font-weight: 600; color: #F3F6FA;")
        self.lbl_diag_tg_res = QLabel("TgWsProxy: не запущен")
        self.lbl_diag_tg_res.setWordWrap(True)
        self.lbl_diag_tg_res.setObjectName("MutedText")
        pb_lay.addWidget(pb_title)
        pb_lay.addWidget(self.lbl_diag_winws_res)
        pb_lay.addWidget(self.lbl_diag_tg_res)
        pb_lay.addStretch()

        self.tile_diag_tg_speed = SparklineMetricTile(
            "TG WS Proxy скорость и WS %",
            "0 B/s",
            "WS: —",
            "#06B6D4",
            spark_height=42,
            show_grid=True,
        )
        sys_tg_row.addWidget(proc_box, 1)
        sys_tg_row.addWidget(self.tile_diag_tg_speed, 1)
        metrics_card.root.addLayout(sys_tg_row)

        sh_hdr = QHBoxLayout()
        sh_hdr.setSpacing(8)
        sh_lbl = QLabel("История автоподбора стратегий (топ-3 каждого запуска)")
        sh_lbl.setObjectName("MetricLabel")
        btn_clear_sh = QPushButton("Очистить историю")
        btn_clear_sh.clicked.connect(self._on_clear_strategy_history)
        sh_hdr.addWidget(sh_lbl)
        sh_hdr.addStretch()
        sh_hdr.addWidget(btn_clear_sh)
        metrics_card.root.addLayout(sh_hdr)

        self.strat_hist_box = TableWithEmptyState(
            ["Стратегия", "Успешность", "Ср. пинг", "Лучший", "Тестов"],
            "История пуста — запустите «Автоподбор» на Главной, чтобы отслеживать самые стабильные стратегии.",
            min_height=130,
        )
        self.strat_hist_table = self.strat_hist_box.table
        self.strat_hist_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col_i in (1, 2, 3, 4):
            self.strat_hist_table.horizontalHeader().setSectionResizeMode(col_i, QHeaderView.ResizeMode.ResizeToContents)
        metrics_card.root.addWidget(self.strat_hist_box)
        lay.addWidget(metrics_card)

        # Tests Card
        test_card = Card()
        test_card.add_header(
            "Проверка доступности сайтов",
            "Проверяет YouTube, Discord, Google, GitHub, Cloudflare и ваши домены из list-general-user.txt.",
            "tests",
        )
        t_btns = QHBoxLayout()
        self.btn_qtest = QPushButton("Быстрый тест сайтов")
        self.btn_qtest.setObjectName("PrimaryBtn")
        self.btn_qtest.clicked.connect(self._on_quick_test)
        t_btns.addWidget(self.btn_qtest)
        t_btns.addStretch()
        test_card.root.addLayout(t_btns)
        self.test_box = TableWithEmptyState(
            ["Ресурс", "HTTP-код", "Время", "Результат"],
            "Нажмите «Быстрый тест сайтов», чтобы проверить доступность YouTube, Discord, Cloudflare и ваших доменов.",
            min_height=180,
        )
        self.test_table = self.test_box.table
        self.test_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.test_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.test_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.test_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        test_card.root.addWidget(self.test_box)
        lay.addWidget(test_card)

        # Updates & Hosts Card
        upd_card = Card()
        upd_card.add_header(
            "Обновления программы, списков и Hosts",
            "Единая проверка релизов ZapretManager, Zapret 2.0 и TG WS Proxy на GitHub, загрузка ipset-all.txt и сверка файла hosts.",
            "updates_hosts",
        )
        u_row1 = FlowLayout(h_spacing=8, v_spacing=8)
        self.btn_chk_all_upd = QPushButton("Проверить все обновления")
        self.btn_chk_all_upd.setObjectName("PrimaryBtn")
        self.btn_chk_all_upd.setIcon(create_nav_icon("download", "#04130D", 15))
        self.btn_chk_all_upd.setIconSize(QSize(15, 15))
        self.btn_chk_all_upd.clicked.connect(self._on_check_all_updates)

        self.btn_update_app = QPushButton("Обновить ZapretManager")
        self.btn_update_app.setObjectName("SuccessBtn")
        self.btn_update_app.hide()
        self.btn_update_app.clicked.connect(self._on_apply_app_update)

        self.btn_update_zapret = QPushButton("Обновить Zapret с GitHub")
        self.btn_update_zapret.setObjectName("SuccessBtn")
        self.btn_update_zapret.hide()
        self.btn_update_zapret.clicked.connect(self._on_apply_zapret_update)

        self.btn_update_tg = QPushButton("Обновить TG Proxy")
        self.btn_update_tg.setObjectName("SuccessBtn")
        self.btn_update_tg.hide()
        self.btn_update_tg.clicked.connect(self._on_apply_tg_update)

        u_row1.addWidget(self.btn_chk_all_upd)
        u_row1.addWidget(self.btn_update_app)
        u_row1.addWidget(self.btn_update_zapret)
        u_row1.addWidget(self.btn_update_tg)
        upd_card.root.addLayout(u_row1)

        self.chk_auto_updates = ToggleSwitch(
            "Автоматически проверять обновления (ZapretManager, Zapret и TG Proxy) при запуске"
        )
        self.chk_auto_updates.clicked.connect(self._on_toggle_auto_updates)
        upd_card.root.addWidget(self.chk_auto_updates)

        u_row2 = FlowLayout(h_spacing=8, v_spacing=8)
        self.btn_upd_ip = QPushButton("Обновить список IPSet")
        self.btn_upd_ip.clicked.connect(self._on_update_ipset)
        self.btn_chk_hosts = QPushButton("Проверить Hosts")
        self.btn_chk_hosts.clicked.connect(self._on_check_hosts)
        self.btn_apply_hosts = QPushButton("Дополнить Hosts недостающими строками")
        self.btn_apply_hosts.setObjectName("WarnBtn")
        self.btn_apply_hosts.hide()
        self.btn_apply_hosts.clicked.connect(self._on_apply_hosts)

        u_row2.addWidget(self.btn_upd_ip)
        u_row2.addWidget(self.btn_chk_hosts)
        u_row2.addWidget(self.btn_apply_hosts)
        upd_card.root.addLayout(u_row2)

        self.lbl_upd_result = QLabel("Нажмите любую кнопку для проверки.")
        self.lbl_upd_result.setObjectName("MutedText")
        self.lbl_upd_result.setWordWrap(True)
        upd_card.root.addWidget(self.lbl_upd_result)
        lay.addWidget(upd_card)

        return self._wrap_scroll(page)

    # ------------------------------------------------------------------ Page 6: Help
    def _build_page_help(self) -> QWidget:
        page = QWidget()
        outer_lay = QVBoxLayout(page)
        outer_lay.setContentsMargins(24, 22, 24, 22)
        outer_lay.setSpacing(14)

        col = QWidget()
        col.setMaximumWidth(820)
        lay = QVBoxLayout(col)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)

        top = QHBoxLayout()
        hdr = QLabel("Справка: что делает каждая функция")
        hdr.setObjectName("PageTitle")
        top.addWidget(hdr)
        top.addStretch()
        self.edit_help_search = QLineEdit()
        self.edit_help_search.setPlaceholderText("Поиск по справке (Ctrl+F)...")
        self.edit_help_search.setMinimumWidth(240)
        self.edit_help_search.setClearButtonEnabled(True)
        self.edit_help_search.textChanged.connect(self._filter_help_sections)
        top.addWidget(self.edit_help_search)
        lay.addLayout(top)

        sub = QLabel(
            "Подробное описание функций Zapret 2.0.0 и рекомендаций для вашего ПК. "
            "Хоткеи: Ctrl+1..7 — вкладки, F5 — обновить, Ctrl+S — сохранить, Ctrl+F — поиск."
        )
        sub.setObjectName("MutedText")
        sub.setWordWrap(True)
        lay.addWidget(sub)

        self.help_cards: list[tuple[str, str, Card]] = []
        for sec_title, sec_body in HELP_SECTIONS:
            c = Card()
            c.add_header(sec_title)
            lbl = QLabel(sec_body)
            lbl.setWordWrap(True)
            lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            c.root.addWidget(lbl)
            lay.addWidget(c)
            self.help_cards.append((sec_title.lower(), sec_body.lower(), c))

        self.lbl_help_empty = QLabel("По вашему запросу ничего не найдено.")
        self.lbl_help_empty.setObjectName("EmptyState")
        self.lbl_help_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.lbl_help_empty.hide()
        lay.addWidget(self.lbl_help_empty)

        lay.addStretch()
        outer_lay.addWidget(col)
        return self._wrap_scroll(page)

    # ------------------------------------------------------------------ System Tray
    def _setup_tray(self) -> None:
        self.tray = QSystemTrayIcon(create_app_icon(True), self)
        menu = QMenu(self)
        act_open = QAction("Открыть Zapret 2.0 Manager", self)
        act_open.triggered.connect(self._restore_from_tray)
        self.act_tray_vpn_toggle = QAction("Включить VPN", self)
        self.act_tray_vpn_toggle.triggered.connect(self._on_tray_vpn_toggle)
        self.menu_tray_vpn_nodes = QMenu("Быстрая смена узла VPN", menu)
        self.act_tray_pause = QAction("Пауза Zapret (VPN)", self)
        self.act_tray_pause.triggered.connect(self._on_pause_resume_service)
        act_restart = QAction("Перезапустить службу", self)
        act_restart.triggered.connect(self._on_restart_service)
        self.act_tray_next_strategy = QAction("Переключить на следующую стратегию", self)
        self.act_tray_next_strategy.triggered.connect(self._on_tray_next_strategy)
        self.act_tray_next_strategy.setVisible(False)
        act_remove = QAction("Удалить службы Zapret", self)
        act_remove.triggered.connect(self._on_remove_service)
        self.act_tray_tg_toggle = QAction("Запустить TG Proxy", self)
        self.act_tray_tg_toggle.triggered.connect(self._on_tray_tg_toggle)
        act_tg_restart = QAction("Перезапустить TG Proxy", self)
        act_tg_restart.triggered.connect(self._on_tg_restart)
        self.act_tray_lan_proxy = QAction("Запустить YouTube по Wi-Fi", self)
        self.act_tray_lan_proxy.triggered.connect(self._on_tray_lan_proxy_toggle)
        act_quit = QAction("Выход", self)
        act_quit.triggered.connect(self._quit_app)

        menu.addAction(act_open)
        menu.addSeparator()
        menu.addAction(self.act_tray_vpn_toggle)
        menu.addMenu(self.menu_tray_vpn_nodes)
        menu.addSeparator()
        menu.addAction(self.act_tray_pause)
        menu.addAction(act_restart)
        menu.addAction(self.act_tray_next_strategy)
        menu.addAction(act_remove)
        menu.addSeparator()
        menu.addAction(self.act_tray_lan_proxy)
        menu.addAction(self.act_tray_tg_toggle)
        menu.addAction(act_tg_restart)
        menu.addSeparator()
        menu.addAction(act_quit)

        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.messageClicked.connect(self._on_tray_message_clicked)
        self.tray.show()
        self._sync_tray_menu()

    def _sync_tray_menu(self) -> None:
        if not hasattr(self, "tray") or not hasattr(self, "act_tray_vpn_toggle"):
            return
        vpn_running = False
        vpn_pending = False
        vpn_name = ""
        if hasattr(self, "vpn_page"):
            vpn_running, vpn_pending, vpn_name = self.vpn_page.current_status_summary()
            has_profiles = bool(self.vpn_page.profiles)
            if vpn_pending:
                self.act_tray_vpn_toggle.setText("Подключение VPN…")
                self.act_tray_vpn_toggle.setEnabled(False)
            elif vpn_running:
                self.act_tray_vpn_toggle.setText(f"Выключить VPN ({vpn_name})" if vpn_name else "Выключить VPN")
                self.act_tray_vpn_toggle.setEnabled(True)
            else:
                self.act_tray_vpn_toggle.setText(f"Включить VPN ({vpn_name})" if vpn_name else "Включить VPN")
                self.act_tray_vpn_toggle.setEnabled(has_profiles)

            self.menu_tray_vpn_nodes.clear()
            nodes = self.vpn_page.get_quick_switch_nodes(5)
            if not nodes:
                empty_act = QAction("Нет добавленных профилей", self.menu_tray_vpn_nodes)
                empty_act.setEnabled(False)
                self.menu_tray_vpn_nodes.addAction(empty_act)
            else:
                for n in nodes:
                    prefix = "● " if n["active"] else ""
                    suffix = f" ({n['ms']} ms)" if n["ms"] is not None else ""
                    act = QAction(f"{prefix}{n['name']}{suffix}", self.menu_tray_vpn_nodes)
                    act.setEnabled(not vpn_pending)
                    act.triggered.connect(lambda _=False, idx=n["index"]: self._on_tray_select_vpn_node(idx))
                    self.menu_tray_vpn_nodes.addAction(act)

        if hasattr(self, "act_tray_tg_toggle"):
            self.act_tray_tg_toggle.setText(
                "Остановить TG Proxy" if self._last_tg_running else "Запустить TG Proxy"
            )
        if hasattr(self, "act_tray_lan_proxy") and hasattr(self, "_lan_proxy"):
            self.act_tray_lan_proxy.setText(
                "Остановить YouTube по Wi-Fi"
                if self._lan_proxy.is_running()
                else "Запустить YouTube по Wi-Fi"
            )

        if hasattr(self, "act_tray_next_strategy"):
            cand = None
            try:
                cand = wd.pick_next_fallback_strategy(
                    mt.load_strategy_history(),
                    self._last_strategies,
                    self._last_active_strategy,
                )
            except Exception:
                cand = None
            if cand:
                self.act_tray_next_strategy.setText(f"Следующая стратегия: {cand}")
                self.act_tray_next_strategy.setEnabled(True)
                self.act_tray_next_strategy.setVisible(True)
            else:
                self.act_tray_next_strategy.setVisible(False)

        z_txt = "ON" if self._last_zapret_running else "OFF"
        v_txt = "…" if vpn_pending else ("ON" if vpn_running else "OFF")
        tg_txt = "ON" if self._last_tg_running else "OFF"
        self.tray.setToolTip(f"ZapretManager v{APP_VERSION} — Zapret: {z_txt} | VPN: {v_txt} | TG: {tg_txt}")

    def _on_tray_vpn_toggle(self) -> None:
        if not hasattr(self, "vpn_page"):
            return
        self.vpn_page.guard(self.vpn_page.toggle)

    def _on_tray_select_vpn_node(self, index: int) -> None:
        if not hasattr(self, "vpn_page"):
            return
        self.vpn_page.guard(lambda: self.vpn_page.select_and_switch_node(index))

    def _on_tray_tg_toggle(self) -> None:
        if self._last_tg_running:
            self._on_tg_stop()
        else:
            self._on_tg_start()

    def _autostart_lan_proxy(self) -> None:
        if self._quitting or self._force_quit or not self.cfg.lan_proxy_enabled:
            return
        ok, msg = self._start_lan_proxy(self.cfg.lan_proxy_port, self.cfg.lan_proxy_mode)
        if not ok:
            self.show_toast(msg, "warn", 5000)

    def _start_lan_proxy(self, port: int, mode: str) -> tuple[bool, str]:
        try:
            valid_port = int(port)
            if not (1024 <= valid_port <= 65535):
                raise ValueError
        except (TypeError, ValueError):
            return False, "Порт должен быть в диапазоне 1024–65535."
        safe_mode = "all" if mode == "all" else "zapret_lists"
        self.cfg.lan_proxy_port = valid_port
        self.cfg.lan_proxy_mode = safe_mode
        ok, msg = self._lan_proxy.start(port=valid_port, mode=safe_mode, zdir=self.cfg.zapret_dir)
        if not ok:
            self.cfg.lan_proxy_enabled = False
            save_config(self.cfg)
            self.log(msg)
            self._refresh_lan_proxy_ui()
            return False, msg

        self.cfg.lan_proxy_enabled = True
        save_config(self.cfg)
        if bk.is_admin():
            ok_fw, msg_fw = lp.ensure_lan_proxy_firewall_rule(valid_port)
            full_msg = f"{msg} {msg_fw}"
            if not ok_fw:
                self.log(full_msg)
                self._refresh_lan_proxy_ui()
                return True, full_msg
        else:
            full_msg = f"{msg} Для автоматического открытия порта в Брандмауэре нужны права администратора."
        self.log(full_msg)
        self._refresh_lan_proxy_ui()
        return True, full_msg

    def _stop_lan_proxy(self) -> tuple[bool, str]:
        self._lan_proxy.stop()
        self.cfg.lan_proxy_enabled = False
        save_config(self.cfg)
        msg = "Wi-Fi прокси остановлен."
        if bk.is_admin():
            _, msg_fw = lp.remove_lan_proxy_firewall_rule()
            msg = f"{msg} {msg_fw}"
        self.log(msg)
        self._refresh_lan_proxy_ui()
        return True, msg

    def _on_lan_proxy_toggled(self, checked: bool) -> None:
        if checked:
            ok, msg = self._start_lan_proxy(self.cfg.lan_proxy_port, self.cfg.lan_proxy_mode)
            self.show_toast(msg, "ok" if ok else "warn", 4500)
        else:
            _, msg = self._stop_lan_proxy()
            self.show_toast(msg, "info", 3500)

    def _on_tray_lan_proxy_toggle(self) -> None:
        if self._lan_proxy.is_running():
            _, msg = self._stop_lan_proxy()
            self.show_toast(msg, "info", 3500)
        else:
            ok, msg = self._start_lan_proxy(self.cfg.lan_proxy_port, self.cfg.lan_proxy_mode)
            self.show_toast(msg, "ok" if ok else "warn", 4500)

    def _refresh_lan_proxy_ui(self) -> None:
        if not hasattr(self, "_lan_proxy") or not hasattr(self, "pill_lan_proxy"):
            return
        stats = self._lan_proxy.get_stats()
        self.sw_lan_proxy.blockSignals(True)
        self.sw_lan_proxy.setChecked(stats.running)
        self.sw_lan_proxy.blockSignals(False)
        if stats.running:
            ips = tg_lan.get_local_lan_ips()
            host_disp = ips[0] if ips else "127.0.0.1"
            self.pill_lan_proxy.set_state(f":{stats.port}", "ok")
            self.lbl_lan_proxy_info.setText(
                f"http://{host_disp}:{stats.port}/proxy.pac  •  "
                f"активно: {stats.active_connections}  •  "
                f"↑{lp.format_bytes(stats.bytes_up)} ↓{lp.format_bytes(stats.bytes_down)}"
            )
        else:
            self.pill_lan_proxy.set_state("Выкл", "muted")
            self.lbl_lan_proxy_info.setText("HTTP + proxy.pac для телефонов и ТВ в домашней сети")
        self._sync_tray_menu()

    def _on_open_lan_proxy_dialog(self) -> None:
        dlg = lp.LanProxyDialog(
            self._lan_proxy,
            zdir=self.cfg.zapret_dir,
            port=self.cfg.lan_proxy_port,
            mode=self.cfg.lan_proxy_mode,
            on_start=self._start_lan_proxy,
            on_stop=self._stop_lan_proxy,
            on_open_firewall=lp.ensure_lan_proxy_firewall_rule,
            parent=self,
        )
        if self.cfg.language != "ru":
            translate_widgets(dlg, self.cfg.language)
        dlg.exec()
        self._refresh_lan_proxy_ui()

    def _on_tray_next_strategy(self) -> None:
        cand = wd.pick_next_fallback_strategy(
            mt.load_strategy_history(),
            self._last_strategies,
            self._last_active_strategy,
        )
        if not cand:
            self.show_toast("Нет альтернативной стратегии в истории автоподбора.", "info", 3500)
            return
        self._install_strategy_direct(cand, f"Переключение из трея на «{cand}»")

    def _on_tray_message_clicked(self) -> None:
        self._restore_from_tray()
        if self._watchdog_pending_event is not None:
            self._switch_page(0)

    def _notify_watchdog_intentional(self, service: str, expected_running: bool) -> None:
        if expected_running:
            self._watchdog.mark_intentional_start(service)
        else:
            self._watchdog.mark_intentional_stop(service)

    def _suppress_watchdog(self, seconds: float) -> None:
        self._watchdog.suppress_for(seconds)

    def _on_toggle_watchdog(self, checked: bool) -> None:
        self.cfg.watchdog_enabled = bool(checked)
        save_config(self.cfg)
        if checked and self.cfg.live_metrics_enabled and self.isVisible() and not self._pulse_timer.isActive():
            self._pulse_timer.start()
        self.log(f"Тихий Watchdog {'включён' if checked else 'выключен'}.")

    def _on_toggle_network_profiles(self, checked: bool) -> None:
        self.cfg.network_profiles_enabled = bool(checked)
        save_config(self.cfg)
        self._net_tracker.reset_applied()
        self._refresh_network_profile_label()
        self.log(f"Привязка стратегии к сети {'включена' if checked else 'выключена'}.")

    def _refresh_network_profile_label(self) -> None:
        if not hasattr(self, "lbl_net_profile_status"):
            return
        net = self._current_network or "не определена"
        bound = self.cfg.network_strategies.get(self._current_network, "") if self._current_network else ""
        bound_txt = f"  →  привязана «{bound}»" if bound else "  →  не привязана"
        self.lbl_net_profile_status.setText(f"Текущая сеть: {net}{bound_txt}")
        if hasattr(self, "btn_clear_net_bindings"):
            self.btn_clear_net_bindings.setText(f"Очистить привязки ({len(self.cfg.network_strategies)})")

    def _record_network_strategy(self, bat_name: str) -> None:
        if not self._current_network or not bat_name or not bat_name.lower().endswith(".bat"):
            return
        self.cfg.network_strategies[self._current_network] = bat_name
        save_config(self.cfg)
        self._refresh_network_profile_label()

    def _on_bind_current_network(self) -> None:
        if not self._current_network:
            self._current_network = wd.detect_active_network()
        if not self._current_network:
            self.show_toast("Не удалось определить текущую сеть.", "warn", 3500)
            return
        bat = self.combo_strategy.currentText().strip() or (
            f"{self._last_active_strategy}.bat" if self._last_active_strategy else ""
        )
        if not bat or not bat.lower().endswith(".bat"):
            self.show_toast("Сначала выберите стратегию (.bat).", "warn", 3500)
            return
        self._record_network_strategy(bat)
        msg = f"Сеть «{self._current_network}» привязана к стратегии «{bat}»."
        self.log(msg)
        self.show_toast(msg, "ok", 4000)

    def _on_clear_network_bindings(self) -> None:
        self.cfg.network_strategies.clear()
        save_config(self.cfg)
        self._net_tracker.reset_applied()
        self._refresh_network_profile_label()
        self.show_toast("Привязки сетей очищены.", "ok", 3000)

    def _install_strategy_direct(self, bat_name: str, reason: str) -> None:
        if not self._ensure_admin_ui():
            return
        if not bk.validate_zapret_dir(self.cfg.zapret_dir):
            self.show_toast("Папка Zapret 2.0.0 не найдена.", "warn", 3500)
            return
        self._watchdog.suppress_for(25.0)
        self._watchdog.mark_intentional_start("zapret", suppress_sec=25.0)
        self._net_switch_busy = True
        self.log(f"{reason}...")

        def _done(res: tuple[bool, str]) -> None:
            self._net_switch_busy = False
            ok, msg = res
            self.log(msg)
            if ok:
                self._installed_strategy = bat_name
                self.pending_changes.remove("strategy")
                self.show_toast(f"Применена стратегия «{bat_name}».", "ok", 4000)
                self.refresh_all()
            else:
                self.show_toast(msg, "warn", 5000)
                self.refresh_status_only()

        self._run_async(bk.install_service, _done, self.cfg.zapret_dir, bat_name)

    def _apply_network_bound_strategy(self, net_name: str, target_bat: str) -> None:
        if not bk.is_admin():
            msg = f"Сеть «{net_name}»: нужна стратегия «{target_bat}», но требуются права администратора."
            self.log(msg)
            self.show_toast(msg, "warn", 5000)
            return
        self._install_strategy_direct(
            target_bat,
            f"Сеть «{net_name}»: автопереключение стратегии на «{target_bat}»",
        )

    def _handle_watchdog_event(self, ev: wd.WatchdogEvent) -> None:
        self._watchdog_pending_event = ev
        self.log(f"[Watchdog] {ev.title}: {ev.message}")
        if hasattr(self, "watchdog_banner"):
            self.lbl_watchdog_msg.setText(f"⚠ {ev.title}: {ev.message}")
            if ev.kind == "zapret_down":
                self.btn_watchdog_primary.setText("Перезапустить Zapret")
                self.btn_watchdog_secondary.hide()
            elif ev.kind == "tg_down":
                self.btn_watchdog_primary.setText("Запустить TG Proxy")
                self.btn_watchdog_secondary.hide()
            elif ev.kind == "vpn_down":
                self.btn_watchdog_primary.setText("Переподключить VPN")
                self.btn_watchdog_secondary.hide()
            elif ev.kind == "dpi_degraded":
                self.btn_watchdog_primary.setText("Перезапустить Zapret")
                if ev.next_strategy:
                    self.btn_watchdog_secondary.setText(f"Попробовать {ev.next_strategy}")
                    self.btn_watchdog_secondary.show()
                else:
                    self.btn_watchdog_secondary.hide()
            else:
                self.btn_watchdog_primary.setText("Перезапустить")
                self.btn_watchdog_secondary.hide()
            self.watchdog_banner.setVisible(True)

        if hasattr(self, "tray") and self.tray.isVisible():
            self.tray.showMessage(
                ev.title,
                ev.message,
                QSystemTrayIcon.MessageIcon.Warning,
                5000,
            )

    def _on_watchdog_primary_action(self) -> None:
        ev = self._watchdog_pending_event
        self.watchdog_banner.hide()
        if ev is None:
            return
        if ev.kind in ("zapret_down", "dpi_degraded"):
            self._on_restart_service()
        elif ev.kind == "tg_down":
            self._on_tg_start()
        elif ev.kind == "vpn_down" and hasattr(self, "vpn_page"):
            self.vpn_page.guard(self.vpn_page.toggle)

    def _on_watchdog_secondary_action(self) -> None:
        ev = self._watchdog_pending_event
        self.watchdog_banner.hide()
        if ev is not None and ev.kind == "dpi_degraded" and ev.next_strategy:
            self._install_strategy_direct(
                ev.next_strategy,
                f"[Watchdog] Переключение на стратегию из истории «{ev.next_strategy}»",
            )

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            self._restore_from_tray()

    def _restore_from_tray(self) -> None:
        was_max = bool(self.windowState() & Qt.WindowState.WindowMaximized)
        new_state = (self.windowState() & ~Qt.WindowState.WindowMinimized) | Qt.WindowState.WindowActive
        self.setWindowState(new_state)
        if was_max:
            self.showMaximized()
        else:
            self.showNormal()
        self.raise_()
        self.activateWindow()
        try:
            import ctypes

            hwnd = int(self.winId())
            ctypes.windll.user32.ShowWindow(hwnd, 3 if was_max else 9)
            ctypes.windll.user32.SetForegroundWindow(hwnd)
        except Exception:
            pass
        self.refresh_status_only()

    def _quit_app(self) -> None:
        if self._quitting:
            return
        self._quitting = True
        self._save_ui_state()
        self._force_quit = True
        self._timer.stop()
        if hasattr(self, "_pulse_timer"):
            self._pulse_timer.stop()
        if hasattr(self, "vpn_page"):
            self.vpn_page.shutdown()
        if hasattr(self, "_lan_proxy"):
            self._lan_proxy.stop()

        for w in list(self._workers):
            for sig in (w.finished_ok, w.failed, w.finished):
                try:
                    sig.disconnect()
                except Exception:
                    pass
            if w.isRunning():
                w.requestInterruption()
                if not w.wait(2500) and w.isRunning():
                    _detach_running_thread(w)
            if w in self._workers:
                self._workers.remove(w)

        self.tray.hide()
        guard = getattr(self, "_instance_guard", None)
        if guard is not None:
            try:
                guard.release()
            except Exception:
                pass
        QApplication.quit()

    def hideEvent(self, event: QHideEvent) -> None:
        if hasattr(self, "_pulse_timer") and self._pulse_timer.isActive():
            self._pulse_timer.stop()
        super().hideEvent(event)

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        if (
            hasattr(self, "_pulse_timer")
            and self.cfg.live_metrics_enabled
            and not self._pulse_timer.isActive()
        ):
            self._pulse_timer.start()

    def closeEvent(self, event: QCloseEvent) -> None:
        self._save_ui_state()
        if not self._force_quit and self.cfg.minimize_to_tray and self.tray.isVisible():
            event.ignore()
            self.hide()
            self.tray.showMessage(
                f"Zapret Manager v{APP_VERSION}",
                "Приложение свёрнуто в трей. Служба продолжает работать в фоне.",
                QSystemTrayIcon.MessageIcon.Information,
                2500,
            )
            return
        if not self._force_quit:
            self._quit_app()
        super().closeEvent(event)

    # ------------------------------------------------------------------ Helpers
    def _on_export_backup(self) -> None:
        box = QMessageBox(self)
        box.setWindowTitle("Экспорт бэкапа (.zip)")
        box.setIcon(QMessageBox.Icon.Question)
        box.setText("Сохранить резервную копию настроек в ZIP-архив?")
        chk_strip = QCheckBox("Очистить секреты и VPN-ключи (для отправки другу)")
        chk_strip.setChecked(True)
        box.setCheckBox(chk_strip)
        box.setStandardButtons(
            QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel
        )
        box.setDefaultButton(QMessageBox.StandardButton.Ok)
        if box.exec() != QMessageBox.StandardButton.Ok:
            return
        strip_secrets = chk_strip.isChecked()
        dest_str, _ = QFileDialog.getSaveFileName(
            self,
            "Экспорт бэкапа (.zip)",
            "ZapretManager-backup.zip",
            "ZIP (*.zip)",
        )
        if not dest_str:
            return
        ok, msg = backup_zip.export_backup_zip(
            Path(dest_str),
            app_config_path=CONFIG_PATH,
            zapret_dir=self.cfg.zapret_dir,
            vpn_profiles_path=VPN_DATA / "profiles.json",
            strip_secrets=strip_secrets,
        )
        self.show_toast(msg, "success" if ok else "error")
        self.log(msg)

    def _on_import_backup(self) -> None:
        src_str, _ = QFileDialog.getOpenFileName(
            self,
            "Импорт бэкапа (.zip)",
            "",
            "ZIP (*.zip)",
        )
        if not src_str:
            return
        ok, msg = backup_zip.import_backup_zip(
            Path(src_str),
            app_config_path=CONFIG_PATH,
            zapret_dir=self.cfg.zapret_dir,
            vpn_profiles_path=VPN_DATA / "profiles.json",
        )
        if ok:
            self.cfg = load_config(CONFIG_PATH)
            self.refresh_all()
        self.show_toast(msg, "success" if ok else "error")
        self.log(msg)

    def log(self, text: str) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_drawer.append_entry(f"[{ts}] {text}")

    def _run_async(
        self,
        fn: Callable[..., Any],
        on_done: Callable[[Any], None],
        *args: Any,
        busy_btn: QPushButton | None = None,
        busy_btns: list[QPushButton] | None = None,
        busy_text: str | None = None,
        on_finally: Callable[[], None] | None = None,
        show_busy: bool = True,
    ) -> None:
        worker = WorkerThread(fn, *args)
        self._workers.append(worker)
        if show_busy:
            self._busy_workers.append(worker)
            if hasattr(self, "busy_bar"):
                self.busy_bar.show()

        tracked_btns: list[QPushButton] = []
        if busy_btn is not None:
            tracked_btns.append(busy_btn)
        if busy_btns:
            for b in busy_btns:
                if b is not None and b not in tracked_btns:
                    tracked_btns.append(b)

        orig_texts: dict[QPushButton, str] = {}
        restored = False
        finalized = False
        for b in tracked_btns:
            orig_texts[b] = b.text()
            b.setEnabled(False)
            if busy_text:
                b.setText(busy_text)

        def _restore_btn() -> None:
            nonlocal restored
            if restored:
                return
            restored = True
            for b, txt in orig_texts.items():
                b.setText(txt)
                b.setEnabled(True)

        def _finish_finally() -> None:
            nonlocal finalized
            if finalized:
                return
            finalized = True
            if on_finally is not None:
                on_finally()

        def _on_ok(res: Any) -> None:
            _restore_btn()
            try:
                on_done(res)
            finally:
                _finish_finally()

        def _on_err(err: str) -> None:
            _restore_btn()
            _finish_finally()
            self.log(f"Ошибка: {err}")
            self.show_toast(f"Ошибка: {err}", "error", 4500)

        def _cleanup() -> None:
            _restore_btn()
            _finish_finally()
            if worker in self._workers:
                self._workers.remove(worker)
            if worker in self._busy_workers:
                self._busy_workers.remove(worker)
            if hasattr(self, "busy_bar") and not self._busy_workers:
                self.busy_bar.hide()
            worker.deleteLater()

        worker.finished_ok.connect(_on_ok)
        worker.failed.connect(_on_err)
        worker.finished.connect(_cleanup)
        worker.start()

    def _update_game_filter_inputs_state(self) -> None:
        mode = self.gf_tiles.value()
        self.edit_gf_tcp.setEnabled(mode in ("all", "tcp"))
        self.edit_gf_udp.setEnabled(mode in ("all", "udp"))

    def _on_tg_toggle_secret_vis(self, checked: bool) -> None:
        self.edit_tg_secret.setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        )
        icon_name = "eye_off" if checked else "eye"
        self.btn_tg_eye.setIcon(create_nav_icon(icon_name, "#B4C0D4", 16))

    @staticmethod
    def _count_list_entries(text: str) -> int:
        return sum(1 for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#"))

    def _update_list_count_and_title(self, filename: str) -> None:
        ed = self.list_editors[filename]
        cnt = self._count_list_entries(ed.toPlainText())
        lbl = self.list_count_labels.get(filename)
        if lbl is not None:
            lbl.setText(f"{cnt} записей")
        if filename in self.list_tab_filenames:
            tab_idx = self.list_tab_filenames.index(filename)
            base_title = self.list_tab_titles[filename]
            suffix = " •" if self._list_dirty.get(filename) else ""
            self.list_tabs.setTabText(tab_idx, f"{base_title}{suffix}")

    def _set_list_dirty(self, filename: str, dirty: bool) -> None:
        self._list_dirty[filename] = dirty
        self._update_list_count_and_title(filename)

    def _on_list_text_changed(self, filename: str, readonly: bool) -> None:
        if not self._loading_lists and not readonly:
            self._list_dirty[filename] = True
        self._update_list_count_and_title(filename)

    def _find_in_list(self, filename: str) -> None:
        query = self.list_search_edits[filename].text().strip()
        if not query:
            return
        ed = self.list_editors[filename]
        if not ed.find(query):
            cursor = ed.textCursor()
            cursor.setPosition(0)
            ed.setTextCursor(cursor)
            if not ed.find(query):
                self.show_toast(f"Совпадений для «{query}» не найдено.", "info", 2200)
                return
        ed.setFocus()

    def _filter_help_sections(self, text: str) -> None:
        q = text.strip().lower()
        visible_cnt = 0
        for sec_title, sec_body, card in self.help_cards:
            match = not q or (q in sec_title) or (q in sec_body)
            card.setVisible(match)
            if match:
                visible_cnt += 1
        self.lbl_help_empty.setVisible(visible_cnt == 0)

    def _on_tray_toggle(self, checked: bool) -> None:
        self.cfg.minimize_to_tray = checked
        save_config(self.cfg)

    def _apply_appearance(self, _index: int = 0) -> None:
        self.cfg.theme = str(self.theme_choice.currentData() or "dark")
        self.cfg.language = str(self.language_choice.currentData() or "ru")
        app = QApplication.instance()
        if app is not None:
            app.setProperty("interface_language", self.cfg.language)
        self.setStyleSheet(interface_stylesheet(self.cfg.theme))
        translate_widgets(self, self.cfg.language)
        if hasattr(self, "vpn_page"):
            self.vpn_page._refresh_singbox_status()
            self.vpn_page.sync()
        save_config(self.cfg)

    def _collect_network_log(self) -> None:
        def _done(result: tuple[int, int, bool]) -> None:
            answered, total, saved = result
            self.show_toast(
                f"Ответили {answered} из {total}. Журнал сохранён."
                if saved
                else "Не удалось записать диагностический журнал.",
                "ok" if saved else "error",
                5500,
            )

        self._run_async(
            test_network,
            _done,
            self.vpn_page.diagnostic_state(),
            VPN_DATA / "active.json",
            busy_btn=self.btn_network_log,
            busy_text="Проверяются сайты…",
        )

    def _open_network_log(self) -> None:
        if NET_DIAG_PATH.is_file():
            os.startfile(NET_DIAG_PATH)
        else:
            self.show_toast("Сначала соберите сетевой журнал.", "info", 4200)

    def _on_relaunch_admin(self) -> None:
        if bk.relaunch_as_admin():
            self._quit_app()
        else:
            QMessageBox.warning(self, "UAC", "Запуск с правами администратора отменён.")

    def _prompt_missing_zapret_dir(self) -> None:
        if self._quitting or self._force_quit:
            return
        if bk.validate_zapret_dir(self.cfg.zapret_dir):
            return
        ans = QMessageBox.question(
            self,
            "Папка Zapret не найдена",
            "Папка zapret-discord-youtube 2.0.0 не найдена автоматически.\n\n"
            "Выбрать её вручную сейчас?",
        )
        if ans == QMessageBox.StandardButton.Yes:
            self._on_pick_dir()

    def _on_pick_dir(self) -> None:
        start_dir = (
            self.cfg.zapret_dir
            if (self.cfg.zapret_dir and Path(self.cfg.zapret_dir).is_dir())
            else str(Path.home() / "Downloads")
        )
        chosen = QFileDialog.getExistingDirectory(self, "Выберите папку Zapret 2.0.0", start_dir)
        if not chosen:
            return
        if not bk.validate_zapret_dir(chosen):
            QMessageBox.warning(
                self,
                "Неверная папка",
                "В выбранной папке должны присутствовать service.bat, bin\\winws2.exe и папка lists.",
            )
            return
        self.cfg.zapret_dir = chosen
        save_config(self.cfg)
        self.log(f"Папка Zapret изменена на: {chosen}")
        self.refresh_all()

    # ------------------------------------------------------------------ Refresh
    def _on_timer_tick(self) -> None:
        if self.isVisible():
            self._bg_tick_counter = 0
            self.refresh_status_only()
            return
        if self.cfg.watchdog_enabled or self.cfg.network_profiles_enabled:
            self._bg_tick_counter += 1
            if self._bg_tick_counter >= 3:
                self._bg_tick_counter = 0
                self.refresh_status_only()

    def _collect_status_snapshot(self, zdir: str, tg_exe: str) -> dict[str, Any]:
        with self._proc_metrics_lock:
            pm = self._proc_metrics.collect()
        net_name: Optional[str] = self._current_network
        if (self.cfg.network_profiles_enabled or self._current_network is None) and (
            self._net_poll_counter % 3 == 0 or self._current_network is None
        ):
            net_name = wd.detect_active_network()
        self._net_poll_counter += 1
        return {
            "zdir": zdir,
            "st": bk.get_status(zdir),
            "gf": bk.get_game_filter(zdir),
            "yt": bk.get_youtube_ws(zdir),
            "ip_info": bk.get_ipset_info(zdir),
            "pm": pm,
            "tst": tg.get_tg_status(tg_exe),
            "tg_stats": tg.parse_stats_fields(),
            "net_name": net_name,
        }

    def refresh_status_only(self) -> None:
        if self._status_poll_busy:
            return
        self._status_poll_busy = True

        def _clear() -> None:
            self._status_poll_busy = False

        self._run_async(
            self._collect_status_snapshot,
            self._apply_status_snapshot,
            self.cfg.zapret_dir,
            self.cfg.tg_proxy_exe,
            on_finally=_clear,
            show_busy=False,
        )

    def _apply_status_snapshot(self, snap: dict[str, Any]) -> None:
        zdir: str = snap["zdir"]
        st: bk.ZapretStatus = snap["st"]
        gf: bk.GameFilterConfig = snap["gf"]
        yt: str = snap["yt"]
        ip_mode, ip_lines, _ = snap["ip_info"]
        pm: dict[str, mt.ProcessMetrics] = snap["pm"]
        tst: tg.TgProxyStatus = snap["tst"]
        tg_stats: dict[str, str] = snap["tg_stats"]

        self.sb_subtitle.setText(f"v{APP_VERSION} • Zapret v{st.local_version}")
        bundled = get_bundled_zapret_dir()
        is_bundled = False
        if st.zapret_dir_valid and bundled is not None:
            try:
                is_bundled = Path(zdir).resolve() == bundled.resolve()
            except OSError:
                is_bundled = False
        if st.zapret_dir_valid:
            suffix = "  (встроенный)" if is_bundled else ""
            self.lbl_folder.setText(f"Папка: {zdir}{suffix}")
            self.lbl_folder.setToolTip(zdir)
        else:
            self.lbl_folder.setText(
                f"Папка не найдена: {zdir}" if zdir else "Папка не выбрана — нажмите «Сменить папку Zapret»"
            )
            self.lbl_folder.setToolTip("")

        running = st.zapret_service_state == "RUNNING" and len(st.winws_pids) > 0
        if running:
            self.pill_home_state.set_state("Работает", "ok")
            self.sb_svc_pill.set_state("RUNNING", "ok")
            self.btn_power_orb.set_visual_state("active")
            self.lbl_hero_title.setText("Обход активен")
            self.lbl_hero_sub.setText(
                "Служба zapret защищает YouTube и Discord в фоне. Нажмите на кнопку слева для паузы перед VPN."
            )
            self.hero_card.setStyleSheet(
                "QFrame#HeroCard { "
                "background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #0F231E, stop:1 #12161D); "
                "border: 1px solid #1E4D3B; border-radius: 16px; }"
            )
            self.btn_pause_resume.setText("Пауза (VPN)")
            self.btn_pause_resume.setObjectName("WarnBtn")
            self.btn_pause_resume.setEnabled(True)
            self.btn_restart.setEnabled(True)
            self.btn_remove.setEnabled(True)
            if hasattr(self, "act_tray_pause"):
                self.act_tray_pause.setText("Пауза Zapret (VPN)")
                self.act_tray_pause.setEnabled(True)
        elif st.zapret_service_state == "NOT_INSTALLED":
            self.pill_home_state.set_state("Не установлена", "muted")
            self.sb_svc_pill.set_state("НЕ УСТ.", "muted")
            self.btn_power_orb.set_visual_state("stopped")
            self.lbl_hero_title.setText("Служба не установлена")
            self.lbl_hero_sub.setText(
                "Выберите стратегию ниже или нажмите на кнопку слева, чтобы установить службу zapret."
            )
            self.hero_card.setStyleSheet(
                "QFrame#HeroCard { background-color: #12161D; border: 1px solid #202733; border-radius: 16px; }"
            )
            self.btn_pause_resume.setText("Пауза (VPN)")
            self.btn_pause_resume.setEnabled(False)
            self.btn_restart.setEnabled(False)
            self.btn_remove.setEnabled(False)
            if hasattr(self, "act_tray_pause"):
                self.act_tray_pause.setText("Пауза Zapret (не уст.)")
                self.act_tray_pause.setEnabled(False)
        elif st.zapret_service_state == "STOPPED":
            self.pill_home_state.set_state("На паузе", "warn")
            self.sb_svc_pill.set_state("ПАУЗА", "warn")
            self.btn_power_orb.set_visual_state("paused")
            self.lbl_hero_title.setText("Обход на паузе (VPN)")
            self.lbl_hero_sub.setText(
                "Драйвер временно остановлен без удаления настроек. Нажмите на кнопку слева, чтобы возобновить."
            )
            self.hero_card.setStyleSheet(
                "QFrame#HeroCard { "
                "background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #261E11, stop:1 #12161D); "
                "border: 1px solid #594119; border-radius: 16px; }"
            )
            self.btn_pause_resume.setText("Возобновить")
            self.btn_pause_resume.setObjectName("SuccessBtn")
            self.btn_pause_resume.setEnabled(True)
            self.btn_restart.setEnabled(True)
            self.btn_remove.setEnabled(True)
            if hasattr(self, "act_tray_pause"):
                self.act_tray_pause.setText("Возобновить Zapret")
                self.act_tray_pause.setEnabled(True)
        else:
            self.pill_home_state.set_state(st.zapret_service_state, "warn")
            self.sb_svc_pill.set_state(st.zapret_service_state, "warn")
            self.btn_power_orb.set_visual_state("paused")
            self.lbl_hero_title.setText(f"Состояние: {st.zapret_service_state}")
            self.lbl_hero_sub.setText("Проверьте вкладку «Диагностика и тесты», если служба зависла.")
            self.hero_card.setStyleSheet(
                "QFrame#HeroCard { background-color: #16181D; border: 1px solid #3B321C; border-radius: 16px; }"
            )
            self.btn_pause_resume.setEnabled(True)
            self.btn_restart.setEnabled(True)
            self.btn_remove.setEnabled(True)
        self.btn_pause_resume.style().unpolish(self.btn_pause_resume)
        self.btn_pause_resume.style().polish(self.btn_pause_resume)

        icon = create_app_icon(running)
        self.setWindowIcon(icon)
        self._last_zapret_running = running
        self._last_tg_running = bool(tst.running)
        self._last_active_strategy = st.active_strategy or ""
        if snap.get("net_name") is not None:
            self._current_network = snap["net_name"]
        if hasattr(self, "tray"):
            self.tray.setIcon(icon)
        if self.cfg.watchdog_enabled:
            vpn_running = self.vpn_page.is_running() if hasattr(self, "vpn_page") else False
            vpn_trans = (
                bool(
                    self.vpn_page.connecting
                    or self.vpn_page.routing_probe
                    or getattr(self.vpn_page, "_switch_target_profile", None)
                )
                if hasattr(self, "vpn_page")
                else False
            )
            for ev in self._watchdog.observe_services(
                running, bool(tst.running), vpn_running, vpn_transitioning=vpn_trans
            ):
                self._handle_watchdog_event(ev)
        if self.cfg.network_profiles_enabled and not self._net_switch_busy and st.zapret_dir_valid:
            avail = self._last_strategies or bk.list_strategies(zdir)
            switch_res = self._net_tracker.evaluate(
                self._current_network,
                self.cfg.network_strategies,
                avail,
                st.active_strategy or "",
                running,
            )
            if switch_res is not None:
                self._apply_network_bound_strategy(switch_res[0], switch_res[1])
        self._refresh_network_profile_label()
        self._refresh_lan_proxy_ui()

        self.lbl_strategy.setText(f"Стратегия: {st.active_strategy}" if st.active_strategy else "Стратегия: не задана")
        pids_str = ", ".join(str(p) for p in st.winws_pids) if st.winws_pids else "—"
        self.sb_pid_lbl.setText(f"winws2.exe: {pids_str}")

        self.chip_winws.set_chip(
            f"winws2: {pids_str}" if st.winws_pids else "winws2: выкл",
            "ok" if st.winws_pids else "neutral",
        )
        wd_ok = st.windivert_state == "RUNNING" and st.windivert_sys_exists
        self.chip_windivert.set_chip(
            "WinDivert: OK" if wd_ok else (f"WinDivert: {st.windivert_state}" if st.windivert_sys_exists else "WinDivert: нет .sys!"),
            "ok" if wd_ok else ("error" if not st.windivert_sys_exists else "neutral"),
        )
        self.chip_ytws.set_chip(
            f"YT WS: {yt}",
            "cyan" if yt != "disabled" else "neutral",
        )
        self.chip_ipset.set_chip(
            f"IPSet: {ip_mode} ({ip_lines})",
            "cyan" if ip_mode != "none" else "neutral",
        )
        self.chip_gf.set_chip(
            f"Game: {gf.mode}",
            "ok" if gf.mode != "disabled" else "neutral",
        )

        if st.is_admin:
            self.sb_admin_pill.set_state("Администратор", "ok")
            self.sb_admin_pill.show()
            self.btn_elevate.hide()
        else:
            self.sb_admin_pill.hide()
            self.btn_elevate.show()

        self._apply_process_metrics_ui(pm)
        self._apply_tg_status_ui(tst, tg_stats)

    def _apply_process_metrics_ui(self, pm: dict[str, mt.ProcessMetrics]) -> None:
        zm = pm.get("zapret", mt.ProcessMetrics())
        tm = pm.get("tg", mt.ProcessMetrics())

        if zm.running:
            up_str = mt.format_uptime(zm.uptime_sec)
            self._metrics_history.push("winws_ram_mb", zm.ram_mb)
            self.tile_home_uptime.set_metric(
                up_str,
                f"{zm.ram_mb:.1f} МБ • {zm.cpu_pct:.1f}%",
                "#10B981",
                self._metrics_history.values("winws_ram_mb"),
                "#06B6D4",
            )
            self.lbl_diag_winws_res.setText(
                f"winws2.exe (PID {', '.join(map(str, zm.pids))}): аптайм {up_str} • {zm.ram_mb:.1f} МБ • CPU {zm.cpu_pct:.1f}%"
            )
            self.lbl_diag_winws_res.setStyleSheet("font-weight: 600; color: #6EE7B7;")
        else:
            self._metrics_history.push("winws_ram_mb", 0.0)
            self.tile_home_uptime.set_metric(
                "Выкл",
                "нет процесса",
                "#8B97A8",
                self._metrics_history.values("winws_ram_mb"),
                "#475569",
            )
            self.lbl_diag_winws_res.setText("winws2.exe: не запущен")
            self.lbl_diag_winws_res.setStyleSheet("font-weight: 500; color: #8B97A8;")

        if tm.running:
            tg_up = mt.format_uptime(tm.uptime_sec)
            self.lbl_diag_tg_res.setText(
                f"TgWsProxy (PID {', '.join(map(str, tm.pids))}): аптайм {tg_up} • {tm.ram_mb:.1f} МБ • CPU {tm.cpu_pct:.1f}%"
            )
        else:
            self.lbl_diag_tg_res.setText("TgWsProxy: не запущен")

    def _on_clear_strategy_history(self) -> None:
        mt.clear_strategy_history()
        self._refresh_strategy_history_table()
        self.log("История автоподбора стратегий очищена.")
        self.show_toast("История автоподбора очищена.", "ok")

    def _on_toggle_live_metrics(self, checked: bool) -> None:
        self.cfg.live_metrics_enabled = bool(checked)
        save_config(self.cfg)
        if self.sw_diag_pulse.isChecked() != checked:
            self.sw_diag_pulse.blockSignals(True)
            self.sw_diag_pulse.setChecked(checked)
            self.sw_diag_pulse.blockSignals(False)
        if checked:
            if self.isVisible():
                self._pulse_timer.start()
                self._on_run_pulse_probe(manual=False)
        else:
            self._pulse_timer.stop()

    def _on_auto_pulse_tick(self) -> None:
        if (
            self.cfg.live_metrics_enabled
            and self.isVisible()
            and not self._pulse_busy
        ):
            self._on_run_pulse_probe(manual=False)

    def _on_run_pulse_probe(self, manual: bool = False) -> None:
        if self._pulse_busy:
            return
        self._pulse_busy = True

        def _done(samples: dict[str, mt.ServicePulseSample]) -> None:
            yt = samples.get("youtube")
            dc = samples.get("discord")
            cf = samples.get("cloudflare")

            self._metrics_history.push("youtube_ms", float(yt.ms) if (yt and yt.ok) else None)
            self._metrics_history.push("discord_ms", float(dc.ms) if (dc and dc.ok) else None)
            self._metrics_history.push("cloudflare_ms", float(cf.ms) if (cf and cf.ok) else None)

            ok_ms = [float(s.ms) for s in (yt, dc, cf) if s and s.ok]
            avg_all = round(sum(ok_ms) / len(ok_ms), 1) if ok_ms else None
            self._metrics_history.push("pulse_avg_ms", avg_all)

            yt_str = f"{yt.ms}" if (yt and yt.ok) else "×"
            dc_str = f"{dc.ms}" if (dc and dc.ok) else "×"
            cf_str = f"{cf.ms}" if (cf and cf.ok) else "×"

            if avg_all is not None:
                accent = "#10B981" if len(ok_ms) == 3 else "#F59E0B"
                val_txt = f"{int(round(avg_all))} мс"
            else:
                accent = "#EF4444"
                val_txt = "Нет связи"

            self.tile_home_pulse.set_metric(
                val_txt,
                f"YT {yt_str} • DC {dc_str}",
                accent,
                self._metrics_history.values("pulse_avg_ms"),
                accent,
            )

            for key, tile, color in (
                ("youtube_ms", self.tile_diag_yt, "#10B981"),
                ("discord_ms", self.tile_diag_dc, "#06B6D4"),
                ("cloudflare_ms", self.tile_diag_cf, "#34D399"),
            ):
                last_v, avg_v, min_v = self._metrics_history.stats(key)
                if last_v is not None:
                    sub = f"ср {int(round(avg_v))} • мин {int(round(min_v))}" if (avg_v is not None and min_v is not None) else ""
                    tile.set_metric(f"{int(round(last_v))} мс", sub, color, self._metrics_history.values(key), color)
                else:
                    sub = f"ср {int(round(avg_v))} мс" if avg_v is not None else "недоступен"
                    tile.set_metric("Таймаут", sub, "#EF4444", self._metrics_history.values(key), color)

            if manual:
                self.log(f"Замер пульса: YouTube {yt_str} мс, Discord {dc_str} мс, Cloudflare {cf_str} мс.")

            if self.cfg.watchdog_enabled:
                cand = wd.pick_next_fallback_strategy(
                    mt.load_strategy_history(),
                    self._last_strategies,
                    self._last_active_strategy,
                )
                ev = self._watchdog.observe_pulse(
                    bool(yt and yt.ok),
                    bool(dc and dc.ok),
                    bool(cf and cf.ok),
                    self._last_zapret_running,
                    next_strategy=cand,
                )
                if ev is not None:
                    self._handle_watchdog_event(ev)

        self._run_async(
            mt.probe_service_pulse,
            _done,
            busy_btn=self.btn_diag_pulse if manual else None,
            busy_text="Замер...",
            on_finally=lambda: setattr(self, "_pulse_busy", False),
            show_busy=manual,
        )

    def _refresh_tg_status_only(self) -> None:
        if self._tg_poll_busy:
            return
        self._tg_poll_busy = True

        def _collect(tg_exe: str) -> tuple[tg.TgProxyStatus, dict[str, str]]:
            return tg.get_tg_status(tg_exe), tg.parse_stats_fields()

        self._run_async(
            _collect,
            lambda res: self._apply_tg_status_ui(res[0], res[1]),
            self.cfg.tg_proxy_exe,
            on_finally=lambda: setattr(self, "_tg_poll_busy", False),
            show_busy=False,
        )

    def _apply_tg_status_ui(self, tst: tg.TgProxyStatus, stats: dict[str, str]) -> None:
        if tst.exe_path and tst.exe_path != self.cfg.tg_proxy_exe:
            self.cfg.tg_proxy_exe = tst.exe_path
            save_config(self.cfg)

        if tst.running:
            self.pill_tg_state.set_state("Работает", "ok")
            self.pill_home_tg.set_state("Работает", "ok")
            self.sb_tg_pill.set_state("RUNNING", "ok")
        elif not tst.exe_exists:
            self.pill_tg_state.set_state("Exe не найден", "error")
            self.pill_home_tg.set_state("Нет exe", "error")
            self.sb_tg_pill.set_state("НЕТ EXE", "error")
        else:
            self.pill_tg_state.set_state("Остановлен", "muted")
            self.pill_home_tg.set_state("Остановлен", "muted")
            self.sb_tg_pill.set_state("STOPPED", "muted")

        self.sw_home_tg.blockSignals(True)
        try:
            self.sw_home_tg.setEnabled(tst.exe_exists or tst.running)
            self.sw_home_tg.setChecked(tst.running)
        finally:
            self.sw_home_tg.blockSignals(False)

        self.btn_tg_start.setEnabled(tst.exe_exists and not tst.running)
        self.btn_tg_restart.setEnabled(tst.exe_exists and tst.running)
        self.btn_tg_stop.setEnabled(tst.running)

        port_txt = "порт открыт" if tst.port_open else ("ожидание порта" if tst.running else "порт закрыт")
        pids_txt = ", ".join(str(p) for p in tst.pids) if tst.pids else "—"
        self.lbl_tg_addr.setText(f"{tst.host}:{tst.port} ({port_txt}, PID: {pids_txt})")
        self.lbl_tg_ver.setText(f"v{tst.local_version}" if tst.local_version != "?" else "не определена")
        self.lbl_tg_engine.setText(tg_lan.detect_tg_proxy_engine(tst.exe_path))
        self.home_tg_addr.setText(f"{tst.host}:{tst.port}")

        if stats:
            self.tile_tg_active.set_value(stats["active"], "#10B981" if tst.running else None)
            self.tile_tg_total.set_value(stats["total"])
            self.tile_tg_routes.set_value(f"{stats['ws']} / {stats['cf']}", "#67E8F9")
            self.tile_tg_traffic.set_value(f"↑{stats['up']} ↓{stats['down']}")
            self.home_tg_active.setText(stats["active"])
            self.home_tg_traffic.setText(f"↑{stats['up']} ↓{stats['down']}")
            self.home_tg_routes.setText(f"{stats['ws']} / {stats['cf']}")

            try:
                ws_cnt = int(stats["ws"])
                cf_cnt = int(stats["cf"])
            except ValueError:
                ws_cnt, cf_cnt = 0, 0
            ws_pct = mt.compute_ws_share_pct(ws_cnt, cf_cnt)
            self._metrics_history.push("tg_ws_pct", ws_pct)
            ws_val = f"WS {ws_pct:.0f}%" if ws_pct is not None else "—"
            ws_color = "#10B981" if (ws_pct is not None and ws_pct >= 60.0) else "#F59E0B"
            self.tile_home_tg_ws.set_metric(
                ws_val,
                f"{stats['ws']} / {stats['cf']}",
                ws_color if ws_pct is not None else "#8B97A8",
                self._metrics_history.values("tg_ws_pct"),
                ws_color if ws_pct is not None else "#10B981",
            )

            up_b = mt.parse_byte_size(stats["up"])
            dn_b = mt.parse_byte_size(stats["down"])
            up_bps, dn_bps, tot_bps = self._tg_tracker.update(up_b if tst.running else None, dn_b if tst.running else None)
            speed_kbps = round(tot_bps / 1024.0, 2)
            self._metrics_history.push("tg_speed_kbps", speed_kbps if tst.running else 0.0)
            spd_txt = mt.format_speed(tot_bps) if tst.running else "Выкл"
            spd_sub = f"↑{mt.format_speed(up_bps)}" if tst.running else "простой"
            spd_accent = "#06B6D4" if tst.running else "#8B97A8"
            self.tile_home_tg_speed.set_metric(
                spd_txt,
                spd_sub,
                spd_accent,
                self._metrics_history.values("tg_speed_kbps"),
                "#06B6D4",
            )
            self.tile_diag_tg_speed.set_metric(
                spd_txt,
                f"WS {ws_pct:.0f}% ({stats['ws']}/{stats['cf']})" if ws_pct is not None else "нет данных",
                spd_accent,
                self._metrics_history.values("tg_speed_kbps"),
                "#06B6D4",
            )
        else:
            self._tg_tracker.update(None, None)
            self.tile_tg_active.set_value("0" if tst.running else "—")
            self.tile_tg_total.set_value("—")
            self.tile_tg_routes.set_value("—")
            self.tile_tg_traffic.set_value("—")
            self.home_tg_active.setText("0" if tst.running else "—")
            self.home_tg_traffic.setText("—")
            self.home_tg_routes.setText("—")
            self.tile_home_tg_ws.set_metric("—", "WS / CF", "#8B97A8", self._metrics_history.values("tg_ws_pct"), "#10B981")
            self.tile_home_tg_speed.set_metric("—", "нет лога", "#8B97A8", self._metrics_history.values("tg_speed_kbps"), "#06B6D4")
            self.tile_diag_tg_speed.set_metric("—", "WS: —", "#8B97A8", self._metrics_history.values("tg_speed_kbps"), "#06B6D4")

        if tst.exe_exists:
            self.lbl_tg_exe.setText(
                f"{tst.exe_path}  (встроенный TG WS Proxy)" if tst.is_bundled else tst.exe_path
            )
        else:
            self.lbl_tg_exe.setText("Не найден — нажмите «Выбрать exe...»")

    def _refresh_tg_log(self) -> None:
        self._run_async(tg.read_tg_log_tail, self.tg_log_box.setPlainText, 80)

    def _refresh_tg_tab(self) -> None:
        def _collect(tg_exe: str) -> dict[str, Any]:
            autostart_reg, _ = tg.get_tg_autostart()
            return {
                "tst": tg.get_tg_status(tg_exe),
                "stats": tg.parse_stats_fields(),
                "tcfg": tg.load_tg_config(),
                "autostart_reg": autostart_reg,
                "log_tail": tg.read_tg_log_tail(80),
            }

        def _done(data: dict[str, Any]) -> None:
            self._apply_tg_status_ui(data["tst"], data["stats"])
            self._apply_tg_form_data(data["tcfg"], data["autostart_reg"], data["log_tail"])

        self._run_async(_collect, _done, self.cfg.tg_proxy_exe)

    def _apply_tg_form_data(
        self,
        tcfg: dict[str, Any],
        autostart_reg: bool,
        log_tail: str,
    ) -> None:
        self._loading_tg_form = True
        try:
            host_str = str(tcfg.get("host", "127.0.0.1"))
            self.edit_tg_host.setText(host_str)
            self.chk_tg_lan.setChecked(host_str.strip() in ("0.0.0.0", "::", "::0"))
            self.edit_tg_port.setText(str(tcfg.get("port", 1443)))
            self.edit_tg_secret.setText(str(tcfg.get("secret", "")))
            self.edit_tg_buf.setText(str(tcfg.get("buf_kb", 256)))
            self.edit_tg_pool.setText(str(tcfg.get("pool_size", 4)))
            self.chk_tg_autostart.setChecked(autostart_reg or bool(tcfg.get("autostart", False)))
            self.chk_tg_cfproxy.setChecked(bool(tcfg.get("cfproxy", True)))
            self.chk_tg_h2.setChecked(bool(tcfg.get("h2", True)))
            self.chk_tg_verbose.setChecked(bool(tcfg.get("verbose", False)))
            self.chk_tg_updates.setChecked(bool(tcfg.get("check_updates", True)))
            dc_list = tcfg.get("dc_ip", [])
            self.edit_tg_dc.setPlainText("\n".join(str(x) for x in dc_list))
            self.chk_tg_cf_user.setChecked(bool(tcfg.get("cfproxy_user_domain_enabled", False)))
            self.edit_tg_cf_user.setText(", ".join(str(x) for x in tcfg.get("cfproxy_user_domain", [])))
            self.chk_tg_cf_worker.setChecked(bool(tcfg.get("cfproxy_worker_enabled", False)))
            self.edit_tg_cf_worker.setText(", ".join(str(x) for x in tcfg.get("cfproxy_worker_domain", [])))
            self.tg_log_box.setPlainText(log_tail)
        finally:
            self._loading_tg_form = False

    def refresh_all(self) -> None:
        if self._refresh_all_busy:
            return
        self._refresh_all_busy = True
        list_names = list(self.list_editors.keys())

        def _collect(zdir: str, tg_exe: str) -> dict[str, Any]:
            repaired, rep_msg = bk.repair_broken_service_file_acls(zdir)
            snap = self._collect_status_snapshot(zdir, tg_exe)
            autostart_reg, _ = tg.get_tg_autostart()
            return {
                "repaired": repaired,
                "rep_msg": rep_msg,
                "snap": snap,
                "strategies": bk.list_strategies(zdir),
                "fakes": bk.get_active_fakes(zdir),
                "chk_upd": bk.get_check_updates(zdir),
                "lists": {fn: bk.read_list_file(zdir, fn) for fn in list_names},
                "tcfg": tg.load_tg_config(),
                "autostart_reg": autostart_reg,
                "tg_log": tg.read_tg_log_tail(80),
                "hist_entries": mt.load_strategy_history(),
            }

        def _done(data: dict[str, Any]) -> None:
            if data["repaired"] and data["rep_msg"]:
                self.log(f"Автовосстановление прав NTFS: {data['rep_msg']}")
            snap = data["snap"]
            self._apply_status_snapshot(snap)

            st: bk.ZapretStatus = snap["st"]
            strategies: list[str] = data["strategies"]
            self._last_strategies = list(strategies)
            self._loading_settings = True
            try:
                cur_sel = self.combo_strategy.currentText()
                self.combo_strategy.clear()
                self.combo_strategy.addItems(strategies)
                target_bat = (
                    f"{st.active_strategy}.bat"
                    if st.active_strategy
                    else (cur_sel if cur_sel in strategies else bk.pick_default_strategy(strategies))
                )
                if target_bat in strategies:
                    self.combo_strategy.setCurrentText(target_bat)
                self._installed_strategy = (
                    f"{st.active_strategy}.bat" if st.active_strategy else target_bat
                )

                # Settings 2.0
                yt_mode: str = snap["yt"]
                self._saved_yt_mode = yt_mode
                self.pill_ytws.set_state(yt_mode, "ok" if yt_mode != "disabled" else "muted")
                self.yt_tiles.set_value(yt_mode)

                ip_mode, ip_lines, _ = snap["ip_info"]
                self._saved_ipset_mode = ip_mode
                self.pill_ipset.set_state(f"{ip_mode} ({ip_lines})", "info")
                self.ip_tiles.set_value(ip_mode)

                gf: bk.GameFilterConfig = snap["gf"]
                self._saved_gf_mode = gf.mode
                self._saved_gf_tcp = gf.tcp_range
                self._saved_gf_udp = gf.udp_range
                self.pill_gf.set_state(gf.mode, "ok" if gf.mode != "disabled" else "muted")
                self.gf_tiles.set_value(gf.mode)
                self.edit_gf_tcp.setText(gf.tcp_range)
                self.edit_gf_udp.setText(gf.udp_range)
                self._update_game_filter_inputs_state()
            finally:
                self._loading_settings = False

            fakes: bk.ActiveFakesInfo = data["fakes"]
            self.combo_fake_discord.clear()
            self.combo_fake_game.clear()
            self.combo_fake_discord.addItems(fakes.available_fakes)
            self.combo_fake_game.addItems(fakes.available_fakes)
            if fakes.current_discord in fakes.available_fakes:
                self.combo_fake_discord.setCurrentText(fakes.current_discord)
            if fakes.current_game in fakes.available_fakes:
                self.combo_fake_game.setCurrentText(fakes.current_game)

            self.chk_auto_updates.setChecked(self.cfg.auto_check_updates and bool(data["chk_upd"]))

            # Lists
            self._loading_lists = True
            try:
                for fname, ed in self.list_editors.items():
                    ed.setPlainText(data["lists"].get(fname, ""))
                    self._set_list_dirty(fname, False)
            finally:
                self._loading_lists = False

            self._apply_tg_form_data(data["tcfg"], data["autostart_reg"], data["tg_log"])
            self._render_strategy_history(data["hist_entries"])

        self._run_async(
            _collect,
            _done,
            self.cfg.zapret_dir,
            self.cfg.tg_proxy_exe,
            on_finally=lambda: setattr(self, "_refresh_all_busy", False),
            show_busy=False,
        )

    def _render_strategy_history(self, entries: list[dict[str, Any]]) -> None:
        summary = mt.summarize_strategy_history(entries)
        self.strat_hist_table.setRowCount(len(summary))
        for row, item in enumerate(summary):
            self.strat_hist_table.setItem(row, 0, QTableWidgetItem(item["bat_name"]))
            pct = item["avg_ok_pct"]
            ok_item = QTableWidgetItem(f"{pct}%")
            ok_item.setForeground(QColor("#4ADE80" if pct >= 90 else ("#FBBF24" if pct >= 50 else "#F87171")))
            self.strat_hist_table.setItem(row, 1, ok_item)
            self.strat_hist_table.setItem(row, 2, QTableWidgetItem(f"{item['avg_ms']} мс" if item["avg_ms"] > 0 else "—"))
            self.strat_hist_table.setItem(row, 3, QTableWidgetItem(f"{item['best_ms']} мс" if item["best_ms"] > 0 else "—"))
            self.strat_hist_table.setItem(row, 4, QTableWidgetItem(str(item["runs"])))
        self.strat_hist_box.set_empty(len(summary) == 0)

    def _refresh_strategy_history_table(self) -> None:
        self._render_strategy_history(mt.load_strategy_history())

    # ------------------------------------------------------------------ Service Actions
    def _on_hero_orb_clicked(self) -> None:
        state = bk.query_service_state("zapret")
        if state == "NOT_INSTALLED":
            chosen = self.combo_strategy.currentText().strip() or bk.pick_default_strategy(
                bk.list_strategies(self.cfg.zapret_dir)
            )
            box = QMessageBox(self)
            box.setIcon(QMessageBox.Icon.Question)
            box.setWindowTitle("Первая настройка Zapret")
            box.setText(
                "Служба zapret ещё не установлена.\n\n"
                f"Подобрать оптимальную стратегию для вашего провайдера автоматически (~25–35 сек) "
                f"или сразу установить «{chosen or 'выбранную'}»?"
            )
            btn_auto = box.addButton("Подобрать автоматически (рекомендуется)", QMessageBox.ButtonRole.AcceptRole)
            btn_now = box.addButton("Установить сразу", QMessageBox.ButtonRole.ActionRole)
            box.addButton("Отмена", QMessageBox.ButtonRole.RejectRole)
            box.setDefaultButton(btn_auto)
            box.exec()
            clicked = box.clickedButton()
            if clicked == btn_auto:
                self._on_auto_strategy()
            elif clicked == btn_now:
                self._on_install_service()
        else:
            self._on_pause_resume_service()

    def _on_home_tg_toggle(self, checked: bool) -> None:
        if checked:
            if not self.cfg.tg_proxy_exe or not Path(self.cfg.tg_proxy_exe).is_file():
                self.sw_home_tg.blockSignals(True)
                self.sw_home_tg.setChecked(False)
                self.sw_home_tg.blockSignals(False)
                QMessageBox.warning(self, "TG WS Proxy", "Сначала выберите TgWsProxy_windows.exe во вкладке TG WS Proxy.")
                return
            self._on_tg_start()
        else:
            self._on_tg_stop()

    def _ensure_admin_ui(self) -> bool:
        if bk.is_admin():
            return True
        ans = QMessageBox.question(
            self,
            "Требуются права администратора",
            "Управление службами Windows и драйвером WinDivert требует прав администратора.\n\n"
            "Перезапустить Zapret 2.0 Manager от имени администратора сейчас?",
        )
        if ans == QMessageBox.StandardButton.Yes:
            self._on_relaunch_admin()
        return False

    def _on_install_service(self) -> None:
        if not self._ensure_admin_ui():
            return
        bat_name = self.combo_strategy.currentText()
        if not bat_name:
            QMessageBox.warning(self, "Стратегия", "Не найдено ни одного .bat-файла стратегии.")
            return

        copy_first = False
        risky, reason = is_path_risky_for_service(self.cfg.zapret_dir)
        if risky:
            ans = QMessageBox.question(
                self,
                "Безопасный путь для службы Zapret",
                f"Обнаружено, что {reason}:\n{self.cfg.zapret_dir}\n\n"
                "Из-за кириллицы или OneDrive драйвер WinDivert и служба Windows могут работать нестабильно.\n\n"
                f"Скопировать Zapret 2.0.0 в безопасную системную папку\n{SAFE_SYSTEM_ZAPRET_DIR}\n"
                "и установить службу оттуда? (Рекомендуется)",
                QMessageBox.StandardButton.Yes
                | QMessageBox.StandardButton.No
                | QMessageBox.StandardButton.Cancel,
                QMessageBox.StandardButton.Yes,
            )
            if ans == QMessageBox.StandardButton.Cancel:
                return
            copy_first = ans == QMessageBox.StandardButton.Yes

        self.log(f"Установка службы со стратегией {bat_name}...")

        def _task(zdir_src: str) -> tuple[bool, str, str, str]:
            zdir_use = zdir_src
            copy_log = ""
            if copy_first:
                ok_copy, safe_path, copy_msg = bk.copy_zapret_to_safe_dir(zdir_src)
                copy_log = copy_msg
                if not ok_copy:
                    return False, copy_msg, zdir_src, copy_log
                zdir_use = safe_path
            ok_inst, msg_inst = bk.install_service(zdir_use, bat_name)
            return ok_inst, msg_inst, zdir_use, copy_log

        def _done(res: tuple[bool, str, str, str]) -> None:
            ok, msg, final_zdir, copy_log = res
            if copy_log:
                self.log(copy_log)
            if final_zdir != self.cfg.zapret_dir:
                self.cfg.zapret_dir = final_zdir
                save_config(self.cfg)
            self.log(msg)
            if ok:
                self._installed_strategy = bat_name
                self.pending_changes.remove("strategy")
                if self.cfg.network_profiles_enabled and self._current_network:
                    self._record_network_strategy(bat_name)
                self.show_toast("Служба zapret установлена и запущена.", "ok")
                self.refresh_all()
            else:
                QMessageBox.warning(self, "Установка службы", msg)
                self.refresh_status_only()

        self._notify_watchdog_intentional("zapret", True)
        self._suppress_watchdog(20.0)
        self._run_async(
            _task,
            _done,
            self.cfg.zapret_dir,
            busy_btn=self.btn_install,
            busy_text="Установка...",
        )

    def _on_restart_service(self) -> None:
        if not self._ensure_admin_ui():
            return
        self._notify_watchdog_intentional("zapret", True)
        self._suppress_watchdog(20.0)
        self.log("Перезапуск службы zapret...")

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            if ok:
                self.show_toast("Служба zapret перезапущена.", "ok")
            else:
                QMessageBox.warning(self, "Перезапуск", msg)
            self.refresh_status_only()

        self._run_async(
            bk.restart_service,
            _done,
            self.cfg.zapret_dir,
            busy_btn=self.btn_restart,
            busy_text="Перезапуск...",
        )

    def _on_pause_resume_service(self) -> None:
        if not self._ensure_admin_ui():
            return
        state = bk.query_service_state("zapret")
        if state == "NOT_INSTALLED":
            self.show_toast("Служба zapret ещё не установлена.", "warn")
            return
        if state == "STOPPED":
            self._notify_watchdog_intentional("zapret", True)
            self.log("Возобновление службы zapret...")
            fn = bk.resume_service
        else:
            self._notify_watchdog_intentional("zapret", False)
            self.log("Постановка службы zapret на паузу (для VPN)...")
            fn = bk.pause_service

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            if ok:
                self.show_toast(msg, "ok")
            else:
                QMessageBox.warning(self, "Пауза / Возобновление", msg)
            self.refresh_status_only()

        self._run_async(
            fn,
            _done,
            busy_btn=self.btn_pause_resume,
            busy_text="Обработка...",
        )

    def _on_auto_strategy(self) -> None:
        if not self._ensure_admin_ui():
            return
        if not bk.validate_zapret_dir(self.cfg.zapret_dir):
            QMessageBox.warning(self, "Папка Zapret", "Сначала выберите корректную папку Zapret 2.0.0.")
            return
        dlg = AutoStrategyDialog(self.cfg.zapret_dir, self)
        res_code = dlg.exec()
        if dlg._results:
            mt.record_strategy_benchmark(dlg._results)
            self._refresh_strategy_history_table()
        if res_code == QDialog.DialogCode.Accepted:
            if getattr(dlg, "launch_ps1_requested", False):
                self._on_launch_ps1()
                return
            if dlg.selected_strategy:
                self.combo_strategy.setCurrentText(dlg.selected_strategy)
                self._on_install_service()

    def _on_remove_service(self) -> None:
        if not self._ensure_admin_ui():
            return
        ans = QMessageBox.question(
            self,
            "Удалить службы?",
            "Остановить и удалить службу zapret и драйвер WinDivert?",
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        self._notify_watchdog_intentional("zapret", False)
        self.log("Удаление служб zapret и WinDivert...")

        def _done(res: tuple[bool, str]) -> None:
            _, msg = res
            self.log(msg)
            self.refresh_status_only()

        self._run_async(bk.remove_service, _done)

    # ------------------------------------------------------------------ Settings Actions
    def _on_save_youtube_ws(self) -> None:
        mode = self.yt_tiles.value() or "ws-disorder"
        ok, msg = bk.set_youtube_ws(self.cfg.zapret_dir, mode)
        self.log(msg)
        if ok:
            self._saved_yt_mode = mode
            self.pending_changes.remove("youtube_ws")
            self.refresh_status_only()
            self.pill_ytws.set_state(mode, "ok" if mode != "disabled" else "muted")
            self.show_toast(f"YouTube WS: {mode}. Переустановите службу для применения.", "info")

    def _on_save_ipset(self) -> None:
        mode = self.ip_tiles.value() or "none"
        ok, msg = bk.set_ipset_mode(self.cfg.zapret_dir, mode)
        self.log(msg)
        if not ok:
            QMessageBox.warning(self, "IPSet", msg)
        else:
            self._saved_ipset_mode = mode
            self.pending_changes.remove("ipset")
            self.show_toast(f"IPSet переключён в режим {mode}.", "ok")
        self.refresh_all()

    def _on_save_game_filter(self) -> None:
        mode = self.gf_tiles.value() or "disabled"
        tcp_range = self.edit_gf_tcp.text()
        udp_range = self.edit_gf_udp.text()
        ok, msg = bk.set_game_filter(
            self.cfg.zapret_dir,
            mode,
            tcp_range,
            udp_range,
        )
        self.log(msg)
        if not ok:
            QMessageBox.warning(self, "Game Filter", msg)
            return
        self._saved_gf_mode = mode
        self._saved_gf_tcp = tcp_range
        self._saved_gf_udp = udp_range
        self.pending_changes.remove("game_filter")
        self.refresh_status_only()
        self.pill_gf.set_state(mode, "ok" if mode != "disabled" else "muted")
        self.show_toast(f"Game Filter: {mode}. Переустановите службу для применения.", "info")

    # ------------------------------------------------------------------ Pending Changes & Troubleshooter
    def _on_strategy_selection_changed(self, bat_name: str) -> None:
        if self._loading_settings or not bat_name or not self._installed_strategy:
            return
        if bat_name == self._installed_strategy:
            self.pending_changes.remove("strategy")
            return
        old_bat = self._installed_strategy
        zdir = self.cfg.zapret_dir
        self.pending_changes.stage(
            PendingChange(
                key="strategy",
                label="Стратегия",
                old_display=old_bat,
                new_display=bat_name,
                apply_fn=lambda z=zdir, b=bat_name: bk.install_service(z, b),
                rollback_fn=lambda b=old_bat: self._revert_strategy_combo(b),
                needs_zapret_restart=True,
                needs_vpn_restart=False,
            )
        )

    def _revert_strategy_combo(self, old_bat: str) -> None:
        self._loading_settings = True
        try:
            idx = self.combo_strategy.findText(old_bat)
            if idx >= 0:
                self.combo_strategy.setCurrentIndex(idx)
        finally:
            self._loading_settings = False

    def _on_yt_selection_changed(self, mode: str) -> None:
        if self._loading_settings or not mode or not self._saved_yt_mode:
            return
        if mode == self._saved_yt_mode:
            self.pending_changes.remove("youtube_ws")
            return
        old_mode = self._saved_yt_mode
        zdir = self.cfg.zapret_dir
        self.pending_changes.stage(
            PendingChange(
                key="youtube_ws",
                label="YouTube WS",
                old_display=old_mode,
                new_display=mode,
                apply_fn=lambda z=zdir, m=mode: bk.set_youtube_ws(z, m),
                rollback_fn=lambda m=old_mode: self._revert_yt_tiles(m),
                needs_zapret_restart=True,
                needs_vpn_restart=False,
            )
        )

    def _revert_yt_tiles(self, old_mode: str) -> None:
        self._loading_settings = True
        try:
            self.yt_tiles.set_value(old_mode)
        finally:
            self._loading_settings = False

    def _on_ipset_selection_changed(self, mode: str) -> None:
        if self._loading_settings or not mode or not self._saved_ipset_mode:
            return
        if mode == self._saved_ipset_mode:
            self.pending_changes.remove("ipset")
            return
        old_mode = self._saved_ipset_mode
        zdir = self.cfg.zapret_dir
        self.pending_changes.stage(
            PendingChange(
                key="ipset",
                label="IPSet Filter",
                old_display=old_mode,
                new_display=mode,
                apply_fn=lambda z=zdir, m=mode: bk.set_ipset_mode(z, m),
                rollback_fn=lambda m=old_mode: self._revert_ipset_tiles(m),
                needs_zapret_restart=True,
                needs_vpn_restart=False,
            )
        )

    def _revert_ipset_tiles(self, old_mode: str) -> None:
        self._loading_settings = True
        try:
            self.ip_tiles.set_value(old_mode)
        finally:
            self._loading_settings = False

    def _on_gf_selection_changed(self) -> None:
        if self._loading_settings or not self._saved_gf_mode:
            return
        mode = self.gf_tiles.value() or "disabled"
        tcp_r = self.edit_gf_tcp.text().strip() or "1024-65535"
        udp_r = self.edit_gf_udp.text().strip() or "1024-65535"
        old_disp = f"{self._saved_gf_mode} ({self._saved_gf_tcp} / {self._saved_gf_udp})"
        new_disp = f"{mode} ({tcp_r} / {udp_r})"
        if (mode, tcp_r, udp_r) == (self._saved_gf_mode, self._saved_gf_tcp, self._saved_gf_udp):
            self.pending_changes.remove("game_filter")
            return
        old_tuple = (self._saved_gf_mode, self._saved_gf_tcp, self._saved_gf_udp)
        zdir = self.cfg.zapret_dir
        self.pending_changes.stage(
            PendingChange(
                key="game_filter",
                label="Game Filter",
                old_display=old_disp,
                new_display=new_disp,
                apply_fn=lambda z=zdir, m=mode, t=tcp_r, u=udp_r: bk.set_game_filter(z, m, t, u),
                rollback_fn=lambda ot=old_tuple: self._revert_gf_controls(*ot),
                needs_zapret_restart=True,
                needs_vpn_restart=False,
            )
        )

    def _revert_gf_controls(self, old_mode: str, old_tcp: str, old_udp: str) -> None:
        self._loading_settings = True
        try:
            self.gf_tiles.set_value(old_mode)
            self.edit_gf_tcp.setText(old_tcp)
            self.edit_gf_udp.setText(old_udp)
            self._update_game_filter_inputs_state()
        finally:
            self._loading_settings = False

    def _on_apply_pending_changes(self) -> None:
        items = self.pending_changes.items()
        if not items:
            return
        needs_admin = any(it.needs_zapret_restart or it.key == "strategy" for it in items)
        if needs_admin and not self._ensure_admin_ui():
            return

        non_strategy_items = [it for it in items if it.key != "strategy"]
        strategy_item = next((it for it in items if it.key == "strategy"), None)
        zdir = self.cfg.zapret_dir

        def _task() -> tuple[bool, list[str], list[str], bool]:
            all_ok = True
            messages: list[str] = []
            succeeded_keys: list[str] = []
            needs_zapret = False
            needs_vpn = False

            # Apply non-strategy settings first so a single install/restart picks them all up.
            for item in non_strategy_items:
                try:
                    ok, msg = item.apply_fn()
                except Exception as exc:
                    ok, msg = False, f"{item.label}: {exc}"
                if msg:
                    messages.append(msg)
                if ok:
                    succeeded_keys.append(item.key)
                    if item.needs_zapret_restart:
                        needs_zapret = True
                    if item.needs_vpn_restart:
                        needs_vpn = True
                else:
                    all_ok = False

            needs_binpath_rebuild = (strategy_item is not None) or any(
                k in ("youtube_ws", "game_filter") for k in succeeded_keys
            )

            if all_ok and needs_binpath_rebuild:
                target_bat = strategy_item.new_display if strategy_item is not None else ""
                if not target_bat:
                    active_stem = bk.get_status(zdir).active_strategy
                    if active_stem:
                        target_bat = f"{active_stem}.bat"
                if target_bat:
                    ok_s, msg_s = bk.install_service(zdir, target_bat)
                    if msg_s:
                        messages.append(msg_s)
                    if ok_s:
                        if strategy_item is not None:
                            succeeded_keys.append(strategy_item.key)
                    else:
                        all_ok = False
                elif strategy_item is not None:
                    messages.append("Не удалось определить стратегию для установки службы.")
                    all_ok = False
            elif all_ok and needs_zapret:
                ok_r, msg_r = bk.restart_service(zdir)
                if msg_r:
                    messages.append(msg_r)
                if not ok_r:
                    all_ok = False

            return all_ok, messages, succeeded_keys, needs_vpn

        def _done(res: tuple[bool, list[str], list[str], bool]) -> None:
            all_ok, messages, succeeded_keys, needs_vpn = res
            for k in succeeded_keys:
                self.pending_changes.remove(k)
            if (
                all_ok
                and strategy_item is not None
                and strategy_item.key in succeeded_keys
                and self.cfg.network_profiles_enabled
                and self._current_network
            ):
                self._record_network_strategy(strategy_item.new_display)
            for m in messages:
                if m:
                    self.log(m)
            if needs_vpn and hasattr(self, "vpn_page"):
                msg_v = "Переподключите VPN для применения новых правил."
                self.log(msg_v)
                self.show_toast(msg_v, "info", 4500)
            if all_ok:
                self.show_toast("Все ожидающие изменения применены.", "ok", 4000)
            else:
                detail = "\n".join(m for m in messages if m) or "Не все изменения удалось применить."
                QMessageBox.warning(self, "Ожидающие изменения", detail)
            self.refresh_all()

        self._suppress_watchdog(25.0)
        self._run_async(_task, _done, busy_text="Применение изменений...")

    def _on_open_site_troubleshooter(self) -> None:
        vpn_running = False
        vpn_direct: tuple[str, ...] = ()
        vpn_force: tuple[str, ...] = ()
        if hasattr(self, "vpn_page"):
            vpn_running = self.vpn_page.is_running()
            vpn_direct = self.vpn_page.get_direct_domains()
            vpn_force = self.vpn_page.get_force_domains()

        dlg = SiteTroubleshooterDialog(
            zdir=self.cfg.zapret_dir,
            vpn_running=vpn_running,
            vpn_direct_domains=vpn_direct,
            vpn_force_domains=vpn_force,
            on_add_general=self._doctor_add_general,
            on_remove_exclude=self._doctor_remove_exclude,
            on_route_vpn=self._doctor_route_vpn,
            on_enable_doh=lambda _d: self._on_enable_doh(),
            on_auto_strategy=lambda _d: self._on_auto_strategy(),
            parent=self,
        )
        dlg.exec()

    def _doctor_add_general(self, domain: str) -> None:
        clean = (domain or "").strip().lower()
        if not clean:
            return
        raw = bk.read_list_file(self.cfg.zapret_dir, "list-general-user.txt")
        lines = [ln.strip() for ln in raw.splitlines()]
        existing = {ln.lower().lstrip("^") for ln in lines if ln and not ln.startswith("#")}
        if clean in existing:
            self.show_toast(f"{clean} уже в list-general-user.txt.", "info")
            return
        updated_lines = [ln for ln in lines if ln != "domain.example.abc"]
        updated_lines.append(clean)
        ok, msg = bk.write_list_file(self.cfg.zapret_dir, "list-general-user.txt", "\n".join(updated_lines))
        self.log(msg)
        if not ok:
            QMessageBox.warning(self, "list-general-user.txt", msg)
            return
        if "list-general-user.txt" in self.list_editors:
            self._loading_lists = True
            try:
                self.list_editors["list-general-user.txt"].setPlainText(
                    bk.read_list_file(self.cfg.zapret_dir, "list-general-user.txt")
                )
                self._set_list_dirty("list-general-user.txt", False)
            finally:
                self._loading_lists = False
        self.pending_changes.stage(
            PendingChange(
                key="list_general",
                label="list-general-user.txt",
                old_display="без домена",
                new_display=f"+ {clean}",
                apply_fn=lambda d=clean: (True, f"Домен {d} записан в list-general-user.txt."),
                needs_zapret_restart=True,
                needs_vpn_restart=False,
            )
        )
        self.show_toast(f"Добавлен {clean} в list-general-user.txt (примените перезапуск).", "ok")

    def _doctor_remove_exclude(self, domain: str) -> None:
        clean = (domain or "").strip().lower()
        if not clean:
            return
        raw = bk.read_list_file(self.cfg.zapret_dir, "list-exclude-user.txt")
        lines = raw.splitlines()
        new_lines = [
            ln
            for ln in lines
            if ln.strip().lower().lstrip("^") != clean
            and ln.strip().lower().lstrip("^") != f"*.{clean}"
        ]
        if len(new_lines) == len(lines):
            self.show_toast(f"{clean} не найден в list-exclude-user.txt.", "info")
            return
        ok, msg = bk.write_list_file(self.cfg.zapret_dir, "list-exclude-user.txt", "\n".join(new_lines))
        self.log(msg)
        if not ok:
            QMessageBox.warning(self, "list-exclude-user.txt", msg)
            return
        if "list-exclude-user.txt" in self.list_editors:
            self._loading_lists = True
            try:
                self.list_editors["list-exclude-user.txt"].setPlainText(
                    bk.read_list_file(self.cfg.zapret_dir, "list-exclude-user.txt")
                )
                self._set_list_dirty("list-exclude-user.txt", False)
            finally:
                self._loading_lists = False
        self.pending_changes.stage(
            PendingChange(
                key="list_exclude",
                label="list-exclude-user.txt",
                old_display=clean,
                new_display="удалён",
                apply_fn=lambda d=clean: (True, f"Домен {d} удалён из list-exclude-user.txt."),
                needs_zapret_restart=True,
                needs_vpn_restart=False,
            )
        )
        self.show_toast(f"{clean} удалён из list-exclude-user.txt.", "ok")

    def _doctor_route_vpn(self, domain: str) -> None:
        if not hasattr(self, "vpn_page"):
            self.show_toast("Вкладка VPN недоступна.", "warn")
            return
        ok, msg = self.vpn_page.add_force_domain(domain)
        self.log(msg)
        self.show_toast(msg, "ok" if ok else "warn", 4000)

    def _on_replace_fake(self, kind: str) -> None:
        stem = (
            self.combo_fake_discord.currentText()
            if kind == "discord"
            else self.combo_fake_game.currentText()
        )
        if not stem:
            return
        ok, msg = bk.replace_active_fake(self.cfg.zapret_dir, kind, stem)
        self.log(msg)
        if ok:
            self.show_toast(f"Фейк обновлён ({stem}). Перезапустите службу.", "ok")
        else:
            QMessageBox.warning(self, "Ошибка", msg)

    def _on_toggle_auto_updates(self, checked: bool) -> None:
        self.cfg.auto_check_updates = checked
        save_config(self.cfg)
        _, msg = bk.set_check_updates(self.cfg.zapret_dir, checked)
        self.log(msg)
        self.show_toast("Настройка автопроверки обновлений сохранена.", "info")

    # ------------------------------------------------------------------ Lists Actions
    def _quick_add_list_line(self, filename: str, input_box: QLineEdit) -> None:
        val = input_box.text().strip()
        if not val:
            return
        ed = self.list_editors[filename]
        lines = [l.strip() for l in ed.toPlainText().splitlines()]
        if val in lines:
            self.show_toast(f"Запись «{val}» уже есть в {filename}.", "warn")
            return
        txt = ed.toPlainText().rstrip("\n")
        ed.setPlainText((txt + "\n" + val if txt else val) + "\n")
        input_box.clear()
        self.show_toast(f"Добавлено «{val}» (не забудьте сохранить файл).", "info", 2600)

    def _on_save_list(self, filename: str, and_restart: bool) -> None:
        ed = self.list_editors[filename]
        ok, msg = bk.write_list_file(self.cfg.zapret_dir, filename, ed.toPlainText())
        self.log(msg)
        if not ok:
            QMessageBox.warning(self, "Сохранение списка", msg)
            return
        self._loading_lists = True
        try:
            ed.setPlainText(bk.read_list_file(self.cfg.zapret_dir, filename))
            self._set_list_dirty(filename, False)
        finally:
            self._loading_lists = False
        if hasattr(self, "_lan_proxy"):
            self._lan_proxy.update_config(zdir=self.cfg.zapret_dir)
        if and_restart:
            self._on_restart_service()
        else:
            self.show_toast(f"Файл {filename} сохранён.", "ok")

    def _on_scan_browsers(self) -> None:
        self.log("Сканирование истории браузеров...")

        def _done(res: tuple[list[tuple[str, int]], list[tuple[str, int]], list[str]]) -> None:
            ru_items, other_items, browsers = res
            self.log(
                f"Анализ браузеров завершён ({', '.join(browsers)}): "
                f"RU={len(ru_items)}, прочие={len(other_items)}."
            )
            dlg = BrowserScanDialog(ru_items, other_items, browsers, self)
            if dlg.exec() == QDialog.DialogCode.Accepted:
                target_file = (
                    "list-exclude-user.txt"
                    if dlg.target_mode == "exclude"
                    else "list-general-user.txt"
                )
                ed = self.list_editors[target_file]
                existing = set(l.strip().lower() for l in ed.toPlainText().splitlines() if l.strip())
                added = [d for d in dlg.selected_domains if d.lower() not in existing]
                if added:
                    cur = ed.toPlainText().rstrip("\n")
                    self._loading_lists = True
                    try:
                        ed.setPlainText(cur + "\n" + "\n".join(added) + "\n")
                        bk.write_list_file(self.cfg.zapret_dir, target_file, ed.toPlainText())
                        self._set_list_dirty(target_file, False)
                    finally:
                        self._loading_lists = False
                    self.log(f"В {target_file} добавлено доменов: {len(added)} ({', '.join(added)}).")
                    self.show_toast(
                        f"Добавлено {len(added)} доменов в {target_file}. Перезапустите службу для применения.",
                        "ok",
                        4200,
                    )

        self._run_async(
            bk.scan_browser_domains,
            _done,
            self.cfg.zapret_dir,
            busy_btn=self.btn_scan_browsers,
            busy_text="Сканирование...",
        )

    # ------------------------------------------------------------------ Diagnostics & Tests
    def _on_run_diagnostics(self) -> None:
        self.log("Запуск диагностики ПК и служб...")

        def _done(items: list[bk.DiagnosticItem]) -> None:
            self._last_diag_items = items
            self.diag_table.setRowCount(len(items))
            conflicts: list[str] = []
            has_acl_fix = False
            for row, it in enumerate(items):
                self.diag_table.setItem(row, 0, QTableWidgetItem(it.title))
                st_lbl = {"ok": "OK", "warn": "Внимание", "error": "Проблема"}.get(it.status, it.status)
                st_item = QTableWidgetItem(st_lbl)
                color = {"ok": "#4ADE80", "warn": "#FBBF24", "error": "#F87171"}.get(it.status, "#E6EAF2")
                st_item.setForeground(QColor(color))
                self.diag_table.setItem(row, 1, st_item)
                self.diag_table.setItem(row, 2, QTableWidgetItem(it.detail))
                if it.fix_action == "remove_conflicts":
                    conflicts = it.fix_data
                elif it.fix_action == "harden_acl":
                    has_acl_fix = True

            self.diag_box.set_empty(len(items) == 0)
            self._found_conflicts = conflicts
            if conflicts:
                self.btn_fix_conflicts.setText(f"Удалить конфликты: {', '.join(conflicts)}")
                self.btn_fix_conflicts.show()
            else:
                self.btn_fix_conflicts.hide()
            if has_acl_fix:
                self.btn_fix_acl.show()
            else:
                self.btn_fix_acl.hide()
            self.log("Диагностика завершена.")

        self._run_async(
            bk.run_diagnostics,
            _done,
            self.cfg.zapret_dir,
            busy_btn=self.btn_diag,
            busy_text="Проверка...",
        )

    def _on_run_vpn_leak_test(self) -> None:
        self.log("Запуск теста утечек VPN (IP / DNS / IPv6)...")

        def _task() -> Any:
            from . import leak_test

            return leak_test.run_vpn_leak_test()

        def _done(res: Any) -> None:
            summary = str(getattr(res, "summary", "") or "").strip()
            details_raw = getattr(res, "details", None) or []
            details = [str(line) for line in details_raw if str(line).strip()]
            error = str(getattr(res, "error", "") or "").strip()
            ok = bool(getattr(res, "ok", False))
            ipv6_leaked = bool(getattr(res, "ipv6_leaked", False))
            dns_leaked = getattr(res, "dns_leaked", None)

            if error and not summary:
                summary = f"Ошибка теста утечек VPN: {error}"

            rows: list[tuple[str, str, str]] = []
            if summary:
                if not ok or error:
                    status_key = "error"
                elif ipv6_leaked or dns_leaked is True:
                    status_key = "warn"
                else:
                    status_key = "ok"
                rows.append(("Тест утечек VPN", status_key, summary))
            for idx, line in enumerate(details, start=1):
                line_low = line.lower()
                line_status = "warn" if ("утечк" in line_low or "leak" in line_low) else "ok"
                rows.append((f"VPN Leak #{idx}", line_status, line))

            if rows:
                start_row = self.diag_table.rowCount()
                self.diag_table.setRowCount(start_row + len(rows))
                for offset, (title, status_key, detail) in enumerate(rows):
                    r = start_row + offset
                    self.diag_table.setItem(r, 0, QTableWidgetItem(title))
                    st_lbl = {"ok": "OK", "warn": "Внимание", "error": "Проблема"}.get(status_key, status_key)
                    st_item = QTableWidgetItem(st_lbl)
                    color = {"ok": "#4ADE80", "warn": "#FBBF24", "error": "#F87171"}.get(status_key, "#E6EAF2")
                    st_item.setForeground(QColor(color))
                    self.diag_table.setItem(r, 1, st_item)
                    self.diag_table.setItem(r, 2, QTableWidgetItem(detail))
                self.diag_box.set_empty(False)

            if summary:
                self.log(f"[VPN Leak Test] {summary}")
            for line in details:
                self.log(f"[VPN Leak Test] {line}")

            toast_kind = "error" if (not ok or error) else ("warn" if (ipv6_leaked or dns_leaked is True) else "ok")
            toast_msg = summary or (details[0] if details else "Тест утечек VPN завершён.")
            self.show_toast(toast_msg, toast_kind, 5000)

        self._run_async(
            _task,
            _done,
            busy_btn=self.btn_vpn_leak_test,
            busy_text="Проверка утечек...",
        )

    def _on_fix_timestamps(self) -> None:
        if not self._ensure_admin_ui():
            return

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            self.show_toast(msg, "ok" if ok else "warn")
            self._on_run_diagnostics()

        self._run_async(
            bk.enable_tcp_timestamps,
            _done,
            busy_btn=self.btn_fix_ts,
            busy_text="Применение...",
        )

    def _on_fix_conflicts(self) -> None:
        if not self._ensure_admin_ui():
            return
        names = getattr(self, "_found_conflicts", [])
        if not names:
            return

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            self.show_toast(msg, "ok" if ok else "warn")
            self._on_run_diagnostics()

        self._run_async(
            bk.remove_conflicting_services,
            _done,
            names,
            busy_btn=self.btn_fix_conflicts,
            busy_text="Удаление...",
        )

    def _on_fix_acl(self) -> None:
        if not self._ensure_admin_ui():
            return

        def _task(zdir: str) -> tuple[bool, str]:
            _, img_path = bk.get_service_registry_info()
            svc_dir = bk._extract_service_zapret_dir(img_path)
            target_dir = svc_dir if (svc_dir and bk._is_system_service_dir(svc_dir)) else zdir
            return bk.harden_service_directory_acl(target_dir, whole_dir=True)

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            self.show_toast(msg, "ok" if ok else "warn")
            self._on_run_diagnostics()

        self._run_async(
            _task,
            _done,
            self.cfg.zapret_dir,
            busy_btn=self.btn_fix_acl,
            busy_text="Защита ACL...",
        )

    def _on_clear_discord(self) -> None:
        ans = QMessageBox.question(
            self,
            "Очистить кэш Discord?",
            "Клиент Discord будет закрыт, а папки Cache / Code Cache / GPUCache очищены. Продолжить?",
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            self.show_toast(msg, "ok" if ok else "warn")

        self._run_async(bk.clear_discord_cache, _done)

    def _on_quick_test(self) -> None:
        self.log("Выполняется быстрый тест доступности сайтов...")

        def _done(results: list[bk.ConnectivityResult]) -> None:
            self._last_test_results = results
            self.test_table.setRowCount(len(results))
            ok_cnt = 0
            for row, r in enumerate(results):
                self.test_table.setItem(row, 0, QTableWidgetItem(f"{r.name} ({r.url})"))
                self.test_table.setItem(row, 1, QTableWidgetItem(r.http_code))
                self.test_table.setItem(row, 2, QTableWidgetItem(f"{r.time_sec:.2f} с"))
                res_item = QTableWidgetItem(r.detail)
                res_item.setForeground(QColor("#4ADE80" if r.ok else "#F87171"))
                self.test_table.setItem(row, 3, res_item)
                if r.ok:
                    ok_cnt += 1
            self.test_box.set_empty(len(results) == 0)
            summary = f"Тест связи завершён: доступно {ok_cnt} из {len(results)} ресурсов."
            self.log(summary)
            self.show_toast(summary, "ok" if ok_cnt == len(results) else "warn")

        self._run_async(
            bk.run_quick_connectivity_test,
            _done,
            self.cfg.zapret_dir,
            busy_btn=self.btn_qtest,
            busy_text="Тестируем...",
        )

    def _on_launch_ps1(self) -> None:
        if not self._ensure_admin_ui():
            return
        st = bk.get_status(self.cfg.zapret_dir)
        installed = st.zapret_service_state != "NOT_INSTALLED"
        prev_bat = f"{st.active_strategy}.bat" if (installed and st.active_strategy) else ""
        if installed:
            cur_note = f" (текущая стратегия: «{st.active_strategy}»)" if st.active_strategy else ""
            prompt = (
                "Для запуска полного теста стратегий (test zapret.ps1) требуется временно удалить "
                "установленную службу zapret.\n\n"
                "ZapretManager выполнит всё автоматически:\n"
                f"1. Временно удалит службу zapret{cur_note}, не выгружая драйвер WinDivert.\n"
                "2. Откроет окно полного теста PowerShell и дождётся его завершения.\n"
                "3. Автоматически установит лучшую найденную стратегию "
                "(или вернёт прежнюю, если тест отменить или закрыть раньше времени).\n\n"
                "Продолжить?"
            )
        else:
            prompt = (
                "Откроется окно полного теста стратегий PowerShell (test zapret.ps1).\n\n"
                "После его завершения ZapretManager автоматически установит "
                "лучшую найденную стратегию.\n\n"
                "Продолжить?"
            )

        ans = QMessageBox.question(
            self,
            "Полный тест стратегий (PowerShell)",
            prompt,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self.log("Подготовка полного теста PowerShell (временное удаление службы zapret)...")

        def _done(res: tuple[bool, Optional[str], str]) -> None:
            ok, installed_bat, msg = res
            self.log(msg)
            self.show_toast(msg, "ok" if ok else "warn", 5000)
            if not ok:
                QMessageBox.warning(self, "PowerShell тест", msg)
            if installed_bat:
                self.pending_changes.remove("strategy")
            self.refresh_all()

        self._run_async(
            bk.run_ps1_tests_and_reinstall,
            _done,
            self.cfg.zapret_dir,
            prev_bat,
            True,
            busy_btn=self.btn_auto_strategy,
            busy_text="Тест в PowerShell...",
        )

    def _apply_app_release_info(self, rel: bk.AppReleaseInfo, silent: bool) -> None:
        if rel.error:
            if not silent:
                self.lbl_upd_result.setText(rel.error)
                self.log(rel.error)
            return

        if rel.update_available:
            self._pending_app_release = rel
            msg = (
                f"Доступна новая версия ZapretManager: v{rel.remote_version} "
                f"(сейчас v{rel.local_version}). Ваши списки и настройки сохранятся."
            )
            self.lbl_app_banner_update.setText(msg)
            self.banner_app_update.show()
            self.btn_update_app.setText(f"Обновить ZapretManager до v{rel.remote_version}")
            self.btn_update_app.show()
            self.lbl_upd_result.setText(msg)
            self.log(f"Найдена новая версия ZapretManager: v{rel.remote_version} (текущая v{rel.local_version}).")
            if silent and not self.isVisible() and hasattr(self, "tray"):
                self.tray.showMessage(
                    "Доступно обновление ZapretManager",
                    f"Вышла версия v{rel.remote_version}. Откройте окно для обновления в 1 клик.",
                    QSystemTrayIcon.MessageIcon.Information,
                    4000,
                )
        else:
            self._pending_app_release = None
            self.banner_app_update.hide()
            self.btn_update_app.hide()
            if not silent:
                msg = f"Установлена актуальная версия ZapretManager: v{rel.local_version}"
                self.lbl_upd_result.setText(msg)
                self.log(msg)
                self.show_toast(msg, "ok")
        self._refresh_nav_icons()

    def _auto_check_app_updates_silent(self) -> None:
        if not should_run_update_check(self.cfg.last_app_update_check):
            return
        self.cfg.last_app_update_check = time.time()
        save_config(self.cfg)
        self._run_async(
            bk.get_latest_app_release,
            lambda rel: self._apply_app_release_info(rel, silent=True),
            show_busy=False,
        )

    def _on_check_all_updates(self) -> None:
        self.lbl_upd_result.setText("Проверка обновлений ZapretManager, Zapret 2.0 и TG WS Proxy...")
        self.log("Запущена единая проверка обновлений на GitHub...")
        self._on_check_app_github()
        self._on_check_github()
        self._on_tg_check_updates()

    def _on_check_app_github(self) -> None:
        self.lbl_upd_result.setText("Проверка последней версии ZapretManager на GitHub...")
        self._run_async(
            bk.get_latest_app_release,
            lambda rel: self._apply_app_release_info(rel, silent=False),
            busy_btn=self.btn_chk_all_upd,
            busy_text="Проверка...",
        )

    def _on_open_app_release_page(self) -> None:
        if self._pending_app_release and self._pending_app_release.release_url:
            webbrowser.open(self._pending_app_release.release_url)

    def _on_apply_app_update(self) -> None:
        rel = self._pending_app_release
        if rel is None or not rel.update_available:
            return
        notes_part = f"\n\nЧто нового:\n{rel.release_notes}" if rel.release_notes else ""
        ans = QMessageBox.question(
            self,
            f"Обновление ZapretManager до v{rel.remote_version}",
            f"Будет скачан свежий релиз ZapretManager v{rel.remote_version} с GitHub.\n"
            "• Ваши настройки (app_config.json), списки и служба zapret сохранятся.\n"
            "• После загрузки программа сама закроется на 1–2 секунды и откроется обновлённой."
            f"{notes_part}\n\n"
            "Обновить сейчас?",
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self.lbl_upd_result.setText(f"Скачивание ZapretManager v{rel.remote_version}...")
        self.log(f"Запуск автообновления ZapretManager до v{rel.remote_version}...")

        def _done(res: tuple[bool, bool, str]) -> None:
            ok, should_quit, msg = res
            self.lbl_upd_result.setText(msg)
            self.log(msg)
            if ok and should_quit:
                self.show_toast(msg, "ok", 5000)
                QTimer.singleShot(450, self._quit_app)
            elif not ok:
                QMessageBox.information(self, "Обновление ZapretManager", msg)

        self._run_async(
            bk.download_and_launch_app_update,
            _done,
            rel,
            busy_btn=self.btn_app_banner_update_now,
            busy_btns=[self.btn_update_app],
            busy_text="Скачивание...",
        )

    def _apply_release_info(self, rel: bk.ReleaseInfo, silent: bool) -> None:
        if rel.error:
            if not silent:
                self.lbl_upd_result.setText(rel.error)
                self.log(rel.error)
            return

        if rel.update_available:
            self._pending_release = rel
            msg = (
                f"Доступно обновление Zapret: v{rel.remote_version} "
                f"(у вас v{rel.local_version}). Ваши списки и настройки сохранятся."
            )
            self.lbl_banner_update.setText(msg)
            self.banner_update.show()
            self.btn_update_zapret.setText(f"Обновить Zapret до {rel.remote_version}")
            self.btn_update_zapret.show()
            self.lbl_upd_result.setText(msg)
            self.log(f"Найдена новая версия Zapret на GitHub: {rel.remote_version} (текущая {rel.local_version}).")
            if silent and not self.isVisible() and hasattr(self, "tray"):
                self.tray.showMessage(
                    "Доступно обновление Zapret",
                    f"Вышла версия {rel.remote_version}. Откройте окно для обновления в 1 клик.",
                    QSystemTrayIcon.MessageIcon.Information,
                    4000,
                )
        else:
            self._pending_release = None
            self.banner_update.hide()
            self.btn_update_zapret.hide()
            if not silent:
                msg = f"Установлена актуальная версия: {rel.local_version}"
                self.lbl_upd_result.setText(msg)
                self.log(msg)
                self.show_toast(msg, "ok")
        self._refresh_nav_icons()

    def _auto_check_updates_silent(self) -> None:
        if not bk.validate_zapret_dir(self.cfg.zapret_dir):
            return
        if not should_run_update_check(self.cfg.last_zapret_update_check):
            return
        self.cfg.last_zapret_update_check = time.time()
        save_config(self.cfg)
        self._run_async(
            bk.get_latest_release_info,
            lambda rel: self._apply_release_info(rel, silent=True),
            self.cfg.zapret_dir,
            show_busy=False,
        )

    def _on_open_release_page(self) -> None:
        if self._pending_release and self._pending_release.release_url:
            webbrowser.open(self._pending_release.release_url)

    def _on_check_github(self) -> None:
        self.lbl_upd_result.setText("Проверка последней версии на GitHub...")
        self._run_async(
            bk.get_latest_release_info,
            lambda rel: self._apply_release_info(rel, silent=False),
            self.cfg.zapret_dir,
            show_busy=False,
        )

    def _on_apply_zapret_update(self) -> None:
        rel = self._pending_release
        if rel is None or not rel.update_available:
            return
        if bk.query_service_state("zapret") != "NOT_INSTALLED" and not self._ensure_admin_ui():
            return

        ans = QMessageBox.question(
            self,
            f"Обновление Zapret до {rel.remote_version}",
            f"Будет скачан официальный релиз Flowseal zapret-discord-youtube {rel.remote_version}.\n\n"
            "• Ваши списки (list-exclude-user.txt, list-general-user.txt, ipset-exclude-user.txt) сохранятся.\n"
            "• Настройки YouTube WS, Game Filter, IPSet и активная стратегия сохранятся.\n"
            "• При активной службе zapret она будет автоматически остановлена и переустановлена.\n\n"
            "Начать обновление сейчас?",
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self.lbl_upd_result.setText(f"Скачивание и установка Zapret {rel.remote_version}...")
        self.log(f"Запуск автообновления Zapret до {rel.remote_version}...")

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.lbl_upd_result.setText(msg)
            self.log(msg)
            if ok:
                self._pending_release = None
                self.banner_update.hide()
                self.btn_update_zapret.hide()
                self._refresh_nav_icons()
                self.refresh_all()
                self.show_toast(msg, "ok", 4500)
            else:
                QMessageBox.warning(self, "Ошибка обновления", msg)

        self._run_async(
            bk.download_and_update_zapret,
            _done,
            self.cfg.zapret_dir,
            rel,
            busy_btn=self.btn_banner_update_now,
            busy_btns=[self.btn_update_zapret],
            busy_text="Обновление...",
        )

    # ------------------------------------------------------------------ TG WS Proxy Actions
    def _on_tg_pick_exe(self) -> None:
        start_dir = (
            str(Path(self.cfg.tg_proxy_exe).parent)
            if (self.cfg.tg_proxy_exe and Path(self.cfg.tg_proxy_exe).exists())
            else str(Path.home() / "Downloads")
        )
        chosen, _ = QFileDialog.getOpenFileName(
            self,
            "Выберите TgWsProxy_windows.exe",
            start_dir,
            "Executable (*.exe)",
        )
        if not chosen:
            return
        self.cfg.tg_proxy_exe = chosen
        save_config(self.cfg)
        self.log(f"Выбран файл TG WS Proxy: {chosen}")
        self.show_toast("Файл TG WS Proxy обновлён.", "ok")
        self._refresh_tg_status_only()

    def _on_tg_start(self) -> None:
        if not self.cfg.tg_proxy_exe or not Path(self.cfg.tg_proxy_exe).is_file():
            QMessageBox.warning(self, "TG WS Proxy", "Сначала выберите TgWsProxy_windows.exe.")
            return
        self._notify_watchdog_intentional("tg", True)
        self.log("Запуск TG WS Proxy...")

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            if ok:
                self.show_toast(msg, "ok")
            else:
                QMessageBox.warning(self, "TG WS Proxy", msg)
            self._refresh_tg_tab()

        self._run_async(
            tg.start_tg_proxy,
            _done,
            self.cfg.tg_proxy_exe,
            busy_btn=self.btn_tg_start,
            busy_text="Запуск...",
        )

    def _on_tg_restart(self) -> None:
        if not self.cfg.tg_proxy_exe or not Path(self.cfg.tg_proxy_exe).is_file():
            QMessageBox.warning(self, "TG WS Proxy", "Сначала выберите TgWsProxy_windows.exe.")
            return
        self._notify_watchdog_intentional("tg", True)
        self._suppress_watchdog(15.0)
        self.log("Перезапуск TG WS Proxy...")

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            if ok:
                self.show_toast(msg, "ok")
            else:
                QMessageBox.warning(self, "TG WS Proxy", msg)
            self._refresh_tg_tab()

        self._run_async(
            tg.restart_tg_proxy,
            _done,
            self.cfg.tg_proxy_exe,
            busy_btn=self.btn_tg_restart,
            busy_text="Перезапуск...",
        )

    def _on_tg_stop(self) -> None:
        self._notify_watchdog_intentional("tg", False)
        self.log("Остановка TG WS Proxy...")

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            if ok:
                self.show_toast(msg, "info")
            else:
                QMessageBox.warning(self, "TG WS Proxy", msg)
            self._refresh_tg_tab()

        self._run_async(
            tg.stop_tg_proxy,
            _done,
            busy_btn=self.btn_tg_stop,
            busy_text="Остановка...",
        )

    def _collect_tg_form(self) -> dict[str, Any]:
        user_domains = [x.strip() for x in self.edit_tg_cf_user.text().split(",") if x.strip()]
        worker_domains = [x.strip() for x in self.edit_tg_cf_worker.text().split(",") if x.strip()]
        return {
            "host": self.edit_tg_host.text().strip(),
            "port": self.edit_tg_port.text().strip(),
            "secret": self.edit_tg_secret.text().strip(),
            "buf_kb": self.edit_tg_buf.text().strip(),
            "pool_size": self.edit_tg_pool.text().strip(),
            "autostart": self.chk_tg_autostart.isChecked(),
            "cfproxy": self.chk_tg_cfproxy.isChecked(),
            "h2": self.chk_tg_h2.isChecked(),
            "verbose": self.chk_tg_verbose.isChecked(),
            "check_updates": self.chk_tg_updates.isChecked(),
            "dc_ip": self.edit_tg_dc.toPlainText().splitlines(),
            "cfproxy_user_domain_enabled": self.chk_tg_cf_user.isChecked(),
            "cfproxy_user_domain": user_domains,
            "cfproxy_worker_enabled": self.chk_tg_cf_worker.isChecked(),
            "cfproxy_worker_domain": worker_domains,
        }

    def _on_tg_save_config(self, and_restart: bool) -> None:
        form = self._collect_tg_form()
        host_val = str(form.get("host", "")).strip()
        lan_expected = self.chk_tg_lan.isChecked() and host_val in ("0.0.0.0", "::", "::0")
        if tg.is_non_loopback_host(host_val) and not lan_expected:
            ans = QMessageBox.warning(
                self,
                "Внешний адрес TG WS Proxy",
                f"Вы указали внешний адрес прокси ({host_val}).\n"
                "Прокси станет доступен из локальной сети — рекомендуется 127.0.0.1.\n\n"
                "Всё равно сохранить?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
        ok, msg = tg.save_tg_config(form)
        self.log(msg)
        if not ok:
            QMessageBox.warning(self, "Настройки TG WS Proxy", msg)
            return
        if self.chk_tg_lan.isChecked() or host_val in ("0.0.0.0", "::", "::0"):
            try:
                ok_fw, msg_fw = tg_lan.ensure_tg_firewall_rule(int(form["port"]))
                self.log(msg_fw)
                if not ok_fw:
                    self.show_toast(msg_fw, "warn", 5000)
            except (TypeError, ValueError):
                pass
        ok_as, msg_as = tg.set_tg_autostart(self.chk_tg_autostart.isChecked(), self.cfg.tg_proxy_exe)
        if not ok_as:
            self.log(msg_as)
        if and_restart:
            self._on_tg_restart()
        else:
            self._refresh_tg_status_only()
            self.show_toast("Настройки TG WS Proxy сохранены.", "ok")

    def _on_tg_open_link(self) -> None:
        tcfg = tg.load_tg_config()
        ok, msg = tg.open_in_telegram(tcfg)
        self.log(msg)
        if not ok:
            QMessageBox.warning(self, "Подключение Telegram", msg)

    def _on_tg_copy_link(self) -> None:
        tcfg = tg.load_tg_config()
        url = tg.build_tg_proxy_url(tcfg)
        QApplication.clipboard().setText(url)
        self.log("Ссылка tg://proxy скопирована в буфер обмена (secret скрыт).")
        self.show_toast("Ссылка tg://proxy скопирована в буфер обмена.", "ok")

    def _on_tg_lan_toggled(self, enabled: bool) -> None:
        if self._loading_tg_form:
            return
        form = self._collect_tg_form()
        target_host = "0.0.0.0" if enabled else "127.0.0.1"
        self.edit_tg_host.setText(target_host)
        form["host"] = target_host
        tg_exe = self.cfg.tg_proxy_exe

        def _task() -> tuple[bool, str]:
            if enabled:
                return tg.enable_lan_mode(form, exe_path=tg_exe, restart_if_running=True)
            return tg.disable_lan_mode(form, exe_path=tg_exe, restart_if_running=True)

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            self.show_toast(msg, "ok" if ok else "warn", 5000)
            self._refresh_tg_tab()

        self._run_async(_task, _done, busy_text="Применение LAN...")

    def _on_tg_open_qr_dialog(self) -> None:
        tcfg = tg.load_tg_config()

        def _enable_lan_from_dialog(
            cfg_dict: dict[str, Any],
        ) -> tuple[bool, str, Optional[dict[str, Any]]]:
            ok, msg = tg.enable_lan_mode(
                cfg_dict,
                exe_path=self.cfg.tg_proxy_exe,
                restart_if_running=True,
                start_if_stopped=True,
            )
            self.log(msg)
            self.show_toast(msg, "ok" if ok else "warn", 5000)
            self._refresh_tg_tab()
            return ok, msg, tg.load_tg_config()

        dlg = tg_lan.TgLanQrDialog(
            tcfg,
            exe_path=self.cfg.tg_proxy_exe,
            on_open_firewall=tg_lan.ensure_tg_firewall_rule,
            on_enable_lan=_enable_lan_from_dialog,
            parent=self,
        )
        if self.cfg.language != "ru":
            translate_widgets(dlg, self.cfg.language)
        dlg.exec()

    def _on_tg_open_logfile(self) -> None:
        if not tg.TG_LOG_FILE.is_file():
            self.show_toast("Файл proxy.log ещё не создан.", "info")
            return
        import os

        os.startfile(str(tg.TG_LOG_FILE))

    def _apply_tg_release_info(self, rel: tg.TgReleaseInfo, silent: bool) -> None:
        if rel.error:
            if not silent:
                self.log(rel.error)
                QMessageBox.warning(self, "Обновление TG WS Proxy", rel.error)
            return
        if rel.update_available:
            self._pending_tg_release = rel
            msg = (
                f"Доступно обновление TG WS Proxy: v{rel.remote_version} "
                f"(у вас v{rel.local_version}). Настройки сохранятся."
            )
            self.lbl_tg_banner_update.setText(msg)
            self.banner_tg_update.show()
            self.btn_update_tg.setText(f"Обновить TG Proxy до v{rel.remote_version}")
            self.btn_update_tg.show()
            self.log(f"Найдена новая версия TG WS Proxy: v{rel.remote_version}.")
        else:
            self._pending_tg_release = None
            self.banner_tg_update.hide()
            self.btn_update_tg.hide()
            if not silent:
                msg = f"Установлена актуальная версия TG WS Proxy: v{rel.local_version}"
                self.log(msg)
                self.show_toast(msg, "ok")
        self._refresh_nav_icons()

    def _auto_check_tg_updates_silent(self) -> None:
        if not self.cfg.tg_proxy_exe or not Path(self.cfg.tg_proxy_exe).is_file():
            return
        if not should_run_update_check(self.cfg.last_tg_update_check):
            return
        self.cfg.last_tg_update_check = time.time()
        save_config(self.cfg)
        self._run_async(
            tg.get_latest_tg_release,
            lambda rel: self._apply_tg_release_info(rel, silent=True),
            self.cfg.tg_proxy_exe,
            show_busy=False,
        )

    def _on_tg_check_updates(self) -> None:
        if not self.cfg.tg_proxy_exe or not Path(self.cfg.tg_proxy_exe).is_file():
            return
        self.log("Проверка обновлений TG WS Proxy на GitHub...")
        self._run_async(
            tg.get_latest_tg_release,
            lambda rel: self._apply_tg_release_info(rel, silent=False),
            self.cfg.tg_proxy_exe,
            show_busy=False,
        )

    def _on_open_tg_release_page(self) -> None:
        if self._pending_tg_release and self._pending_tg_release.release_url:
            webbrowser.open(self._pending_tg_release.release_url)

    def _on_apply_tg_update(self) -> None:
        rel = self._pending_tg_release
        if rel is None or not rel.update_available:
            return
        ans = QMessageBox.question(
            self,
            f"Обновление TG WS Proxy до v{rel.remote_version}",
            f"Будет скачан официальный TgWsProxy_windows.exe v{rel.remote_version} с GitHub.\n"
            "Текущие настройки (%APPDATA%\\TgWsProxy\\config.json) сохранятся.\n\n"
            "Продолжить?",
        )
        if ans != QMessageBox.StandardButton.Yes:
            return

        self.log(f"Скачивание TG WS Proxy v{rel.remote_version}...")

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            if ok:
                self._pending_tg_release = None
                self.banner_tg_update.hide()
                self.btn_update_tg.hide()
                self._refresh_nav_icons()
                self._refresh_tg_tab()
                self.show_toast(msg, "ok", 4500)
            else:
                QMessageBox.warning(self, "Ошибка обновления TG WS Proxy", msg)

        self._run_async(
            tg.download_and_update_tg_proxy,
            _done,
            self.cfg.tg_proxy_exe,
            rel,
            busy_btn=self.btn_tg_banner_update_now,
            busy_text="Обновление...",
        )

    def _on_update_ipset(self) -> None:
        self.lbl_upd_result.setText("Загрузка списка IPSet...")

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.lbl_upd_result.setText(msg)
            self.log(msg)
            self.refresh_all()
            self.show_toast(msg, "ok" if ok else "warn")

        self._run_async(
            bk.update_ipset_list,
            _done,
            self.cfg.zapret_dir,
            busy_btn=self.btn_upd_ip,
            busy_text="Загрузка...",
        )

    def _on_check_hosts(self) -> None:
        self.lbl_upd_result.setText("Проверка файла hosts...")

        def _done(res: tuple[bool, str, str]) -> None:
            ok, msg, remote_txt = res
            self.lbl_upd_result.setText(msg)
            self.log(msg)
            if ok and "устарел" in msg.lower():
                self._pending_hosts_remote = remote_txt
                self.btn_apply_hosts.show()
                self.show_toast("Файл hosts можно дополнить недостающими строками.", "warn")
            else:
                self.btn_apply_hosts.hide()
                self.show_toast(msg, "ok" if ok else "warn")

        self._run_async(
            bk.check_hosts_status,
            _done,
            busy_btn=self.btn_chk_hosts,
            busy_text="Проверка...",
        )

    def _on_apply_hosts(self) -> None:
        if not self._ensure_admin_ui() or not self._pending_hosts_remote:
            return
        self.lbl_upd_result.setText("Обновление системного файла hosts...")

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.lbl_upd_result.setText(msg)
            self.log(msg)
            if ok:
                self.btn_apply_hosts.hide()
                self.show_toast(msg, "ok")
            else:
                QMessageBox.warning(self, "Hosts", msg)

        self._run_async(
            bk.apply_hosts_missing_lines,
            _done,
            self._pending_hosts_remote,
            busy_btn=self.btn_apply_hosts,
            busy_text="Применение...",
        )

    def _on_enable_doh(self) -> None:
        if not self._ensure_admin_ui():
            return
        prov = str(self.combo_doh.currentData() or "cloudflare")
        self.log(f"Включение шифрованного DNS (DoH: {prov})...")

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            if ok:
                self.show_toast(msg, "ok")
            else:
                QMessageBox.warning(self, "Ошибка DoH", msg)
            self._on_run_diagnostics()

        self._run_async(bk.configure_windows_doh, _done, prov)

    def _on_reset_doh(self) -> None:
        if not self._ensure_admin_ui():
            return
        self.log("Сброс DNS на автоматический (DHCP)...")

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            if ok:
                self.show_toast(msg, "ok")
            else:
                QMessageBox.warning(self, "Ошибка сброса DNS", msg)
            self._on_run_diagnostics()

        self._run_async(bk.reset_windows_dns_dhcp, _done)

    def _on_copy_report(self) -> None:
        def _finish(diag_items: list[bk.DiagnosticItem]) -> None:
            self._last_diag_items = diag_items
            tst = tg.get_tg_status(self.cfg.tg_proxy_exe)
            report = bk.build_diagnostic_report(
                self.cfg.zapret_dir,
                tg_status=tst,
                diag_items=diag_items,
                test_results=self._last_test_results,
            )
            QApplication.clipboard().setText(report)
            self.log("Обезличенный диагностический отчёт скопирован в буфер обмена.")
            self.show_toast("Обезличенный отчёт скопирован в буфер (Ctrl+V).", "ok")

        if self._last_diag_items:
            _finish(self._last_diag_items)
        else:
            self.log("Сбор диагностики для отчёта...")
            self._run_async(bk.run_diagnostics, _finish, self.cfg.zapret_dir)
