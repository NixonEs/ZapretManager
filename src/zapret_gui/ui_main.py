from __future__ import annotations

import datetime
import threading
import webbrowser
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QPoint, QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QCloseEvent, QColor, QKeySequence, QResizeEvent, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from . import APP_VERSION
from . import backend as bk
from . import tg_proxy as tg
from .config import (
    AppConfig,
    SAFE_SYSTEM_ZAPRET_DIR,
    get_bundled_tg_proxy_exe,
    get_bundled_zapret_dir,
    is_path_risky_for_service,
    load_config,
    save_config,
)
from .help_content import HELP_SECTIONS, TOOLTIPS
from .theme import DARK_QSS, ZapretStyle, create_app_icon, create_nav_icon
from .widgets import (
    Card,
    CollapsibleSection,
    InfoButton,
    MetricTile,
    StatusPill,
    TableWithEmptyState,
    ToastBanner,
    WorkerThread,
)


class BrowserScanDialog(QDialog):
    def __init__(
        self,
        ru_items: list[tuple[str, int]],
        other_items: list[tuple[str, int]],
        browsers: list[str],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Анализ истории браузеров")
        self.resize(620, 520)
        self.selected_domains: list[str] = []

        lay = QVBoxLayout(self)
        lay.setSpacing(10)

        b_str = ", ".join(browsers) if browsers else "не найдены"
        info = QLabel(
            f"Проверенные браузеры: {b_str}.\n"
            "Ниже показаны частые домены из истории, которых ещё нет в исключениях (list-exclude-user.txt). "
            "Отметьте нужные и выберите, куда добавить."
        )
        info.setWordWrap(True)
        info.setObjectName("MutedText")
        lay.addWidget(info)

        tabs = QTabWidget()
        self.ru_list = self._make_list(ru_items)
        self.other_list = self._make_list(other_items)
        tabs.addTab(self.ru_list, f"Российские и СНГ ({len(ru_items)})")
        tabs.addTab(self.other_list, f"Зарубежные и прочие ({len(other_items)})")
        lay.addWidget(tabs)

        btn_row = QHBoxLayout()
        sel_all_ru = QPushButton("Выбрать все RU/СНГ")
        sel_all_ru.clicked.connect(lambda: self._check_all(self.ru_list, True))
        clear_btn = QPushButton("Снять выбор")
        clear_btn.clicked.connect(self._uncheck_all)
        btn_row.addWidget(sel_all_ru)
        btn_row.addWidget(clear_btn)
        btn_row.addStretch()

        add_excl = QPushButton("Добавить в исключения")
        add_excl.setObjectName("PrimaryBtn")
        add_excl.clicked.connect(lambda: self._finish("exclude"))

        add_gen = QPushButton("Добавить в обход DPI")
        add_gen.clicked.connect(lambda: self._finish("general"))

        cancel = QPushButton("Отмена")
        cancel.clicked.connect(self.reject)

        btn_row.addWidget(add_excl)
        btn_row.addWidget(add_gen)
        btn_row.addWidget(cancel)
        lay.addLayout(btn_row)

        self.target_mode = "exclude"

    def _make_list(self, items: list[tuple[str, int]]) -> QListWidget:
        lw = QListWidget()
        for dom, cnt in items:
            it = QListWidgetItem(f"{dom}   (визитов: {cnt})")
            it.setData(Qt.ItemDataRole.UserRole, dom)
            it.setFlags(it.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            it.setCheckState(Qt.CheckState.Unchecked)
            lw.addItem(it)
        return lw

    def _check_all(self, lw: QListWidget, state: bool) -> None:
        cs = Qt.CheckState.Checked if state else Qt.CheckState.Unchecked
        for i in range(lw.count()):
            lw.item(i).setCheckState(cs)

    def _uncheck_all(self) -> None:
        self._check_all(self.ru_list, False)
        self._check_all(self.other_list, False)

    def _finish(self, mode: str) -> None:
        chosen: list[str] = []
        for lw in (self.ru_list, self.other_list):
            for i in range(lw.count()):
                it = lw.item(i)
                if it.checkState() == Qt.CheckState.Checked:
                    chosen.append(str(it.data(Qt.ItemDataRole.UserRole)))
        if not chosen:
            QMessageBox.information(self, "Ничего не выбрано", "Отметьте хотя бы один домен.")
            return
        self.selected_domains = chosen
        self.target_mode = mode
        self.accept()


class _BenchmarkWorker(QThread):
    step_done = Signal(int, int, object)
    finished_bench = Signal(bool, object, str)

    def __init__(self, zdir: str, strategies: list[str], cancel_ev: threading.Event) -> None:
        super().__init__()
        self._zdir = zdir
        self._strategies = strategies
        self._cancel_ev = cancel_ev

    def run(self) -> None:
        ok, ranked, summary = bk.benchmark_strategies(
            self._zdir,
            self._strategies,
            self._cancel_ev,
            on_result=lambda d, t, r: self.step_done.emit(d, t, r),
        )
        self.finished_bench.emit(ok, ranked, summary)


class AutoStrategyDialog(QDialog):
    def __init__(self, zdir: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._zdir = zdir
        self._cancel_ev = threading.Event()
        self._worker: _BenchmarkWorker | None = None
        self._results: list[bk.StrategyBenchResult] = []
        self.selected_strategy: str = ""

        self.setWindowTitle("Автоподбор лучшей стратегии Zapret")
        self.resize(780, 560)
        lay = QVBoxLayout(self)
        lay.setSpacing(10)

        info = QLabel(
            "Программа по очереди запустит стратегии с вашими текущими настройками YouTube WS и Game Filter, "
            "проверит доступность YouTube, Discord и Cloudflare, а затем покажет рейтинг. "
            "На время проверки активная служба zapret временно приостанавливается и затем возвращается."
        )
        info.setWordWrap(True)
        info.setObjectName("MutedText")
        lay.addWidget(info)

        mode_row = QHBoxLayout()
        self.rb_quick = QRadioButton("Быстрый подбор (топ-10 стратегий, ~40 сек)")
        self.rb_quick.setChecked(True)
        self.rb_full = QRadioButton("Полный подбор (все 24 стратегии, ~2–3 мин)")
        mode_row.addWidget(self.rb_quick)
        mode_row.addWidget(self.rb_full)
        mode_row.addStretch()
        lay.addLayout(mode_row)

        prog_row = QHBoxLayout()
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.lbl_status = QLabel("Готово к запуску.")
        self.lbl_status.setObjectName("MutedText")
        prog_row.addWidget(self.progress, 1)
        prog_row.addWidget(self.lbl_status)
        lay.addLayout(prog_row)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Стратегия", "Доступно", "Средняя задержка", "Детали"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        lay.addWidget(self.table, 1)

        btns = QHBoxLayout()
        self.btn_start = QPushButton("Начать подбор")
        self.btn_start.setObjectName("PrimaryBtn")
        self.btn_start.clicked.connect(self._on_start)
        self.btn_stop = QPushButton("Остановить")
        self.btn_stop.setObjectName("DangerBtn")
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self._on_stop)
        self.btn_apply = QPushButton("Установить выбранную стратегию")
        self.btn_apply.setObjectName("SuccessBtn")
        self.btn_apply.setEnabled(False)
        self.btn_apply.clicked.connect(self._on_apply)
        self.btn_close = QPushButton("Закрыть")
        self.btn_close.clicked.connect(self.reject)

        btns.addWidget(self.btn_start)
        btns.addWidget(self.btn_stop)
        btns.addStretch()
        btns.addWidget(self.btn_apply)
        btns.addWidget(self.btn_close)
        lay.addLayout(btns)

    def _on_start(self) -> None:
        strategies = bk.select_benchmark_strategies(self._zdir, full=self.rb_full.isChecked())
        if not strategies:
            QMessageBox.warning(self, "Стратегии", "Не найдено ни одного .bat файла стратегии.")
            return
        self._cancel_ev.clear()
        self._results = []
        self.table.setRowCount(0)
        self.progress.setRange(0, len(strategies))
        self.progress.setValue(0)
        self.lbl_status.setText(f"Проверка 0 из {len(strategies)}...")
        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.btn_apply.setEnabled(False)

        self._worker = _BenchmarkWorker(self._zdir, strategies, self._cancel_ev)
        self._worker.step_done.connect(self._on_step)
        self._worker.finished_bench.connect(self._on_finished)
        self._worker.start()

    def _on_stop(self) -> None:
        self._cancel_ev.set()
        self.btn_stop.setEnabled(False)
        self.lbl_status.setText("Остановка после текущей стратегии...")

    def _render_table(self, items: list[bk.StrategyBenchResult]) -> None:
        self.table.setRowCount(len(items))
        for row, r in enumerate(items):
            self.table.setItem(row, 0, QTableWidgetItem(r.bat_name))
            ok_item = QTableWidgetItem(f"{r.ok_count}/{r.total_count}")
            if r.ok_count == r.total_count:
                ok_item.setForeground(QColor("#4ADE80"))
            elif r.ok_count > 0:
                ok_item.setForeground(QColor("#FBBF24"))
            else:
                ok_item.setForeground(QColor("#F87171"))
            self.table.setItem(row, 1, ok_item)
            self.table.setItem(row, 2, QTableWidgetItem(f"{r.avg_ms} мс" if r.avg_ms > 0 else "—"))
            self.table.setItem(row, 3, QTableWidgetItem(r.details))
        if items:
            self.table.selectRow(0)

    def _on_step(self, done: int, total: int, res: object) -> None:
        assert isinstance(res, bk.StrategyBenchResult)
        self._results.append(res)
        ranked = bk.rank_strategy_results(self._results)
        self._render_table(ranked)
        self.progress.setValue(done)
        self.lbl_status.setText(f"Проверено {done} из {total}: {res.bat_name}")

    def _on_finished(self, ok: bool, ranked_obj: object, summary: str) -> None:
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        if not ok:
            self.lbl_status.setText(summary)
            QMessageBox.warning(self, "Автоподбор", summary)
            return
        ranked = ranked_obj if isinstance(ranked_obj, list) else self._results
        self._results = ranked
        self._render_table(ranked)
        self.lbl_status.setText(summary)
        self.btn_apply.setEnabled(bool(ranked))

    def _on_apply(self) -> None:
        row = self.table.currentRow()
        if row < 0 and self.table.rowCount() > 0:
            row = 0
        if row >= 0:
            self.selected_strategy = self.table.item(row, 0).text()
            self.accept()

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._worker and self._worker.isRunning():
            self._cancel_ev.set()
            self._worker.wait(3000)
        super().closeEvent(event)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        app = QApplication.instance()
        if app is not None and not isinstance(app.style(), ZapretStyle):
            app.setStyle(ZapretStyle("Fusion"))

        self.cfg: AppConfig = load_config()
        self._workers: list[WorkerThread] = []
        self._settings_dirty = False
        self._loading_lists = False
        self._pending_hosts_remote = ""
        self._pending_release: bk.ReleaseInfo | None = None
        self._pending_tg_release: tg.TgReleaseInfo | None = None
        self._last_diag_items: list[bk.DiagnosticItem] = []
        self._last_test_results: list[bk.ConnectivityResult] = []
        self._force_quit = False

        self.setWindowTitle(f"Zapret Manager v{APP_VERSION}")
        self.setMinimumSize(960, 640)
        self.resize(self.cfg.window_width, self.cfg.window_height)
        self._restore_window_position()
        self.setStyleSheet(DARK_QSS)
        self.setWindowIcon(create_app_icon(True))

        self._build_ui()
        self.toast = ToastBanner(self)
        self._setup_shortcuts()
        self._setup_tray()
        self._switch_page(self.cfg.last_tab)
        self.refresh_all()

        self._timer = QTimer(self)
        self._timer.setInterval(8000)
        self._timer.timeout.connect(self.refresh_status_only)
        self._timer.start()

        if not bk.validate_zapret_dir(self.cfg.zapret_dir):
            QTimer.singleShot(350, self._prompt_missing_zapret_dir)
        elif self.cfg.auto_check_updates:
            QTimer.singleShot(2000, self._auto_check_updates_silent)
        if self.cfg.auto_check_updates and self.cfg.tg_proxy_exe and Path(self.cfg.tg_proxy_exe).is_file():
            QTimer.singleShot(3200, self._auto_check_tg_updates_silent)

    NAV_SPECS = [
        ("home", "Главная"),
        ("settings", "Настройки 2.0"),
        ("tg", "TG WS Proxy"),
        ("lists", "Списки и исключения"),
        ("diag", "Диагностика и тесты"),
        ("help", "Справка по функциям"),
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
        logo_lbl.setPixmap(create_app_icon(True).pixmap(28, 28))
        logo_lbl.setFixedSize(28, 28)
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

        # Tray option checkbox
        self.chk_tray = QCheckBox("Сворачивать в трей")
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

        # Right panel: slim busy indicator + stacked pages
        right_panel = QWidget()
        right_lay = QVBoxLayout(right_panel)
        right_lay.setContentsMargins(0, 0, 0, 0)
        right_lay.setSpacing(0)

        self.busy_bar = QProgressBar()
        self.busy_bar.setObjectName("BusyBar")
        self.busy_bar.setTextVisible(False)
        self.busy_bar.setRange(0, 0)
        self.busy_bar.hide()
        right_lay.addWidget(self.busy_bar)

        self.stack = QStackedWidget()
        right_lay.addWidget(self.stack, 1)
        outer.addWidget(right_panel, 1)

        self.stack.addWidget(self._build_page_home())
        self.stack.addWidget(self._build_page_settings())
        self.stack.addWidget(self._build_page_tg_proxy())
        self.stack.addWidget(self._build_page_lists())
        self.stack.addWidget(self._build_page_diag())
        self.stack.addWidget(self._build_page_help())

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
            color = "#FFFFFF" if idx == cur else "#8F9CB5"
            has_badge = (idx == 0 and self._pending_release is not None) or (
                idx == 2 and self._pending_tg_release is not None
            )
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

    # ------------------------------------------------------------------ Page 1: Home
    def _build_page_home(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(16)

        hdr = QLabel("Управление Zapret 2.0")
        hdr.setObjectName("PageTitle")
        lay.addWidget(hdr)

        # Auto-update available banner (hidden by default)
        self.banner_update = QFrame()
        self.banner_update.setObjectName("BannerInfo")
        u_lay = QHBoxLayout(self.banner_update)
        u_lay.setContentsMargins(14, 10, 14, 10)
        u_lay.setSpacing(8)
        self.lbl_banner_update = QLabel("Доступно обновление Zapret")
        self.lbl_banner_update.setWordWrap(True)
        self.btn_banner_update_now = QPushButton("Обновить сейчас")
        self.btn_banner_update_now.setObjectName("PrimaryBtn")
        self.btn_banner_update_now.clicked.connect(self._on_apply_zapret_update)
        btn_banner_release = QPushButton("Страница релиза")
        btn_banner_release.clicked.connect(self._on_open_release_page)
        btn_banner_hide = QPushButton("Скрыть")
        btn_banner_hide.clicked.connect(self.banner_update.hide)
        u_lay.addWidget(self.lbl_banner_update, 1)
        u_lay.addWidget(self.btn_banner_update_now)
        u_lay.addWidget(btn_banner_release)
        u_lay.addWidget(btn_banner_hide)
        self.banner_update.hide()
        lay.addWidget(self.banner_update)

        # Status Hero Card
        status_card = Card()
        self.pill_home_state = StatusPill("Проверка...", "muted")
        status_card.add_header(
            "Текущее состояние обхода",
            "Контроль системной службы zapret, драйвера WinDivert и процесса winws2.exe.",
            "service_status",
            self.pill_home_state,
        )

        grid = QGridLayout()
        grid.setHorizontalSpacing(22)
        grid.setVerticalSpacing(8)
        self.lbl_strategy = QLabel("—")
        self.lbl_strategy.setStyleSheet("font-weight: 600; color: #FFFFFF;")
        self.lbl_winws = QLabel("—")
        self.lbl_windivert = QLabel("—")
        self.lbl_summary_opts = QLabel("—")
        self.lbl_folder = QLabel(self.cfg.zapret_dir)
        self.lbl_folder.setObjectName("MutedText")
        self.lbl_folder.setWordWrap(True)

        grid.addWidget(QLabel("Активная стратегия:"), 0, 0)
        grid.addWidget(self.lbl_strategy, 0, 1)
        grid.addWidget(QLabel("Процесс winws2.exe:"), 1, 0)
        grid.addWidget(self.lbl_winws, 1, 1)
        grid.addWidget(QLabel("Драйвер WinDivert:"), 2, 0)
        grid.addWidget(self.lbl_windivert, 2, 1)
        grid.addWidget(QLabel("Режимы 2.0:"), 3, 0)
        grid.addWidget(self.lbl_summary_opts, 3, 1)
        grid.addWidget(QLabel("Папка Zapret:"), 4, 0)
        grid.addWidget(self.lbl_folder, 4, 1)
        grid.setColumnStretch(1, 1)
        status_card.root.addLayout(grid)

        # Quick action buttons (tooltips replace cluttered inline '?' buttons)
        act_row = QHBoxLayout()
        act_row.setSpacing(8)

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

        btn_refresh = QPushButton("Обновить статус")
        btn_refresh.setToolTip("Обновить статус служб и параметров (F5)")
        btn_refresh.clicked.connect(self.refresh_all)

        btn_quick_test = QPushButton("Быстрый тест")
        btn_quick_test.setToolTip(self._tooltip_html("tests"))
        btn_quick_test.clicked.connect(self._on_quick_test_from_home)

        act_row.addWidget(self.btn_pause_resume)
        act_row.addWidget(self.btn_restart)
        act_row.addWidget(self.btn_remove)
        act_row.addStretch()
        act_row.addWidget(btn_quick_test)
        act_row.addWidget(btn_refresh)
        status_card.root.addLayout(act_row)
        lay.addWidget(status_card)

        # Strategy Selector Card
        strat_card = Card()
        strat_card.add_header(
            "Стратегия обхода (.bat)",
            "Выберите стратегию и нажмите «Установить / Переустановить службу». Либо запустите автоподбор.",
            "strategy",
        )

        s_row = QHBoxLayout()
        s_row.setSpacing(8)
        self.combo_strategy = QComboBox()
        self.combo_strategy.setMinimumWidth(260)
        self.btn_install = QPushButton("Установить / Переустановить службу")
        self.btn_install.setObjectName("PrimaryBtn")
        self.btn_install.clicked.connect(self._on_install_service)
        self.btn_auto_strategy = QPushButton("Подобрать стратегию")
        self.btn_auto_strategy.setToolTip(self._tooltip_html("auto_strategy"))
        self.btn_auto_strategy.clicked.connect(self._on_auto_strategy)
        s_row.addWidget(self.combo_strategy, 1)
        s_row.addWidget(self.btn_install)
        s_row.addWidget(self.btn_auto_strategy)
        strat_card.root.addLayout(s_row)
        lay.addWidget(strat_card)

        # Log Card
        log_card = Card()
        btn_clr_log = QPushButton("Очистить журнал")
        btn_clr_log.clicked.connect(lambda: self.log_box.clear())
        log_card.add_header("Журнал операций", "Все действия выполняются без чёрных консольных окон.", None, btn_clr_log)
        self.log_box = QTextEdit()
        self.log_box.setObjectName("MonoLog")
        self.log_box.setReadOnly(True)
        self.log_box.setMinimumHeight(140)
        self.log_box.setPlaceholderText(
            "Журнал пуст — здесь будут отображаться шаги установки, перезапуска, диагностики и обновлений."
        )
        log_card.root.addWidget(self.log_box)
        lay.addWidget(log_card, 1)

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

        # Dirty banner
        self.banner_reinstall = QFrame()
        self.banner_reinstall.setObjectName("BannerWarn")
        b_lay = QHBoxLayout(self.banner_reinstall)
        b_lay.setContentsMargins(14, 10, 14, 10)
        b_lbl = QLabel(
            "Настройки YouTube WS или Game Filter изменены. Чтобы они вступили в силу в службе, "
            "переустановите службу с выбранной стратегией."
        )
        b_lbl.setWordWrap(True)
        b_apply = QPushButton("Переустановить службу сейчас")
        b_apply.setObjectName("WarnBtn")
        b_apply.clicked.connect(self._on_install_service)
        b_lay.addWidget(b_lbl, 1)
        b_lay.addWidget(b_apply)
        self.banner_reinstall.hide()
        lay.addWidget(self.banner_reinstall)

        # 1. YouTube WS
        yt_card = Card()
        self.pill_ytws = StatusPill("...", "info")
        yt_card.add_header(
            "YouTube WS (борьба с замедлением видео googlevideo.com)",
            "Управляет Lua-модулями wssize-compensate / wssize-retry из Zapret 2.0.0. Требует переустановки службы.",
            "youtube_ws",
            self.pill_ytws,
        )
        yt_grid = QGridLayout()
        yt_grid.setHorizontalSpacing(18)
        yt_grid.setVerticalSpacing(8)
        self.yt_group = QButtonGroup(self)
        yt_modes = [
            ("ws-disorder", "ws-disorder (рекомендуется)"),
            ("ws-disorder2", "ws-disorder2 (альтернатива)"),
            ("ws-fake", "ws-fake (с фейком)"),
            ("disabled", "Отключено (disabled)"),
        ]
        self.yt_radios: dict[str, QRadioButton] = {}
        for idx, (mode, label) in enumerate(yt_modes):
            rb = QRadioButton(label)
            self.yt_group.addButton(rb)
            self.yt_radios[mode] = rb
            yt_grid.addWidget(rb, idx // 2, idx % 2)
        btn_save_yt = QPushButton("Применить YouTube WS")
        btn_save_yt.setObjectName("PrimaryBtn")
        btn_save_yt.clicked.connect(self._on_save_youtube_ws)
        yt_grid.addWidget(btn_save_yt, 0, 2, 2, 1, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        yt_grid.setColumnStretch(2, 1)
        yt_card.root.addLayout(yt_grid)
        lay.addWidget(yt_card)

        # 2. IPSet Filter
        ip_card = Card()
        self.pill_ipset = StatusPill("...", "info")
        ip_card.add_header(
            "IPSet Filter (фильтрация по списку IP)",
            "none — только по доменам (рекомендуется); loaded — по списку ~33k подсетей; any — все внешние IP.",
            "ipset_filter",
            self.pill_ipset,
        )
        ip_row = QHBoxLayout()
        self.ip_group = QButtonGroup(self)
        self.ip_radios: dict[str, QRadioButton] = {}
        for mode, label in [
            ("none", "none (только домены)"),
            ("loaded", "loaded (список ipset)"),
            ("any", "any (все IP)"),
        ]:
            rb = QRadioButton(label)
            self.ip_group.addButton(rb)
            self.ip_radios[mode] = rb
            ip_row.addWidget(rb)
        btn_save_ip = QPushButton("Переключить IPSet")
        btn_save_ip.setObjectName("PrimaryBtn")
        btn_save_ip.clicked.connect(self._on_save_ipset)
        ip_row.addStretch()
        ip_row.addWidget(btn_save_ip)
        ip_card.root.addLayout(ip_row)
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
        gf_mode_row = QHBoxLayout()
        self.gf_group = QButtonGroup(self)
        self.gf_radios: dict[str, QRadioButton] = {}
        for mode, label in [
            ("disabled", "Выключен"),
            ("all", "TCP и UDP"),
            ("tcp", "Только TCP"),
            ("udp", "Только UDP"),
        ]:
            rb = QRadioButton(label)
            rb.toggled.connect(self._update_game_filter_inputs_state)
            self.gf_group.addButton(rb)
            self.gf_radios[mode] = rb
            gf_mode_row.addWidget(rb)
        gf_mode_row.addStretch()
        gf_card.root.addLayout(gf_mode_row)

        gf_ports_row = QHBoxLayout()
        gf_ports_row.addWidget(QLabel("Порты TCP:"))
        self.edit_gf_tcp = QLineEdit("1024-65535")
        self.edit_gf_tcp.setMaximumWidth(210)
        gf_ports_row.addWidget(self.edit_gf_tcp)
        gf_ports_row.addSpacing(12)
        gf_ports_row.addWidget(QLabel("Порты UDP:"))
        self.edit_gf_udp = QLineEdit("1024-65535")
        self.edit_gf_udp.setMaximumWidth(210)
        gf_ports_row.addWidget(self.edit_gf_udp)
        gf_ports_row.addStretch()
        btn_save_gf = QPushButton("Сохранить Game Filter")
        btn_save_gf.setObjectName("PrimaryBtn")
        btn_save_gf.clicked.connect(self._on_save_game_filter)
        gf_ports_row.addWidget(btn_save_gf)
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

        # 5. Auto-update check
        upd_card = Card()
        upd_card.add_header(
            "Автопроверка обновлений",
            "При запуске ZapretManager проверяет новые релизы Flowseal на GitHub и управляет флагом utils\\check_updates.enabled.",
            "auto_updates",
        )
        self.chk_auto_updates = QCheckBox(
            "Автоматически проверять обновления Zapret на GitHub при запуске программы"
        )
        self.chk_auto_updates.clicked.connect(self._on_toggle_auto_updates)
        upd_card.root.addWidget(self.chk_auto_updates)
        lay.addWidget(upd_card)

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
        self.banner_tg_update = QFrame()
        self.banner_tg_update.setObjectName("BannerInfo")
        tgu_lay = QHBoxLayout(self.banner_tg_update)
        tgu_lay.setContentsMargins(14, 10, 14, 10)
        tgu_lay.setSpacing(8)
        self.lbl_tg_banner_update = QLabel("Доступно обновление TG WS Proxy")
        self.lbl_tg_banner_update.setWordWrap(True)
        self.btn_tg_banner_update_now = QPushButton("Обновить TG Proxy")
        self.btn_tg_banner_update_now.setObjectName("PrimaryBtn")
        self.btn_tg_banner_update_now.clicked.connect(self._on_apply_tg_update)
        btn_tg_release = QPushButton("Страница релиза")
        btn_tg_release.clicked.connect(self._on_open_tg_release_page)
        btn_tg_hide = QPushButton("Скрыть")
        btn_tg_hide.clicked.connect(self.banner_tg_update.hide)
        tgu_lay.addWidget(self.lbl_tg_banner_update, 1)
        tgu_lay.addWidget(self.btn_tg_banner_update_now)
        tgu_lay.addWidget(btn_tg_release)
        tgu_lay.addWidget(btn_tg_hide)
        self.banner_tg_update.hide()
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
        self.lbl_tg_exe = QLabel("—")
        self.lbl_tg_exe.setObjectName("MutedText")
        self.lbl_tg_exe.setWordWrap(True)

        grid.addWidget(QLabel("Адрес и порт:"), 0, 0)
        grid.addWidget(self.lbl_tg_addr, 0, 1)
        grid.addWidget(QLabel("Версия TG Proxy:"), 1, 0)
        grid.addWidget(self.lbl_tg_ver, 1, 1)
        grid.addWidget(QLabel("Файл прокси:"), 2, 0)
        grid.addWidget(self.lbl_tg_exe, 2, 1)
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
        self.btn_tg_chk_upd = QPushButton("Проверить обновление")
        self.btn_tg_chk_upd.clicked.connect(self._on_tg_check_updates)
        btn_tg_pick = QPushButton("Выбрать exe...")
        btn_tg_pick.clicked.connect(self._on_tg_pick_exe)

        row_ctrl.addWidget(self.btn_tg_start)
        row_ctrl.addWidget(self.btn_tg_restart)
        row_ctrl.addWidget(self.btn_tg_stop)
        row_ctrl.addStretch()
        row_ctrl.addWidget(self.btn_tg_chk_upd)
        row_ctrl.addWidget(btn_tg_pick)
        st_card.root.addLayout(row_ctrl)

        row_connect = QHBoxLayout()
        row_connect.setSpacing(8)
        btn_tg_open = QPushButton("Открыть в Telegram (tg://proxy)")
        btn_tg_open.setObjectName("PrimaryBtn")
        btn_tg_open.clicked.connect(self._on_tg_open_link)
        btn_tg_copy = QPushButton("Скопировать ссылку")
        btn_tg_copy.clicked.connect(self._on_tg_copy_link)
        btn_tg_refresh = QPushButton("Обновить статус")
        btn_tg_refresh.clicked.connect(self._refresh_tg_tab)
        row_connect.addWidget(btn_tg_open)
        row_connect.addWidget(btn_tg_copy)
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
        self.chk_tg_autostart = QCheckBox("Автозапуск TG Proxy с Windows")
        self.chk_tg_cfproxy = QCheckBox("Cloudflare Proxy fallback (cfproxy)")
        self.chk_tg_cfproxy.setToolTip(self._tooltip_html("tg_proxy_cf"))
        main_chk_row.addWidget(self.chk_tg_autostart)
        main_chk_row.addWidget(self.chk_tg_cfproxy)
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

        adv_chk = QHBoxLayout()
        adv_chk.setSpacing(18)
        self.chk_tg_h2 = QCheckBox("HTTP/2 транспорт медиа (h2)")
        self.chk_tg_h2.setToolTip(self._tooltip_html("tg_proxy_cf"))
        self.chk_tg_verbose = QCheckBox("Подробные логи (verbose)")
        self.chk_tg_updates = QCheckBox("Проверять обновления в оригинальном трее")
        adv_chk.addWidget(self.chk_tg_h2)
        adv_chk.addWidget(self.chk_tg_verbose)
        adv_chk.addWidget(self.chk_tg_updates)
        adv_chk.addStretch()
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
        self.chk_tg_cf_user = QCheckBox("Свои домены CF Proxy:")
        self.edit_tg_cf_user = QLineEdit()
        self.edit_tg_cf_user.setPlaceholderText("через запятую, если настроены свои домены")
        self.chk_tg_cf_worker = QCheckBox("Cloudflare Worker:")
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
        btn_fix_ts = QPushButton("Включить TCP Timestamps")
        btn_fix_ts.clicked.connect(self._on_fix_timestamps)
        btn_discord_cache = QPushButton("Очистить кэш Discord")
        btn_discord_cache.clicked.connect(self._on_clear_discord)
        btn_copy_report = QPushButton("Скопировать отчёт")
        btn_copy_report.setToolTip(self._tooltip_html("diag_report"))
        btn_copy_report.clicked.connect(self._on_copy_report)
        diag_btns.addWidget(self.btn_diag)
        diag_btns.addWidget(btn_fix_ts)
        diag_btns.addWidget(btn_discord_cache)
        diag_btns.addStretch()
        diag_btns.addWidget(btn_copy_report)
        diag_card.root.addLayout(diag_btns)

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
        lay.addWidget(diag_card)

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
        btn_ps1 = QPushButton("Полный тест стратегий (PowerShell)")
        btn_ps1.clicked.connect(self._on_launch_ps1)
        t_btns.addWidget(self.btn_qtest)
        t_btns.addWidget(btn_ps1)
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
            "Обновления списков и Hosts",
            "Загрузка актуального ipset-all.txt, проверка версии Zapret на GitHub и сверка файла hosts.",
            "updates_hosts",
        )
        u_row = QHBoxLayout()
        self.btn_chk_ver = QPushButton("Проверить версию на GitHub")
        self.btn_chk_ver.clicked.connect(self._on_check_github)
        self.btn_update_zapret = QPushButton("Обновить Zapret с GitHub")
        self.btn_update_zapret.setObjectName("PrimaryBtn")
        self.btn_update_zapret.hide()
        self.btn_update_zapret.clicked.connect(self._on_apply_zapret_update)
        self.btn_upd_ip = QPushButton("Обновить список IPSet")
        self.btn_upd_ip.clicked.connect(self._on_update_ipset)
        self.btn_chk_hosts = QPushButton("Проверить Hosts")
        self.btn_chk_hosts.clicked.connect(self._on_check_hosts)
        self.btn_apply_hosts = QPushButton("Дополнить Hosts недостающими строками")
        self.btn_apply_hosts.setObjectName("WarnBtn")
        self.btn_apply_hosts.hide()
        self.btn_apply_hosts.clicked.connect(self._on_apply_hosts)

        u_row.addWidget(self.btn_chk_ver)
        u_row.addWidget(self.btn_update_zapret)
        u_row.addWidget(self.btn_upd_ip)
        u_row.addWidget(self.btn_chk_hosts)
        u_row.addWidget(self.btn_apply_hosts)
        u_row.addStretch()
        upd_card.root.addLayout(u_row)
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
            "Хоткеи: Ctrl+1..6 — вкладки, F5 — обновить, Ctrl+S — сохранить, Ctrl+F — поиск."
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
        self.act_tray_pause = QAction("Пауза Zapret (VPN)", self)
        self.act_tray_pause.triggered.connect(self._on_pause_resume_service)
        act_restart = QAction("Перезапустить службу", self)
        act_restart.triggered.connect(self._on_restart_service)
        act_remove = QAction("Удалить службы Zapret", self)
        act_remove.triggered.connect(self._on_remove_service)
        act_tg_restart = QAction("Перезапустить TG Proxy", self)
        act_tg_restart.triggered.connect(self._on_tg_restart)
        act_tg_stop = QAction("Остановить TG Proxy", self)
        act_tg_stop.triggered.connect(self._on_tg_stop)
        act_quit = QAction("Выход", self)
        act_quit.triggered.connect(self._quit_app)

        menu.addAction(act_open)
        menu.addSeparator()
        menu.addAction(self.act_tray_pause)
        menu.addAction(act_restart)
        menu.addAction(act_remove)
        menu.addSeparator()
        menu.addAction(act_tg_restart)
        menu.addAction(act_tg_stop)
        menu.addSeparator()
        menu.addAction(act_quit)

        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.show()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            self._restore_from_tray()

    def _restore_from_tray(self) -> None:
        self.showNormal()
        self.activateWindow()
        self.raise_()

    def _quit_app(self) -> None:
        self._save_ui_state()
        self._force_quit = True
        self.tray.hide()
        QApplication.quit()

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
        super().closeEvent(event)

    # ------------------------------------------------------------------ Helpers
    def log(self, text: str) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_box.append(f"[{ts}] {text}")

    def _run_async(
        self,
        fn: Callable[..., Any],
        on_done: Callable[[Any], None],
        *args: Any,
        busy_btn: QPushButton | None = None,
        busy_text: str | None = None,
    ) -> None:
        worker = WorkerThread(fn, *args)
        self._workers.append(worker)
        if hasattr(self, "busy_bar"):
            self.busy_bar.show()

        orig_text = ""
        restored = False
        if busy_btn is not None:
            orig_text = busy_btn.text()
            busy_btn.setEnabled(False)
            if busy_text:
                busy_btn.setText(busy_text)

        def _restore_btn() -> None:
            nonlocal restored
            if restored:
                return
            restored = True
            if busy_btn is not None:
                if busy_text:
                    busy_btn.setText(orig_text)
                busy_btn.setEnabled(True)

        def _on_ok(res: Any) -> None:
            _restore_btn()
            on_done(res)

        def _on_err(err: str) -> None:
            _restore_btn()
            self.log(f"Ошибка: {err}")
            self.show_toast(f"Ошибка: {err}", "error", 4500)

        def _cleanup() -> None:
            _restore_btn()
            if worker in self._workers:
                self._workers.remove(worker)
            if hasattr(self, "busy_bar") and not self._workers:
                self.busy_bar.hide()
            worker.deleteLater()

        worker.finished_ok.connect(_on_ok)
        worker.failed.connect(_on_err)
        worker.finished.connect(_cleanup)
        worker.start()

    def _update_game_filter_inputs_state(self) -> None:
        mode = next((m for m, rb in self.gf_radios.items() if rb.isChecked()), "disabled")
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

    def _on_relaunch_admin(self) -> None:
        if bk.relaunch_as_admin():
            self._quit_app()
        else:
            QMessageBox.warning(self, "UAC", "Запуск с правами администратора отменён.")

    def _prompt_missing_zapret_dir(self) -> None:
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
    def refresh_status_only(self) -> None:
        zdir = self.cfg.zapret_dir
        st = bk.get_status(zdir)
        gf = bk.get_game_filter(zdir)
        yt = bk.get_youtube_ws(zdir)
        ip_mode, ip_lines, _ = bk.get_ipset_info(zdir)

        self.sb_subtitle.setText(f"v{APP_VERSION} • Zapret v{st.local_version}")
        bundled = get_bundled_zapret_dir()
        is_bundled = False
        if st.zapret_dir_valid and bundled is not None:
            try:
                is_bundled = Path(zdir).resolve() == bundled.resolve()
            except OSError:
                is_bundled = False
        if st.zapret_dir_valid:
            self.lbl_folder.setText(f"{zdir}  (встроенный Zapret 2.0.0)" if is_bundled else zdir)
        else:
            self.lbl_folder.setText(
                f"{zdir} (не найдена)" if zdir else "Не выбрана — нажмите «Сменить папку Zapret»"
            )

        running = st.zapret_service_state == "RUNNING" and len(st.winws_pids) > 0
        if running:
            self.pill_home_state.set_state("Работает", "ok")
            self.sb_svc_pill.set_state("RUNNING", "ok")
            self.btn_pause_resume.setText("Пауза (VPN)")
            self.btn_pause_resume.setObjectName("WarnBtn")
            self.btn_pause_resume.setEnabled(True)
            if hasattr(self, "act_tray_pause"):
                self.act_tray_pause.setText("Пауза Zapret (VPN)")
                self.act_tray_pause.setEnabled(True)
        elif st.zapret_service_state == "NOT_INSTALLED":
            self.pill_home_state.set_state("Не установлена", "muted")
            self.sb_svc_pill.set_state("НЕ УСТ.", "muted")
            self.btn_pause_resume.setText("Пауза (VPN)")
            self.btn_pause_resume.setEnabled(False)
            if hasattr(self, "act_tray_pause"):
                self.act_tray_pause.setText("Пауза Zapret (не уст.)")
                self.act_tray_pause.setEnabled(False)
        elif st.zapret_service_state == "STOPPED":
            self.pill_home_state.set_state("На паузе", "warn")
            self.sb_svc_pill.set_state("ПАУЗА", "warn")
            self.btn_pause_resume.setText("Возобновить")
            self.btn_pause_resume.setObjectName("SuccessBtn")
            self.btn_pause_resume.setEnabled(True)
            if hasattr(self, "act_tray_pause"):
                self.act_tray_pause.setText("Возобновить Zapret")
                self.act_tray_pause.setEnabled(True)
        else:
            self.pill_home_state.set_state(st.zapret_service_state, "warn")
            self.sb_svc_pill.set_state(st.zapret_service_state, "warn")
            self.btn_pause_resume.setEnabled(True)
        self.btn_pause_resume.style().unpolish(self.btn_pause_resume)
        self.btn_pause_resume.style().polish(self.btn_pause_resume)

        icon = create_app_icon(running)
        self.setWindowIcon(icon)
        if hasattr(self, "tray"):
            self.tray.setIcon(icon)
            self.tray.setToolTip(
                f"Zapret 2.0 Manager — {'Работает' if running else st.zapret_service_state}"
            )

        self.lbl_strategy.setText(st.active_strategy or "не задана")
        pids_str = ", ".join(str(p) for p in st.winws_pids) if st.winws_pids else "не запущен"
        self.lbl_winws.setText(f"PID: {pids_str}" if st.winws_pids else "не запущен")
        self.sb_pid_lbl.setText(f"winws2.exe: {pids_str}")
        self.lbl_windivert.setText(
            f"{st.windivert_state} ({'WinDivert64.sys найден' if st.windivert_sys_exists else 'НЕТ .sys файла!'})"
        )
        self.lbl_summary_opts.setText(
            f"YouTube WS: {yt}  |  IPSet: {ip_mode} ({ip_lines} строк)  |  Game Filter: {gf.mode}"
        )

        if st.is_admin:
            self.sb_admin_pill.set_state("Администратор", "ok")
            self.sb_admin_pill.show()
            self.btn_elevate.hide()
        else:
            self.sb_admin_pill.hide()
            self.btn_elevate.show()

        self._refresh_tg_status_only()

    def _refresh_tg_status_only(self) -> None:
        tst = tg.get_tg_status(self.cfg.tg_proxy_exe)
        if tst.exe_path and tst.exe_path != self.cfg.tg_proxy_exe:
            self.cfg.tg_proxy_exe = tst.exe_path
            save_config(self.cfg)

        if tst.running:
            self.pill_tg_state.set_state("Работает", "ok")
            self.sb_tg_pill.set_state("RUNNING", "ok")
        elif not tst.exe_exists:
            self.pill_tg_state.set_state("Exe не найден", "error")
            self.sb_tg_pill.set_state("НЕТ EXE", "error")
        else:
            self.pill_tg_state.set_state("Остановлен", "muted")
            self.sb_tg_pill.set_state("STOPPED", "muted")

        self.btn_tg_start.setEnabled(tst.exe_exists and not tst.running)
        self.btn_tg_restart.setEnabled(tst.exe_exists and tst.running)
        self.btn_tg_stop.setEnabled(tst.running)

        port_txt = "порт открыт" if tst.port_open else ("ожидание порта" if tst.running else "порт закрыт")
        pids_txt = ", ".join(str(p) for p in tst.pids) if tst.pids else "—"
        self.lbl_tg_addr.setText(f"{tst.host}:{tst.port} ({port_txt}, PID: {pids_txt})")
        self.lbl_tg_ver.setText(f"v{tst.local_version}" if tst.local_version != "?" else "не определена")

        stats = tg.parse_stats_fields()
        if stats:
            self.tile_tg_active.set_value(stats["active"], "#4ADE80" if tst.running else None)
            self.tile_tg_total.set_value(stats["total"])
            self.tile_tg_routes.set_value(f"{stats['ws']} / {stats['cf']}")
            self.tile_tg_traffic.set_value(f"↑{stats['up']} ↓{stats['down']}")
        else:
            self.tile_tg_active.set_value("0" if tst.running else "—")
            self.tile_tg_total.set_value("—")
            self.tile_tg_routes.set_value("—")
            self.tile_tg_traffic.set_value("—")

        if tst.exe_exists:
            self.lbl_tg_exe.setText(
                f"{tst.exe_path}  (встроенный TG WS Proxy)" if tst.is_bundled else tst.exe_path
            )
        else:
            self.lbl_tg_exe.setText("Не найден — нажмите «Выбрать exe...»")

    def _refresh_tg_log(self) -> None:
        self.tg_log_box.setPlainText(tg.read_tg_log_tail(80))

    def _refresh_tg_tab(self) -> None:
        self._refresh_tg_status_only()
        tcfg = tg.load_tg_config()
        self.edit_tg_host.setText(str(tcfg.get("host", "127.0.0.1")))
        self.edit_tg_port.setText(str(tcfg.get("port", 1443)))
        self.edit_tg_secret.setText(str(tcfg.get("secret", "")))
        self.edit_tg_buf.setText(str(tcfg.get("buf_kb", 256)))
        self.edit_tg_pool.setText(str(tcfg.get("pool_size", 4)))
        autostart_reg, _ = tg.get_tg_autostart()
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
        self._refresh_tg_log()

    def refresh_all(self) -> None:
        zdir = self.cfg.zapret_dir
        self.refresh_status_only()

        # Strategies combo
        st = bk.get_status(zdir)
        strategies = bk.list_strategies(zdir)
        cur_sel = self.combo_strategy.currentText()
        self.combo_strategy.clear()
        self.combo_strategy.addItems(strategies)
        target_bat = f"{st.active_strategy}.bat" if st.active_strategy else cur_sel
        if target_bat in strategies:
            self.combo_strategy.setCurrentText(target_bat)

        # Settings 2.0
        yt_mode = bk.get_youtube_ws(zdir)
        self.pill_ytws.set_state(yt_mode, "ok" if yt_mode != "disabled" else "muted")
        if yt_mode in self.yt_radios:
            self.yt_radios[yt_mode].setChecked(True)

        ip_mode, ip_lines, _ = bk.get_ipset_info(zdir)
        self.pill_ipset.set_state(f"{ip_mode} ({ip_lines})", "info")
        if ip_mode in self.ip_radios:
            self.ip_radios[ip_mode].setChecked(True)

        gf = bk.get_game_filter(zdir)
        self.pill_gf.set_state(gf.mode, "ok" if gf.mode != "disabled" else "muted")
        if gf.mode in self.gf_radios:
            self.gf_radios[gf.mode].setChecked(True)
        self.edit_gf_tcp.setText(gf.tcp_range)
        self.edit_gf_udp.setText(gf.udp_range)
        self._update_game_filter_inputs_state()

        fakes = bk.get_active_fakes(zdir)
        self.combo_fake_discord.clear()
        self.combo_fake_game.clear()
        self.combo_fake_discord.addItems(fakes.available_fakes)
        self.combo_fake_game.addItems(fakes.available_fakes)
        if fakes.current_discord in fakes.available_fakes:
            self.combo_fake_discord.setCurrentText(fakes.current_discord)
        if fakes.current_game in fakes.available_fakes:
            self.combo_fake_game.setCurrentText(fakes.current_game)

        self.chk_auto_updates.setChecked(
            self.cfg.auto_check_updates and bk.get_check_updates(zdir)
        )

        # Lists
        self._loading_lists = True
        try:
            for fname, ed in self.list_editors.items():
                ed.setPlainText(bk.read_list_file(zdir, fname))
                self._set_list_dirty(fname, False)
        finally:
            self._loading_lists = False

        self._refresh_tg_tab()

    # ------------------------------------------------------------------ Service Actions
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
            if ans == QMessageBox.StandardButton.Yes:
                ok_copy, safe_path, copy_msg = bk.copy_zapret_to_safe_dir(self.cfg.zapret_dir)
                self.log(copy_msg)
                if not ok_copy:
                    QMessageBox.warning(self, "Ошибка копирования", copy_msg)
                    return
                self.cfg.zapret_dir = safe_path
                save_config(self.cfg)
                self.refresh_all()
                self.combo_strategy.setCurrentText(bat_name)

        self.log(f"Установка службы со стратегией {bat_name}...")

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.log(msg)
            if ok:
                self._settings_dirty = False
                self.banner_reinstall.hide()
                self.show_toast("Служба zapret установлена и запущена.", "ok")
            else:
                QMessageBox.warning(self, "Установка службы", msg)
            self.refresh_status_only()

        self._run_async(
            bk.install_service,
            _done,
            self.cfg.zapret_dir,
            bat_name,
            busy_btn=self.btn_install,
            busy_text="Установка...",
        )

    def _on_restart_service(self) -> None:
        if not self._ensure_admin_ui():
            return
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
            self.log("Возобновление службы zapret...")
            fn = bk.resume_service
        else:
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
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.selected_strategy:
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
        self.log("Удаление служб zapret и WinDivert...")

        def _done(res: tuple[bool, str]) -> None:
            _, msg = res
            self.log(msg)
            self.refresh_status_only()

        self._run_async(bk.remove_service, _done)

    # ------------------------------------------------------------------ Settings Actions
    def _on_save_youtube_ws(self) -> None:
        mode = next((m for m, rb in self.yt_radios.items() if rb.isChecked()), "ws-disorder")
        ok, msg = bk.set_youtube_ws(self.cfg.zapret_dir, mode)
        self.log(msg)
        if ok:
            self._settings_dirty = True
            self.banner_reinstall.show()
            self.refresh_status_only()
            self.pill_ytws.set_state(mode, "ok" if mode != "disabled" else "muted")
            self.show_toast(f"YouTube WS: {mode}. Переустановите службу для применения.", "info")

    def _on_save_ipset(self) -> None:
        mode = next((m for m, rb in self.ip_radios.items() if rb.isChecked()), "none")
        ok, msg = bk.set_ipset_mode(self.cfg.zapret_dir, mode)
        self.log(msg)
        if not ok:
            QMessageBox.warning(self, "IPSet", msg)
        else:
            self.show_toast(f"IPSet переключён в режим {mode}.", "ok")
        self.refresh_all()

    def _on_save_game_filter(self) -> None:
        mode = next((m for m, rb in self.gf_radios.items() if rb.isChecked()), "disabled")
        ok, msg = bk.set_game_filter(
            self.cfg.zapret_dir,
            mode,
            self.edit_gf_tcp.text(),
            self.edit_gf_udp.text(),
        )
        self.log(msg)
        if not ok:
            QMessageBox.warning(self, "Game Filter", msg)
            return
        self._settings_dirty = True
        self.banner_reinstall.show()
        self.refresh_status_only()
        self.pill_gf.set_state(mode, "ok" if mode != "disabled" else "muted")
        self.show_toast(f"Game Filter: {mode}. Переустановите службу для применения.", "info")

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
        self._loading_lists = True
        try:
            ed.setPlainText(bk.read_list_file(self.cfg.zapret_dir, filename))
            self._set_list_dirty(filename, False)
        finally:
            self._loading_lists = False
        if ok:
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

            self.diag_box.set_empty(len(items) == 0)
            self._found_conflicts = conflicts
            if conflicts:
                self.btn_fix_conflicts.setText(f"Удалить конфликты: {', '.join(conflicts)}")
                self.btn_fix_conflicts.show()
            else:
                self.btn_fix_conflicts.hide()
            self.log("Диагностика завершена.")

        self._run_async(
            bk.run_diagnostics,
            _done,
            self.cfg.zapret_dir,
            busy_btn=self.btn_diag,
            busy_text="Проверка...",
        )

    def _on_fix_timestamps(self) -> None:
        if not self._ensure_admin_ui():
            return
        ok, msg = bk.enable_tcp_timestamps()
        self.log(msg)
        self.show_toast(msg, "ok" if ok else "warn")
        self._on_run_diagnostics()

    def _on_fix_conflicts(self) -> None:
        if not self._ensure_admin_ui():
            return
        names = getattr(self, "_found_conflicts", [])
        if not names:
            return
        ok, msg = bk.remove_conflicting_services(names)
        self.log(msg)
        self.show_toast(msg, "ok" if ok else "warn")
        self._on_run_diagnostics()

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

    def _on_quick_test_from_home(self) -> None:
        self._switch_page(4)
        self._on_quick_test()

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
        ok, msg = bk.launch_ps1_tests(self.cfg.zapret_dir)
        self.log(msg)
        if not ok:
            QMessageBox.warning(self, "PowerShell тест", msg)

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
        self._run_async(
            bk.get_latest_release_info,
            lambda rel: self._apply_release_info(rel, silent=True),
            self.cfg.zapret_dir,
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
            busy_btn=self.btn_chk_ver,
            busy_text="Проверка...",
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

        self.btn_update_zapret.setEnabled(False)
        self.lbl_upd_result.setText(f"Скачивание и установка Zapret {rel.remote_version}...")
        self.log(f"Запуск автообновления Zapret до {rel.remote_version}...")

        def _done(res: tuple[bool, str]) -> None:
            ok, msg = res
            self.btn_update_zapret.setEnabled(True)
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
        ok, msg = tg.save_tg_config(form)
        self.log(msg)
        if not ok:
            QMessageBox.warning(self, "Настройки TG WS Proxy", msg)
            return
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
        self.log(f"Ссылка прокси скопирована в буфер обмена: {url}")
        self.show_toast("Ссылка tg://proxy скопирована в буфер обмена.", "ok")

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
            self.log(f"Найдена новая версия TG WS Proxy: v{rel.remote_version}.")
        else:
            self._pending_tg_release = None
            self.banner_tg_update.hide()
            if not silent:
                msg = f"Установлена актуальная версия TG WS Proxy: v{rel.local_version}"
                self.log(msg)
                self.show_toast(msg, "ok")
        self._refresh_nav_icons()

    def _auto_check_tg_updates_silent(self) -> None:
        if not self.cfg.tg_proxy_exe or not Path(self.cfg.tg_proxy_exe).is_file():
            return
        self._run_async(
            tg.get_latest_tg_release,
            lambda rel: self._apply_tg_release_info(rel, silent=True),
            self.cfg.tg_proxy_exe,
        )

    def _on_tg_check_updates(self) -> None:
        self.log("Проверка обновлений TG WS Proxy на GitHub...")
        self._run_async(
            tg.get_latest_tg_release,
            lambda rel: self._apply_tg_release_info(rel, silent=False),
            self.cfg.tg_proxy_exe,
            busy_btn=self.btn_tg_chk_upd,
            busy_text="Проверка...",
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
        ok, msg = bk.apply_hosts_missing_lines(self._pending_hosts_remote)
        self.lbl_upd_result.setText(msg)
        self.log(msg)
        if ok:
            self.btn_apply_hosts.hide()
            self.show_toast(msg, "ok")
        else:
            QMessageBox.warning(self, "Hosts", msg)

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
