from __future__ import annotations

import threading

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QCloseEvent, QColor
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from . import backend as bk

_ORPHAN_WORKERS: list[QThread] = []


def _detach_running_thread(thread: QThread) -> None:
    """Keep a running QThread referenced until it finishes so Qt never aborts on GC."""
    if thread not in _ORPHAN_WORKERS:
        _ORPHAN_WORKERS.append(thread)

    def _on_orphan_done() -> None:
        if thread in _ORPHAN_WORKERS:
            _ORPHAN_WORKERS.remove(thread)
        thread.deleteLater()

    thread.finished.connect(_on_orphan_done)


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
        self.launch_ps1_requested: bool = False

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

        mode_row = QVBoxLayout()
        mode_row.setSpacing(6)
        self.rb_quick = QRadioButton("Быстрый подбор (топ-10 стратегий, ~40 сек)")
        self.rb_quick.setChecked(True)
        self.rb_full = QRadioButton("Полный подбор (все 24 стратегии, ~2–3 мин)")
        self.rb_ps1 = QRadioButton("Консольный тест Flowseal (PowerShell / DPI 16–20)")
        mode_row.addWidget(self.rb_quick)
        mode_row.addWidget(self.rb_full)
        mode_row.addWidget(self.rb_ps1)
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
        if self.rb_ps1.isChecked():
            self.launch_ps1_requested = True
            self.accept()
            return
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

    def _stop_worker_safely(self, timeout_ms: int = 6000) -> None:
        worker = self._worker
        if worker is None:
            return
        if worker.isRunning():
            self._cancel_ev.set()
            try:
                worker.step_done.disconnect()
            except Exception:
                pass
            try:
                worker.finished_bench.disconnect()
            except Exception:
                pass
            if not worker.wait(timeout_ms) and worker.isRunning():
                _detach_running_thread(worker)
                self._worker = None
                return
        self._worker = None

    def reject(self) -> None:
        self._stop_worker_safely()
        super().reject()

    def accept(self) -> None:
        self._stop_worker_safely()
        super().accept()

    def closeEvent(self, event: QCloseEvent) -> None:
        self._stop_worker_safely()
        super().closeEvent(event)
