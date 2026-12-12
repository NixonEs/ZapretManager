from pathlib import Path

import psutil
from PySide6.QtCore import QFileInfo, Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QFileIconProvider,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from .interface_text import tr


class NumericItem(QTableWidgetItem):
    def __init__(self, value, label):
        super().__init__(label)
        self.setData(Qt.ItemDataRole.UserRole, value)
        self.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

    def __lt__(self, other):
        return self.data(Qt.ItemDataRole.UserRole) < other.data(Qt.ItemDataRole.UserRole)


class ProcessPicker(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle(tr("Запущенные приложения"))
        self.resize(840, 535)
        self.setMinimumSize(660, 385)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)
        top = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setMinimumHeight(40)
        self.search.setPlaceholderText(tr("Поиск по имени, PID или пути"))
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.filter)
        top.addWidget(self.search, 1)
        refresh = QPushButton(tr("Обновить список"))
        refresh.clicked.connect(self.refresh)
        top.addWidget(refresh)
        layout.addLayout(top)
        table = self.table = QTableWidget(0, 4)
        table.setHorizontalHeaderLabels([tr(k) for k in ("Процесс", "Экземпляры", "Память", "Путь к EXE")])
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        table.setAlternatingRowColors(True)
        table.verticalHeader().hide()
        table.verticalHeader().setDefaultSectionSize(38)
        table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        table.setColumnWidth(1, 100)
        table.setColumnWidth(2, 104)
        table.itemSelectionChanged.connect(self.update_selection)
        table.itemDoubleClicked.connect(lambda _: self.accept())
        layout.addWidget(table, 1)
        footer = QHBoxLayout()
        self.count = QLabel()
        footer.addWidget(self.count, 1)
        cancel = QPushButton(tr("Отмена"))
        cancel.clicked.connect(self.reject)
        self.add = QPushButton(tr("Добавить выбранные"))
        self.add.setObjectName("PrimaryBtn")
        self.add.clicked.connect(self.accept)
        footer.addWidget(cancel)
        footer.addWidget(self.add)
        layout.addLayout(footer)
        self.icons = QFileIconProvider()
        self.refresh()
        self.search.setFocus()

    def selection(self):
        return [
            self.table.item(index.row(), 0).text()
            for index in self.table.selectionModel().selectedRows()
            if not self.table.isRowHidden(index.row())
        ]

    def refresh(self):
        selected = set(self.selection())
        groups = {}
        for proc in psutil.process_iter(["name", "exe", "memory_info"], ad_value=None):
            data = proc.info
            name = data["name"] or ""
            if not name.lower().endswith(".exe"):
                continue
            group = groups.setdefault(name.casefold(), [name, set(), [], 0])
            group[2].append(proc.pid)
            if data["exe"]:
                group[1].add(data["exe"])
            if data["memory_info"]:
                group[3] += data["memory_info"].rss
        self.table.setSortingEnabled(False)
        self.table.clearContents()
        self.table.setRowCount(len(groups))
        for row, (name, paths, pids, rss) in enumerate(sorted(groups.values(), key=lambda g: g[0].casefold())):
            paths = sorted(paths, key=str.casefold)
            original = paths[0] if paths else ""
            file_item = QTableWidgetItem(name)
            file_item.setData(Qt.ItemDataRole.UserRole, " ".join(str(pid) for pid in pids))
            file_item.setToolTip("PID: " + ", ".join(str(pid) for pid in pids))
            icon = (
                self.icons.icon(QFileInfo(original))
                if original and Path(original).is_file()
                else self.icons.icon(QFileIconProvider.IconType.File)
            )
            file_item.setIcon(icon)
            path_item = QTableWidgetItem(original or tr("Недоступен"))
            path_item.setToolTip("\n".join(paths))
            self.table.setItem(row, 0, file_item)
            self.table.setItem(row, 1, NumericItem(len(pids), str(len(pids))))
            self.table.setItem(row, 2, NumericItem(rss, f"{rss / 1048576:.1f} {tr('МБ')}"))
            self.table.setItem(row, 3, path_item)
            if name in selected:
                self.table.selectionModel().select(
                    self.table.model().index(row, 0),
                    self.table.selectionModel().SelectionFlag.Select
                    | self.table.selectionModel().SelectionFlag.Rows,
                )
        self.table.setSortingEnabled(True)
        self.filter(self.search.text())

    def filter(self, text):
        for row in range(self.table.rowCount()):
            app = self.table.item(row, 0)
            path = self.table.item(row, 3)
            searchable = f"{app.text()} {app.data(Qt.ItemDataRole.UserRole)} {path.toolTip()}".casefold()
            self.table.setRowHidden(row, not all(word in searchable for word in text.casefold().split()))
        self.update_selection()

    def update_selection(self):
        count = len(self.selection())
        self.count.setText(f"{tr('Выбрано')} · {count}")
        self.add.setEnabled(count > 0)
