from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Callable, Optional

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

logger = logging.getLogger(__name__)

# Obsidian palette
_BG_DARK = "#0E1117"
_BG_SURFACE = "#161B26"
_BG_ELEVATED = "#1C2331"
_BORDER = "#263042"
_TEXT = "#E6EAF2"
_TEXT_MUTED = "#8B97AD"
_ACCENT = "#3B7BFF"
_ACCENT_HOVER = "#4E89FF"
_ACCENT_PRESSED = "#2D68E6"
_OLD_TEXT = "#F59E0B"
_NEW_TEXT = "#34D399"
_DANGER = "#EF4444"
_DANGER_HOVER = "#DC2626"

_DIALOG_QSS = f"""
QDialog#PendingChangesDialog {{
    background-color: {_BG_DARK};
    color: {_TEXT};
}}
QDialog#PendingChangesDialog QLabel#PendingDialogTitle {{
    color: {_TEXT};
    font-size: 15px;
    font-weight: 600;
}}
QDialog#PendingChangesDialog QLabel#PendingDialogSubtitle {{
    color: {_TEXT_MUTED};
    font-size: 12px;
}}
QDialog#PendingChangesDialog QLabel#PendingEmptyLabel {{
    color: {_TEXT_MUTED};
    font-size: 13px;
    background-color: {_BG_SURFACE};
    border: 1px solid {_BORDER};
    border-radius: 8px;
    padding: 28px;
}}
QDialog#PendingChangesDialog QTableWidget#PendingChangesTable {{
    background-color: {_BG_SURFACE};
    color: {_TEXT};
    border: 1px solid {_BORDER};
    border-radius: 8px;
    gridline-color: {_BORDER};
    outline: 0;
    font-size: 12px;
}}
QDialog#PendingChangesDialog QTableWidget#PendingChangesTable::item {{
    padding: 6px 10px;
    border-bottom: 1px solid {_BORDER};
}}
QDialog#PendingChangesDialog QHeaderView::section {{
    background-color: {_BG_ELEVATED};
    color: {_TEXT_MUTED};
    border: none;
    border-bottom: 1px solid {_BORDER};
    padding: 7px 10px;
    font-size: 11px;
    font-weight: 600;
}}
QDialog#PendingChangesDialog QPushButton {{
    background-color: {_BG_SURFACE};
    color: {_TEXT};
    border: 1px solid {_BORDER};
    border-radius: 6px;
    padding: 6px 14px;
    font-size: 12px;
    font-weight: 500;
}}
QDialog#PendingChangesDialog QPushButton:hover {{
    background-color: {_BG_ELEVATED};
    border-color: #36445C;
}}
QDialog#PendingChangesDialog QPushButton:disabled {{
    color: #526077;
    background-color: #12161F;
    border-color: #1D2533;
}}
QDialog#PendingChangesDialog QPushButton#PendingApplyAllBtn {{
    background-color: {_ACCENT};
    color: #FFFFFF;
    border: 1px solid {_ACCENT};
    font-weight: 600;
}}
QDialog#PendingChangesDialog QPushButton#PendingApplyAllBtn:hover {{
    background-color: {_ACCENT_HOVER};
    border-color: {_ACCENT_HOVER};
}}
QDialog#PendingChangesDialog QPushButton#PendingApplyAllBtn:pressed {{
    background-color: {_ACCENT_PRESSED};
}}
QDialog#PendingChangesDialog QPushButton#PendingApplyAllBtn:disabled {{
    background-color: #1E2A44;
    border-color: #243352;
    color: #6E82A6;
}}
QDialog#PendingChangesDialog QPushButton#PendingRollbackAllBtn:hover {{
    border-color: {_DANGER};
    color: #FCA5A5;
}}
QDialog#PendingChangesDialog QPushButton#PendingRowRollbackBtn {{
    background-color: transparent;
    color: {_TEXT_MUTED};
    border: 1px solid {_BORDER};
    border-radius: 5px;
    padding: 3px 10px;
    font-size: 11px;
}}
QDialog#PendingChangesDialog QPushButton#PendingRowRollbackBtn:hover {{
    border-color: {_DANGER};
    color: #FCA5A5;
    background-color: rgba(239, 68, 68, 0.12);
}}
"""

_BAR_QSS = f"""
QFrame#PendingChangesBar {{
    background-color: {_BG_SURFACE};
    border: 1px solid #2A3B5C;
    border-radius: 8px;
}}
QFrame#PendingChangesBar QLabel#PendingBarDot {{
    background-color: {_ACCENT};
    border-radius: 4px;
    min-width: 8px;
    max-width: 8px;
    min-height: 8px;
    max-height: 8px;
}}
QFrame#PendingChangesBar QLabel#PendingBarLabel {{
    color: {_TEXT};
    font-size: 12px;
    font-weight: 600;
    background: transparent;
    border: none;
}}
QFrame#PendingChangesBar QPushButton#PendingBarDetailsBtn {{
    background-color: {_BG_ELEVATED};
    color: {_TEXT};
    border: 1px solid {_BORDER};
    border-radius: 6px;
    padding: 5px 8px;
    font-size: 11px;
    font-weight: 500;
}}
QFrame#PendingChangesBar QPushButton#PendingBarDetailsBtn:hover {{
    background-color: #242D3F;
    border-color: #36445C;
}}
QFrame#PendingChangesBar QPushButton#PendingBarApplyBtn {{
    background-color: {_ACCENT};
    color: #FFFFFF;
    border: 1px solid {_ACCENT};
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 11px;
    font-weight: 600;
}}
QFrame#PendingChangesBar QPushButton#PendingBarApplyBtn:hover {{
    background-color: {_ACCENT_HOVER};
    border-color: {_ACCENT_HOVER};
}}
QFrame#PendingChangesBar QPushButton#PendingBarApplyBtn:pressed {{
    background-color: {_ACCENT_PRESSED};
}}
QFrame#PendingChangesBar QPushButton#PendingBarRollbackBtn {{
    background-color: transparent;
    color: {_TEXT_MUTED};
    border: 1px solid transparent;
    border-radius: 4px;
    padding: 0px;
    font-size: 12px;
    font-weight: 600;
    min-width: 22px;
    max-width: 22px;
    min-height: 22px;
    max-height: 22px;
}}
QFrame#PendingChangesBar QPushButton#PendingBarRollbackBtn:hover {{
    color: #FCA5A5;
    background-color: rgba(239, 68, 68, 0.16);
    border-color: rgba(239, 68, 68, 0.35);
}}
"""


def format_pending_count(n: int) -> str:
    """Format count of pending changes with Russian pluralization."""
    n_abs = abs(n)
    mod100 = n_abs % 100
    mod10 = n_abs % 10
    if 11 <= mod100 <= 14:
        word = "правок"
    elif mod10 == 1:
        word = "правка"
    elif 2 <= mod10 <= 4:
        word = "правки"
    else:
        word = "правок"
    return f"{n} {word}"


def _waiting_verb(n: int) -> str:
    n_abs = abs(n)
    if n_abs % 10 == 1 and n_abs % 100 != 11:
        return "ждёт"
    return "ждут"


@dataclass
class PendingChange:
    """Represents a single staged configuration change («было → стало»)."""

    key: str
    label: str
    old_display: str
    new_display: str
    apply_fn: Callable[[], tuple[bool, str]]
    rollback_fn: Optional[Callable[[], None]] = None
    needs_zapret_restart: bool = True
    needs_vpn_restart: bool = False


class PendingChangeManager(QObject):
    """Tracks staged changes, supports rollback and one-click batch apply."""

    changed = Signal(int)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._items: dict[str, PendingChange] = {}

    def stage(self, change: PendingChange) -> None:
        """Stage a change, deduplicating by key while preserving original old/rollback."""
        existing = self._items.get(change.key)
        if existing is None:
            if change.new_display == change.old_display:
                return
            self._items[change.key] = PendingChange(
                key=change.key,
                label=change.label,
                old_display=change.old_display,
                new_display=change.new_display,
                apply_fn=change.apply_fn,
                rollback_fn=change.rollback_fn,
                needs_zapret_restart=change.needs_zapret_restart,
                needs_vpn_restart=change.needs_vpn_restart,
            )
            self.changed.emit(len(self._items))
            return

        if change.new_display == existing.old_display:
            del self._items[change.key]
            self.changed.emit(len(self._items))
            return

        existing.label = change.label
        existing.new_display = change.new_display
        existing.apply_fn = change.apply_fn
        existing.needs_zapret_restart = change.needs_zapret_restart
        existing.needs_vpn_restart = change.needs_vpn_restart
        self.changed.emit(len(self._items))

    def remove(self, key: str) -> None:
        """Remove a staged change without invoking its rollback callback."""
        if key in self._items:
            del self._items[key]
            self.changed.emit(len(self._items))

    def clear(self) -> None:
        """Clear all staged changes without invoking rollback callbacks."""
        if self._items:
            self._items.clear()
            self.changed.emit(0)

    def items(self) -> list[PendingChange]:
        """Return a snapshot list of staged changes in insertion order."""
        return list(self._items.values())

    def count(self) -> int:
        return len(self._items)

    def has_pending(self) -> bool:
        return bool(self._items)

    def rollback_one(self, key: str) -> None:
        """Remove a single staged change and safely invoke its rollback callback."""
        item = self._items.pop(key, None)
        if item is None:
            return
        if item.rollback_fn is not None:
            try:
                item.rollback_fn()
            except Exception:
                logger.exception("Failed to roll back pending change '%s'", item.key)
        self.changed.emit(len(self._items))

    def rollback_all(self) -> None:
        """Snapshot changes in reverse order, clear them, roll each back safely, emit changed(0)."""
        snapshot = list(reversed(self._items.values()))
        self._items.clear()
        for item in snapshot:
            if item.rollback_fn is not None:
                try:
                    item.rollback_fn()
                except Exception:
                    logger.exception("Failed to roll back pending change '%s'", item.key)
        self.changed.emit(0)

    def apply_all(self) -> tuple[bool, list[str], bool, bool]:
        """Apply all staged changes in order.

        Successfully applied items are removed; failed items stay staged.
        Returns ``(all_ok, messages, needs_zapret_restart, needs_vpn_restart)``.
        """
        snapshot = list(self._items.values())
        if not snapshot:
            return (True, [], False, False)

        all_ok = True
        messages: list[str] = []
        needs_zapret = False
        needs_vpn = False
        succeeded_keys: list[str] = []

        for item in snapshot:
            try:
                ok, msg = item.apply_fn()
            except Exception as exc:
                logger.exception("Failed to apply pending change '%s'", item.key)
                ok, msg = False, str(exc)

            if msg:
                messages.append(msg)
            elif not ok:
                messages.append(f"Не удалось применить: {item.label}")

            if ok:
                succeeded_keys.append(item.key)
                if item.needs_zapret_restart:
                    needs_zapret = True
                if item.needs_vpn_restart:
                    needs_vpn = True
            else:
                all_ok = False

        for key in succeeded_keys:
            self._items.pop(key, None)

        self.changed.emit(len(self._items))
        return (all_ok, messages, needs_zapret, needs_vpn)


class PendingChangesDialog(QDialog):
    """Obsidian dark-themed dialog listing staged «было → стало» changes."""

    apply_requested = Signal()

    def __init__(
        self,
        manager: PendingChangeManager,
        parent: QWidget | None = None,
        on_apply: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__(parent)
        self._manager = manager
        self._on_apply = on_apply
        self._connected = False

        self.setObjectName("PendingChangesDialog")
        self.setWindowTitle("Ожидающие изменения")
        self.setMinimumWidth(620)
        self.resize(700, 420)
        self.setStyleSheet(_DIALOG_QSS)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        header = QVBoxLayout()
        header.setSpacing(2)
        self.title_label = QLabel("Ожидающие изменения")
        self.title_label.setObjectName("PendingDialogTitle")
        self.subtitle_label = QLabel("")
        self.subtitle_label.setObjectName("PendingDialogSubtitle")
        header.addWidget(self.title_label)
        header.addWidget(self.subtitle_label)
        root.addLayout(header)

        self.table = QTableWidget(0, 4, self)
        self.table.setObjectName("PendingChangesTable")
        self.table.setHorizontalHeaderLabels(["Параметр", "Было", "Стало", ""])
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.table.setShowGrid(False)
        self.table.setWordWrap(True)

        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(3, 108)
        root.addWidget(self.table, 1)

        self.empty_label = QLabel("Нет ожидающих изменений")
        self.empty_label.setObjectName("PendingEmptyLabel")
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        root.addWidget(self.empty_label, 1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self.rollback_all_btn = QPushButton("Откатить всё")
        self.rollback_all_btn.setObjectName("PendingRollbackAllBtn")
        self.rollback_all_btn.clicked.connect(self._manager.rollback_all)

        self.apply_all_btn = QPushButton("Применить всё")
        self.apply_all_btn.setObjectName("PendingApplyAllBtn")
        self.apply_all_btn.clicked.connect(self._handle_apply_all)

        self.close_btn = QPushButton("Закрыть")
        self.close_btn.clicked.connect(self.reject)

        btn_row.addWidget(self.rollback_all_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(self.close_btn)
        btn_row.addWidget(self.apply_all_btn)
        root.addLayout(btn_row)

        self._manager.changed.connect(self._on_manager_changed)
        self._connected = True
        self.refresh()

    def _on_manager_changed(self, _count: int) -> None:
        self.refresh()

    def _disconnect_manager(self) -> None:
        if self._connected:
            try:
                self._manager.changed.disconnect(self._on_manager_changed)
            except (RuntimeError, TypeError):
                pass
            self._connected = False

    def done(self, result: int) -> None:
        self._disconnect_manager()
        super().done(result)

    def _handle_apply_all(self) -> None:
        self.apply_requested.emit()
        if self._on_apply is not None:
            self._on_apply()
        self.accept()

    def refresh(self) -> None:
        """Rebuild the table and button states from the manager."""
        changes = self._manager.items()
        count = len(changes)
        has_items = count > 0

        if has_items:
            self.subtitle_label.setText(
                f"{format_pending_count(count)} {_waiting_verb(count)} применения"
            )
        else:
            self.subtitle_label.setText("Все изменения применены или отменены")

        self.table.setVisible(has_items)
        self.empty_label.setVisible(not has_items)
        self.rollback_all_btn.setEnabled(has_items)
        self.apply_all_btn.setEnabled(has_items)

        self.table.setRowCount(count)
        for row, ch in enumerate(changes):
            param_item = QTableWidgetItem(ch.label)
            param_item.setForeground(QColor(_TEXT))

            old_item = QTableWidgetItem(ch.old_display)
            old_item.setForeground(QColor(_OLD_TEXT))

            new_item = QTableWidgetItem(ch.new_display)
            new_item.setForeground(QColor(_NEW_TEXT))

            self.table.setItem(row, 0, param_item)
            self.table.setItem(row, 1, old_item)
            self.table.setItem(row, 2, new_item)

            rb_btn = QPushButton("Откатить")
            rb_btn.setObjectName("PendingRowRollbackBtn")
            rb_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            rb_btn.clicked.connect(lambda _checked=False, k=ch.key: self._manager.rollback_one(k))

            cell_widget = QWidget(self.table)
            cell_layout = QHBoxLayout(cell_widget)
            cell_layout.setContentsMargins(6, 4, 6, 4)
            cell_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
            cell_layout.addWidget(rb_btn)
            self.table.setCellWidget(row, 3, cell_widget)
            self.table.setRowHeight(row, 38)


class PendingChangesBar(QFrame):
    """Compact Obsidian-styled sidebar widget for the bottom of a ~250px sidebar."""

    apply_requested = Signal()

    def __init__(
        self,
        manager: PendingChangeManager,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._manager = manager

        self.setObjectName("PendingChangesBar")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setStyleSheet(_BAR_QSS)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(10, 8, 10, 8)
        outer.setSpacing(7)

        top_row = QHBoxLayout()
        top_row.setContentsMargins(0, 0, 0, 0)
        top_row.setSpacing(7)

        self.dot_label = QLabel(self)
        self.dot_label.setObjectName("PendingBarDot")
        top_row.addWidget(self.dot_label, 0, Qt.AlignmentFlag.AlignVCenter)

        self.count_label = QLabel("", self)
        self.count_label.setObjectName("PendingBarLabel")
        self.count_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        top_row.addWidget(self.count_label, 1)

        self.rollback_btn = QPushButton("✕", self)
        self.rollback_btn.setObjectName("PendingBarRollbackBtn")
        self.rollback_btn.setToolTip("Откатить всё")
        self.rollback_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.rollback_btn.clicked.connect(self._manager.rollback_all)
        top_row.addWidget(self.rollback_btn, 0, Qt.AlignmentFlag.AlignVCenter)

        outer.addLayout(top_row)

        btn_row = QHBoxLayout()
        btn_row.setContentsMargins(0, 0, 0, 0)
        btn_row.setSpacing(6)

        self.details_btn = QPushButton("Детали", self)
        self.details_btn.setObjectName("PendingBarDetailsBtn")
        self.details_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.details_btn.clicked.connect(self.open_details)

        self.apply_btn = QPushButton("Применить", self)
        self.apply_btn.setObjectName("PendingBarApplyBtn")
        self.apply_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.apply_btn.clicked.connect(self.apply_requested.emit)

        btn_row.addWidget(self.details_btn, 1)
        btn_row.addWidget(self.apply_btn, 1)
        outer.addLayout(btn_row)

        self._manager.changed.connect(self._on_manager_changed)
        self.refresh()

    def _on_manager_changed(self, _count: int) -> None:
        self.refresh()

    def refresh(self) -> None:
        count = self._manager.count()
        self.setVisible(count > 0)
        if count > 0:
            self.count_label.setText(f"{format_pending_count(count)} {_waiting_verb(count)}")
        else:
            self.count_label.setText("")

    def open_details(self) -> int:
        """Open PendingChangesDialog for inspecting, rolling back, or applying changes."""
        dlg = PendingChangesDialog(self._manager, parent=self)
        dlg.apply_requested.connect(self.apply_requested.emit)
        return dlg.exec()
