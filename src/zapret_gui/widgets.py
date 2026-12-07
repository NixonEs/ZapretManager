from __future__ import annotations

from typing import Any, Callable

from PySide6.QtCore import QSize, Qt, QThread, QTimer, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from .help_content import TOOLTIPS
from .theme import create_nav_icon


class WorkerThread(QThread):
    finished_ok = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        super().__init__()
        self._fn = fn
        self._args = args
        self._kwargs = kwargs

    def run(self) -> None:
        try:
            res = self._fn(*self._args, **self._kwargs)
            self.finished_ok.emit(res)
        except Exception as exc:
            self.failed.emit(str(exc))


class InfoButton(QToolButton):
    def __init__(self, topic_key: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("InfoBtn")
        self.setText("?")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._topic_key = topic_key
        title, body = TOOLTIPS.get(topic_key, ("Справка", "Описание отсутствует."))
        self._title = title
        self._body = body
        self.setToolTip(f"<b>{title}</b><br>{body.splitlines()[0]}")
        self.clicked.connect(self._show_dialog)

    def _show_dialog(self) -> None:
        box = QMessageBox(self.window())
        box.setWindowTitle(self._title)
        box.setIcon(QMessageBox.Icon.Information)
        box.setText(self._title)
        box.setInformativeText(self._body)
        box.setStandardButtons(QMessageBox.StandardButton.Ok)
        box.exec()


class Card(QFrame):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.root = QVBoxLayout(self)
        self.root.setContentsMargins(18, 16, 18, 16)
        self.root.setSpacing(12)

    def add_header(
        self,
        title: str,
        subtitle: str = "",
        topic_key: str | None = None,
        right_widget: QWidget | None = None,
    ) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(8)
        lbl = QLabel(title)
        lbl.setObjectName("SectionTitle")
        row.addWidget(lbl)
        if topic_key:
            row.addWidget(InfoButton(topic_key, self))
        row.addStretch()
        if right_widget is not None:
            row.addWidget(right_widget)
        self.root.addLayout(row)

        if subtitle:
            sub = QLabel(subtitle)
            sub.setObjectName("MutedText")
            sub.setWordWrap(True)
            self.root.addWidget(sub)
        return row


class StatusPill(QLabel):
    STYLES = {
        "ok": ("#153325", "#22C55E", "#86EFAC", "●"),
        "warn": ("#382B14", "#F59E0B", "#FDE68A", "▲"),
        "error": ("#3B191E", "#EF4444", "#FCA5A5", "✕"),
        "info": ("#1B2A4A", "#5B8CFF", "#BFDBFE", "●"),
        "muted": ("#1D2230", "#4B5568", "#9CA8BE", "●"),
    }

    def __init__(
        self,
        text: str = "",
        kind: str = "muted",
        parent: QWidget | None = None,
        min_width: int = 0,
    ) -> None:
        super().__init__(text, parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        if min_width > 0:
            self.setMinimumWidth(min_width)
        self.set_state(text, kind)

    def set_state(self, text: str, kind: str) -> None:
        bg, border, fg, glyph = self.STYLES.get(kind, self.STYLES["muted"])
        clean = text.strip()
        self.setText(f"{glyph} {clean}" if clean else glyph)
        self.setStyleSheet(
            f"background-color: {bg}; border: 1px solid {border}; color: {fg}; "
            "border-radius: 10px; padding: 3px 10px; font-size: 11px; font-weight: 600;"
        )


class ToastBanner(QFrame):
    """Non-blocking bottom-right notification toast."""

    KIND_ACCENTS = {
        "ok": ("#22C55E", "#193327", "#86EFAC"),
        "info": ("#3B7BFF", "#1B2A48", "#BFDBFE"),
        "warn": ("#F59E0B", "#362B16", "#FDE68A"),
        "error": ("#EF4444", "#381B21", "#FCA5A5"),
    }

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setObjectName("ToastFrame")
        self.setMinimumWidth(280)
        self.setMaximumWidth(460)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 10, 10, 10)
        lay.setSpacing(10)

        self._dot = QLabel("●")
        self._dot.setAlignment(Qt.AlignmentFlag.AlignTop)
        lay.addWidget(self._dot)

        self._lbl = QLabel("")
        self._lbl.setWordWrap(True)
        self._lbl.setStyleSheet("font-size: 12px; color: #F1F5F9; font-weight: 500;")
        lay.addWidget(self._lbl, 1)

        btn_close = QToolButton()
        btn_close.setText("×")
        btn_close.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_close.setStyleSheet(
            "QToolButton { background: transparent; border: none; color: #9CA8BE; "
            "font-size: 16px; font-weight: 700; padding: 0 4px; }"
            "QToolButton:hover { color: #FFFFFF; }"
        )
        btn_close.clicked.connect(self.hide)
        lay.addWidget(btn_close, 0, Qt.AlignmentFlag.AlignTop)

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.hide)
        self.hide()

    def show_toast(self, message: str, kind: str = "info", duration_ms: int = 3400) -> None:
        accent, border_bg, fg = self.KIND_ACCENTS.get(kind, self.KIND_ACCENTS["info"])
        self.setStyleSheet(
            f"QFrame#ToastFrame {{ background-color: #192132; border: 1px solid {border_bg}; "
            f"border-left: 4px solid {accent}; border-radius: 10px; }}"
        )
        self._dot.setStyleSheet(f"color: {fg}; font-size: 12px; padding-top: 1px;")
        self._lbl.setText(message)
        self.adjustSize()
        self.reposition()
        self.show()
        self.raise_()
        if duration_ms > 0:
            self._timer.start(duration_ms)
        else:
            self._timer.stop()

    def reposition(self) -> None:
        p = self.parentWidget()
        if p is None:
            return
        self.adjustSize()
        margin = 20
        x = max(margin, p.width() - self.width() - margin)
        y = max(margin, p.height() - self.height() - margin)
        self.move(x, y)


class CollapsibleSection(QWidget):
    """Expandable/collapsible section with chevron indicator, collapsed by default."""

    def __init__(self, title: str, expanded: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._title = title
        self._expanded = expanded

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(8)

        self.toggle_btn = QPushButton(title)
        self.toggle_btn.setObjectName("CollapseBtn")
        self.toggle_btn.setCheckable(True)
        self.toggle_btn.setChecked(expanded)
        self.toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_btn.setIconSize(QSize(16, 16))
        self.toggle_btn.toggled.connect(self.set_expanded)
        root.addWidget(self.toggle_btn)

        self.content = QWidget()
        self.content_layout = QVBoxLayout(self.content)
        self.content_layout.setContentsMargins(2, 4, 2, 2)
        self.content_layout.setSpacing(10)
        root.addWidget(self.content)

        self.set_expanded(expanded)

    def set_expanded(self, expanded: bool) -> None:
        self._expanded = expanded
        self.content.setVisible(expanded)
        icon_name = "chevron_down" if expanded else "chevron_right"
        self.toggle_btn.setIcon(create_nav_icon(icon_name, "#9CA8BE", 16))
        if self.toggle_btn.isChecked() != expanded:
            self.toggle_btn.setChecked(expanded)


class MetricTile(QFrame):
    """Compact KPI tile for live stats."""

    def __init__(self, label: str, value: str = "—", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("MetricTile")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 10, 12, 10)
        lay.setSpacing(3)

        self.lbl_title = QLabel(label)
        self.lbl_title.setObjectName("MetricLabel")
        self.lbl_value = QLabel(value)
        self.lbl_value.setObjectName("MetricValue")

        lay.addWidget(self.lbl_title)
        lay.addWidget(self.lbl_value)

    def set_value(self, value: str, accent: str | None = None) -> None:
        self.lbl_value.setText(value)
        if accent:
            self.lbl_value.setStyleSheet(f"font-size: 16px; font-weight: 700; color: {accent};")
        else:
            self.lbl_value.setStyleSheet("font-size: 16px; font-weight: 700; color: #F8FAFC;")


class TableWithEmptyState(QWidget):
    """Stacks an empty-state placeholder cleanly over a QTableWidget until populated."""

    def __init__(
        self,
        columns: list[str],
        empty_text: str,
        min_height: int = 190,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.stack = QStackedWidget(self)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.stack)

        self.empty_label = QLabel(empty_text)
        self.empty_label.setObjectName("EmptyState")
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_label.setWordWrap(True)
        self.empty_label.setMinimumHeight(min_height)

        self.table = QTableWidget(0, len(columns))
        self.table.setHorizontalHeaderLabels(columns)
        self.table.setMinimumHeight(min_height)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)

        self.stack.addWidget(self.empty_label)
        self.stack.addWidget(self.table)
        self.set_empty(True)

    def set_empty(self, empty: bool) -> None:
        self.stack.setCurrentIndex(0 if empty else 1)
