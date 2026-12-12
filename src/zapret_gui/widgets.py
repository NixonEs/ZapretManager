from __future__ import annotations

import math
from typing import Any, Callable, Optional

from PySide6.QtCore import QPoint, QPointF, QRect, QRectF, QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import (
    QColor,
    QFontMetrics,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPolygonF,
    QRadialGradient,
)
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLayout,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QTableWidget,
    QTextEdit,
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
        "ok": ("#0F2B23", "#10B981", "#6EE7B7", "●"),
        "warn": ("#332510", "#F59E0B", "#FDE68A", "▲"),
        "error": ("#35161B", "#EF4444", "#FCA5A5", "✕"),
        "info": ("#0E262E", "#06B6D4", "#67E8F9", "●"),
        "muted": ("#171C24", "#3E4A5C", "#8B97A8", "●"),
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


class ModeChip(QLabel):
    STYLES = {
        "neutral": ("#161C25", "#263142", "#C7D2E0"),
        "ok": ("#0E2720", "#1E5C47", "#6EE7B7"),
        "cyan": ("#0E242B", "#1C596B", "#67E8F9"),
        "warn": ("#2D2110", "#6B4B1A", "#FCD34D"),
        "error": ("#2F1519", "#6E2831", "#FCA5A5"),
    }

    def __init__(self, text: str = "", accent: str = "neutral", parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setObjectName("ModeChip")
        self.set_chip(text, accent)

    def set_chip(self, text: str, accent: str = "neutral") -> None:
        bg, border, fg = self.STYLES.get(accent, self.STYLES["neutral"])
        self.setText(text)
        self.setStyleSheet(
            f"background-color: {bg}; border: 1px solid {border}; color: {fg}; "
            "border-radius: 8px; padding: 3px 8px; font-size: 11px; font-weight: 500;"
        )


class FlowLayout(QLayout):
    """Minimal wrapping layout so chip bars never force horizontal overflow."""

    def __init__(self, h_spacing: int = 6, v_spacing: int = 6, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._items: list[Any] = []
        self._h_space = h_spacing
        self._v_space = v_spacing
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item: Any) -> None:
        self._items.append(item)

    def count(self) -> int:
        return len(self._items)

    def itemAt(self, index: int) -> Any:
        return self._items[index] if 0 <= index < len(self._items) else None

    def takeAt(self, index: int) -> Any:
        return self._items.pop(index) if 0 <= index < len(self._items) else None

    def expandingDirections(self) -> Qt.Orientation:
        return Qt.Orientation(0)

    def hasHeightForWidth(self) -> bool:
        return True

    def heightForWidth(self, width: int) -> int:
        return self._do_layout(QRect(0, 0, max(1, width), 0), test_only=True)

    def setGeometry(self, rect: QRect) -> None:
        super().setGeometry(rect)
        self._do_layout(rect, test_only=False)

    def sizeHint(self) -> QSize:
        return self.minimumSize()

    def minimumSize(self) -> QSize:
        size = QSize()
        for item in self._items:
            size = size.expandedTo(item.minimumSize())
        m = self.contentsMargins()
        return size + QSize(m.left() + m.right(), m.top() + m.bottom())

    def _do_layout(self, rect: QRect, test_only: bool) -> int:
        m = self.contentsMargins()
        effective = rect.adjusted(m.left(), m.top(), -m.right(), -m.bottom())
        x = effective.x()
        y = effective.y()
        line_h = 0
        for item in self._items:
            sz = item.sizeHint()
            next_x = x + sz.width() + self._h_space
            if next_x - self._h_space > effective.right() + 1 and line_h > 0:
                x = effective.x()
                y += line_h + self._v_space
                next_x = x + sz.width() + self._h_space
                line_h = 0
            if not test_only:
                item.setGeometry(QRect(QPoint(x, y), sz))
            x = next_x
            line_h = max(line_h, sz.height())
        return y + line_h - rect.y() + m.bottom()


class ToggleSwitch(QCheckBox):
    """Pill-shaped modern toggle switch drop-in compatible with QCheckBox."""

    TRACK_W = 40
    TRACK_H = 22
    GAP = 10

    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def sizeHint(self) -> QSize:
        fm = QFontMetrics(self.font())
        txt = self.text()
        if txt:
            w = self.TRACK_W + self.GAP + fm.horizontalAdvance(txt) + 6
        else:
            w = self.TRACK_W + 4
        h = max(self.TRACK_H + 4, fm.height() + 6)
        return QSize(w, h)

    def minimumSizeHint(self) -> QSize:
        return self.sizeHint()

    def hitButton(self, pos: Any) -> bool:
        return self.rect().contains(pos)

    def paintEvent(self, _event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        enabled = self.isEnabled()
        checked = self.isChecked()
        hover = self.underMouse()
        focused = self.hasFocus()

        ty = (self.height() - self.TRACK_H) / 2.0
        track = QRectF(2.0, ty, float(self.TRACK_W), float(self.TRACK_H))

        if focused and enabled:
            p.setPen(QPen(QColor("#22D3EE"), 1.3))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(track.adjusted(-2.0, -2.0, 2.0, 2.0), (self.TRACK_H + 4) / 2.0, (self.TRACK_H + 4) / 2.0)

        if not enabled:
            bg = QColor("#152A24") if checked else QColor("#121720")
            border = QColor("#213B33") if checked else QColor("#222A36")
            thumb = QColor("#6EE7B7") if checked else QColor("#4A5568")
        elif checked:
            bg = QColor("#18CC8F") if hover else QColor("#10B981")
            border = QColor("#34D399")
            thumb = QColor("#FFFFFF")
        else:
            bg = QColor("#222B39") if hover else QColor("#19202B")
            border = QColor("#39485E") if hover else QColor("#2B3647")
            thumb = QColor("#CBD5E1") if hover else QColor("#8B97A8")

        p.setBrush(bg)
        p.setPen(QPen(border, 1.2))
        r = self.TRACK_H / 2.0
        p.drawRoundedRect(track, r, r)

        knob_d = self.TRACK_H - 6.0
        kx = (track.right() - knob_d - 3.0) if checked else (track.left() + 3.0)
        ky = track.top() + 3.0
        p.setBrush(thumb)
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(QRectF(kx, ky, knob_d, knob_d))

        txt = self.text()
        if txt:
            p.setPen(QColor("#5C677A") if not enabled else QColor("#E2E8F0"))
            text_rect = QRectF(
                track.right() + self.GAP,
                0.0,
                max(10.0, self.width() - (track.right() + self.GAP)),
                float(self.height()),
            )
            p.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, txt)

        p.end()


class _OptionTileButton(QPushButton):
    """PushButton whose sizeHint respects its child layout so wrapped text never clips."""

    def sizeHint(self) -> QSize:
        lay = self.layout()
        if lay is not None:
            return lay.sizeHint().expandedTo(QSize(140, 76))
        return super().sizeHint()

    def minimumSizeHint(self) -> QSize:
        lay = self.layout()
        if lay is not None:
            return lay.minimumSize().expandedTo(QSize(140, 76))
        return super().minimumSizeHint()


class OptionTileGroup(QWidget):
    """Selectable Bento option cards replacing plain radio buttons."""

    changed = Signal(str)

    def __init__(
        self,
        options: list[tuple[str, str, str]],
        columns: int = 2,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._group = QButtonGroup(self)
        self._group.setExclusive(True)
        self._buttons: dict[str, QPushButton] = {}
        self._dots: dict[str, QLabel] = {}
        self._suppress = False

        grid = QGridLayout(self)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(10)

        for idx, (key, title, subtitle) in enumerate(options):
            btn = _OptionTileButton()
            btn.setObjectName("OptionTile")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setMinimumHeight(76)

            inner = QVBoxLayout(btn)
            inner.setContentsMargins(13, 10, 13, 10)
            inner.setSpacing(3)

            top = QHBoxLayout()
            top.setContentsMargins(0, 0, 0, 0)
            top.setSpacing(6)
            lbl_t = QLabel(title)
            lbl_t.setStyleSheet("font-size: 13px; font-weight: 600; color: #F3F6FA; background: transparent;")
            lbl_t.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)

            dot = QLabel("○")
            dot.setStyleSheet("font-size: 12px; font-weight: 700; color: #475569; background: transparent;")
            dot.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)

            top.addWidget(lbl_t)
            top.addStretch()
            top.addWidget(dot)
            inner.addLayout(top)

            lbl_s = QLabel(subtitle)
            lbl_s.setWordWrap(True)
            lbl_s.setStyleSheet("font-size: 11px; color: #8B97A8; background: transparent;")
            lbl_s.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
            inner.addWidget(lbl_s)

            btn.toggled.connect(lambda checked, k=key: self._on_btn_toggled(k, checked))
            self._group.addButton(btn)
            self._buttons[key] = btn
            self._dots[key] = dot
            grid.addWidget(btn, idx // columns, idx % columns)

        for c in range(columns):
            grid.setColumnStretch(c, 1)

    def _on_btn_toggled(self, key: str, checked: bool) -> None:
        dot = self._dots.get(key)
        if dot is not None:
            if checked:
                dot.setText("●")
                dot.setStyleSheet("font-size: 12px; font-weight: 700; color: #10B981; background: transparent;")
            else:
                dot.setText("○")
                dot.setStyleSheet("font-size: 12px; font-weight: 700; color: #475569; background: transparent;")
        if checked and not self._suppress:
            self.changed.emit(key)

    def set_value(self, key: str) -> None:
        btn = self._buttons.get(key)
        if btn is None:
            return
        self._suppress = True
        try:
            btn.setChecked(True)
        finally:
            self._suppress = False

    def value(self) -> str:
        for key, btn in self._buttons.items():
            if btn.isChecked():
                return key
        return next(iter(self._buttons), "")


class PowerOrbButton(QPushButton):
    """Circular glowing Hero protection button for Zapret start/pause/resume."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._state = "stopped"
        self.setFixedSize(98, 98)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_visual_state(self, state: str) -> None:
        if state not in ("active", "paused", "stopped"):
            state = "stopped"
        if self._state != state:
            self._state = state
            self.update()

    def paintEvent(self, _event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        hover = self.underMouse() and self.isEnabled()
        pressed = self.isDown() and self.isEnabled()

        if self._state == "active":
            glow = QColor(16, 185, 129, 70 if hover else 48)
            ring = QColor("#34D399")
            c_inner = QColor("#34D399") if hover else QColor("#10B981")
            c_outer = QColor("#047857")
            glyph_col = QColor("#04130D")
        elif self._state == "paused":
            glow = QColor(245, 158, 11, 70 if hover else 45)
            ring = QColor("#FBBF24")
            c_inner = QColor("#FBBF24") if hover else QColor("#F59E0B")
            c_outer = QColor("#B45309")
            glyph_col = QColor("#1A1002")
        else:
            glow = QColor(34, 211, 238, 42 if hover else 20)
            ring = QColor("#38BDF8") if hover else QColor("#334155")
            c_inner = QColor("#253041") if hover else QColor("#1A222E")
            c_outer = QColor("#10151D")
            glyph_col = QColor("#E2E8F0")

        cx, cy = self.width() / 2.0, self.height() / 2.0

        # Outer ambient glow ring
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(glow)
        p.drawEllipse(QPointF(cx, cy), 47.0, 47.0)

        # Orb body
        r_orb = 36.5 if pressed else 38.0
        grad = QRadialGradient(cx - 8, cy - 10, r_orb * 1.4)
        grad.setColorAt(0.0, c_inner)
        grad.setColorAt(1.0, c_outer)
        p.setBrush(grad)
        p.setPen(QPen(ring, 2.0))
        p.drawEllipse(QPointF(cx, cy), r_orb, r_orb)

        # Central glyph (Power symbol when active/stopped, Play triangle when paused)
        if self._state == "paused":
            p.setBrush(glyph_col)
            p.setPen(Qt.PenStyle.NoPen)
            tri = QPolygonF(
                [
                    QPointF(cx - 6.0, cy - 9.5),
                    QPointF(cx + 10.5, cy),
                    QPointF(cx - 6.0, cy + 9.5),
                ]
            )
            p.drawPolygon(tri)
        else:
            pen = QPen(glyph_col, 3.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawLine(QPointF(cx, cy - 12.0), QPointF(cx, cy - 1.5))
            p.drawArc(QRectF(cx - 10.5, cy - 9.5, 21.0, 21.0), 130 * 16, 280 * 16)

        p.end()


class ToastBanner(QFrame):
    """Non-blocking bottom-right notification toast."""

    KIND_ACCENTS = {
        "ok": ("#10B981", "#1B4335", "#6EE7B7"),
        "info": ("#06B6D4", "#173D47", "#67E8F9"),
        "warn": ("#F59E0B", "#3A2C16", "#FDE68A"),
        "error": ("#EF4444", "#3B1B20", "#FCA5A5"),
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
        self._lbl.setStyleSheet("font-size: 12px; color: #F3F6FA; font-weight: 500;")
        lay.addWidget(self._lbl, 1)

        btn_close = QToolButton()
        btn_close.setText("×")
        btn_close.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_close.setStyleSheet(
            "QToolButton { background: transparent; border: none; color: #8B97A8; "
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
            f"QFrame#ToastFrame {{ background-color: #161C24; border: 1px solid {border_bg}; "
            f"border-left: 4px solid {accent}; border-radius: 11px; }}"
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
        self.toggle_btn.setIcon(create_nav_icon(icon_name, "#8B97A8", 16))
        if self.toggle_btn.isChecked() != expanded:
            self.toggle_btn.setChecked(expanded)


class CollapsibleLogDrawer(QFrame):
    """Compact footer log drawer that stays unobtrusive until expanded."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("LogDrawer")
        self._expanded = False
        self._count = 0

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 10, 14, 10)
        root.setSpacing(10)

        hdr = QHBoxLayout()
        hdr.setSpacing(8)

        self.btn_toggle = QPushButton("Журнал операций")
        self.btn_toggle.setObjectName("LogDrawerBtn")
        self.btn_toggle.setCheckable(True)
        self.btn_toggle.setIcon(create_nav_icon("chevron_right", "#8B97A8", 16))
        self.btn_toggle.setIconSize(QSize(16, 16))
        self.btn_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_toggle.toggled.connect(self.set_expanded)
        hdr.addWidget(self.btn_toggle)

        self.lbl_count = QLabel("0 записей")
        self.lbl_count.setObjectName("ReadOnlyBadge")
        hdr.addWidget(self.lbl_count)

        self.lbl_preview = QLabel("Ожидание действий...")
        self.lbl_preview.setObjectName("MutedText")
        self.lbl_preview.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.lbl_preview.setMinimumWidth(60)
        hdr.addWidget(self.lbl_preview, 1)

        self.btn_clear = QPushButton("Очистить")
        self.btn_clear.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_clear.clicked.connect(self.clear)
        self.btn_clear.hide()
        hdr.addWidget(self.btn_clear)

        root.addLayout(hdr)

        self.log_box = QTextEdit()
        self.log_box.setObjectName("MonoLog")
        self.log_box.setReadOnly(True)
        self.log_box.setMinimumHeight(140)
        self.log_box.setPlaceholderText(
            "Журнал пуст — здесь будут отображаться шаги установки, перезапуска, диагностики и обновлений."
        )
        self.log_box.hide()
        root.addWidget(self.log_box)

    def set_expanded(self, expanded: bool) -> None:
        self._expanded = expanded
        self.log_box.setVisible(expanded)
        self.btn_clear.setVisible(expanded)
        self.lbl_preview.setVisible(not expanded)
        icon_name = "chevron_down" if expanded else "chevron_right"
        self.btn_toggle.setIcon(create_nav_icon(icon_name, "#8B97A8", 16))
        if self.btn_toggle.isChecked() != expanded:
            self.btn_toggle.setChecked(expanded)

    def append_entry(self, line: str) -> None:
        self.log_box.append(line)
        self._count += 1
        self.lbl_count.setText(f"{self._count} зап.")
        preview = line.replace("\n", " ").strip()
        if len(preview) > 85:
            preview = preview[:82] + "..."
        self.lbl_preview.setText(preview)

    def clear(self) -> None:
        self.log_box.clear()
        self._count = 0
        self.lbl_count.setText("0 записей")
        self.lbl_preview.setText("Ожидание действий...")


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
            self.lbl_value.setStyleSheet("font-size: 16px; font-weight: 700; color: #F3F6FA;")


class SparklineWidget(QWidget):
    """Lightweight QPainter sparkline for latency/throughput series."""

    def __init__(
        self,
        height: int = 28,
        color: str = "#10B981",
        show_grid: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._values: list[Optional[float]] = []
        self._color = QColor(color)
        self._show_grid = show_grid
        self.setFixedHeight(max(18, int(height)))
        self.setMinimumWidth(40)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_values(self, values: list[Optional[float]], color: str | None = None) -> None:
        self._values = list(values)
        if color:
            self._color = QColor(color)
        self.update()

    def paintEvent(self, _event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w = float(self.width())
        h = float(self.height())
        pad_x = 4.0
        pad_y = 4.0
        plot_w = max(4.0, w - 2.0 * pad_x)
        plot_h = max(4.0, h - 2.0 * pad_y)
        base_y = pad_y + plot_h

        if self._show_grid:
            p.setPen(QPen(QColor(34, 43, 57, 170), 1.0, Qt.PenStyle.DashLine))
            p.drawLine(QPointF(pad_x, pad_y + plot_h * 0.5), QPointF(w - pad_x, pad_y + plot_h * 0.5))
            p.drawLine(QPointF(pad_x, base_y), QPointF(w - pad_x, base_y))

        valid = [v for v in self._values if v is not None and math.isfinite(v)]
        if len(valid) < 2:
            p.setPen(QPen(QColor("#243042"), 1.0, Qt.PenStyle.DashLine))
            p.drawLine(QPointF(pad_x, base_y - 2.0), QPointF(w - pad_x, base_y - 2.0))
            if len(valid) == 1:
                cx = w - pad_x - 3.0
                cy = pad_y + plot_h * 0.45
                p.setBrush(self._color)
                p.setPen(Qt.PenStyle.NoPen)
                p.drawEllipse(QPointF(cx, cy), 2.8, 2.8)
            p.end()
            return

        lo = min(valid)
        hi = max(valid)
        is_flat = (hi - lo) <= 1e-6
        span = (hi - lo) if not is_flat else max(abs(hi) * 0.25, 1.0)
        lo_pad = max(0.0, lo - span * 0.12)
        hi_pad = lo_pad + span * 1.24 if is_flat else hi + span * 0.12
        norm_span = max(1e-6, hi_pad - lo_pad)

        n = len(self._values)
        step_x = plot_w / max(1, n - 1)

        segments: list[list[QPointF]] = []
        current_seg: list[QPointF] = []
        fail_pts: list[QPointF] = []
        last_valid_pt: Optional[QPointF] = None

        for idx, val in enumerate(self._values):
            x = pad_x + idx * step_x
            if val is None or not math.isfinite(val):
                if current_seg:
                    segments.append(current_seg)
                    current_seg = []
                fail_pts.append(QPointF(x, base_y - 2.0))
                continue
            if is_flat:
                ratio = 0.5 if val > 0.0 else 0.0
            else:
                ratio = max(0.0, min(1.0, (val - lo_pad) / norm_span))
            y = base_y - ratio * plot_h
            pt = QPointF(x, y)
            current_seg.append(pt)
            last_valid_pt = pt
        if current_seg:
            segments.append(current_seg)

        for seg in segments:
            if len(seg) >= 2:
                fill_path = QPainterPath(QPointF(seg[0].x(), base_y))
                for pt in seg:
                    fill_path.lineTo(pt)
                fill_path.lineTo(QPointF(seg[-1].x(), base_y))
                fill_path.closeSubpath()

                grad = QLinearGradient(0.0, pad_y, 0.0, base_y)
                c_top = QColor(self._color)
                c_top.setAlpha(62)
                c_bot = QColor(self._color)
                c_bot.setAlpha(0)
                grad.setColorAt(0.0, c_top)
                grad.setColorAt(1.0, c_bot)
                p.fillPath(fill_path, grad)

                line_path = QPainterPath(seg[0])
                for pt in seg[1:]:
                    line_path.lineTo(pt)
                p.setPen(QPen(self._color, 1.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
                p.drawPath(line_path)
            elif len(seg) == 1:
                p.setBrush(self._color)
                p.setPen(Qt.PenStyle.NoPen)
                p.drawEllipse(seg[0], 2.2, 2.2)

        p.setPen(Qt.PenStyle.NoPen)
        if fail_pts:
            p.setBrush(QColor("#EF4444"))
            for fpt in fail_pts:
                p.drawEllipse(fpt, 2.2, 2.2)

        if last_valid_pt is not None:
            glow = QColor(self._color)
            glow.setAlpha(90)
            p.setBrush(glow)
            p.drawEllipse(last_valid_pt, 4.6, 4.6)
            p.setBrush(self._color)
            p.drawEllipse(last_valid_pt, 2.5, 2.5)

        p.end()


class SparklineMetricTile(QFrame):
    """Compact Bento KPI tile combining title, live value, subtitle, and sparkline."""

    def __init__(
        self,
        title: str,
        value: str = "—",
        sub: str = "",
        spark_color: str = "#10B981",
        spark_height: int = 26,
        show_grid: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("MetricTile")
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(11, 9, 11, 8)
        lay.setSpacing(2)

        self.lbl_title = QLabel(title)
        self.lbl_title.setObjectName("MetricLabel")
        self.lbl_title.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        lay.addWidget(self.lbl_title)

        self.lbl_value = QLabel(value)
        self.lbl_value.setObjectName("MetricValue")
        self.lbl_value.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        lay.addWidget(self.lbl_value)

        self.lbl_sub = QLabel(sub)
        self.lbl_sub.setObjectName("MutedText")
        self.lbl_sub.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        lay.addWidget(self.lbl_sub)

        self.spark = SparklineWidget(height=spark_height, color=spark_color, show_grid=show_grid)
        lay.addWidget(self.spark)

    def set_metric(
        self,
        value: str,
        sub: str = "",
        accent: str | None = None,
        series: list[Optional[float]] | None = None,
        spark_color: str | None = None,
    ) -> None:
        self.lbl_value.setText(value)
        self.lbl_sub.setText(sub)
        color = accent or "#F3F6FA"
        self.lbl_value.setStyleSheet(f"font-size: 16px; font-weight: 700; color: {color};")
        if series is not None:
            self.spark.set_values(series, spark_color or accent)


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
