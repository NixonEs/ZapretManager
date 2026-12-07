from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QColor,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QPolygonF,
)
from PySide6.QtWidgets import QProxyStyle, QStyle, QStyleFactory, QStyleOption, QWidget


class ZapretStyle(QProxyStyle):
    """Custom Fusion-based style drawing crisp blue checkboxes, radios, and combobox chevrons."""

    def __init__(self, base: str = "Fusion") -> None:
        super().__init__(QStyleFactory.create(base) or base)

    def drawPrimitive(
        self,
        element: QStyle.PrimitiveElement,
        option: QStyleOption,
        painter: QPainter,
        widget: QWidget | None = None,
    ) -> None:
        if element == QStyle.PrimitiveElement.PE_IndicatorCheckBox:
            self._draw_checkbox(option, painter)
            return
        if element == QStyle.PrimitiveElement.PE_IndicatorRadioButton:
            self._draw_radiobutton(option, painter)
            return
        if element == QStyle.PrimitiveElement.PE_IndicatorArrowDown:
            self._draw_chevron_down(option, painter)
            return
        super().drawPrimitive(element, option, painter, widget)

    def _centered_box(self, rect: QRectF, box_size: float = 16.0) -> QRectF:
        cx = rect.center().x()
        cy = rect.center().y()
        return QRectF(cx - box_size / 2.0, cy - box_size / 2.0, box_size, box_size)

    def _draw_checkbox(self, option: QStyleOption, painter: QPainter) -> None:
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        state = option.state
        enabled = bool(state & QStyle.StateFlag.State_Enabled)
        checked = bool(state & QStyle.StateFlag.State_On)
        indeterminate = bool(state & QStyle.StateFlag.State_NoChange)
        hover = bool(state & QStyle.StateFlag.State_MouseOver)
        focused = bool(state & QStyle.StateFlag.State_HasFocus)

        box = self._centered_box(QRectF(option.rect), 16.0)

        if focused and enabled:
            painter.setPen(QPen(QColor("#60A5FA"), 1.3))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(box.adjusted(-1.5, -1.5, 1.5, 1.5), 5.0, 5.0)

        if not enabled:
            fill = QColor("#1D2638") if (checked or indeterminate) else QColor("#121722")
            border = QColor("#29344A")
        elif checked or indeterminate:
            fill = QColor("#4D88FF") if hover else QColor("#3B7BFF")
            border = QColor("#74A5FF")
        else:
            fill = QColor("#141B29") if hover else QColor("#0F141F")
            border = QColor("#5B8CFF") if hover else QColor("#384561")

        painter.setBrush(fill)
        painter.setPen(QPen(border, 1.3))
        painter.drawRoundedRect(box.adjusted(0.5, 0.5, -0.5, -0.5), 4.0, 4.0)

        if checked:
            mark_color = QColor("#8CA1C4") if not enabled else QColor("#FFFFFF")
            pen = QPen(mark_color, 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
            painter.setPen(pen)
            x, y, w, h = box.x(), box.y(), box.width(), box.height()
            poly = QPolygonF(
                [
                    QPointF(x + w * 0.25, y + h * 0.52),
                    QPointF(x + w * 0.44, y + h * 0.70),
                    QPointF(x + w * 0.76, y + h * 0.32),
                ]
            )
            painter.drawPolyline(poly)
        elif indeterminate:
            mark_color = QColor("#8CA1C4") if not enabled else QColor("#FFFFFF")
            painter.setPen(QPen(mark_color, 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            cy = box.center().y()
            painter.drawLine(QPointF(box.left() + 4.0, cy), QPointF(box.right() - 4.0, cy))

        painter.restore()

    def _draw_radiobutton(self, option: QStyleOption, painter: QPainter) -> None:
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        state = option.state
        enabled = bool(state & QStyle.StateFlag.State_Enabled)
        checked = bool(state & QStyle.StateFlag.State_On)
        hover = bool(state & QStyle.StateFlag.State_MouseOver)
        focused = bool(state & QStyle.StateFlag.State_HasFocus)

        circle = self._centered_box(QRectF(option.rect), 16.0)

        if focused and enabled:
            painter.setPen(QPen(QColor("#60A5FA"), 1.3))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawEllipse(circle.adjusted(-1.5, -1.5, 1.5, 1.5))

        if not enabled:
            fill = QColor("#1D2638") if checked else QColor("#121722")
            border = QColor("#29344A")
        elif checked:
            fill = QColor("#4D88FF") if hover else QColor("#3B7BFF")
            border = QColor("#74A5FF")
        else:
            fill = QColor("#141B29") if hover else QColor("#0F141F")
            border = QColor("#5B8CFF") if hover else QColor("#384561")

        painter.setBrush(fill)
        painter.setPen(QPen(border, 1.3))
        painter.drawEllipse(circle.adjusted(0.5, 0.5, -0.5, -0.5))

        if checked:
            dot_color = QColor("#8CA1C4") if not enabled else QColor("#FFFFFF")
            painter.setBrush(dot_color)
            painter.setPen(Qt.PenStyle.NoPen)
            c = circle.center()
            painter.drawEllipse(c, 3.1, 3.1)

        painter.restore()

    def _draw_chevron_down(self, option: QStyleOption, painter: QPainter) -> None:
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        state = option.state
        enabled = bool(state & QStyle.StateFlag.State_Enabled)
        hover = bool(state & (QStyle.StateFlag.State_MouseOver | QStyle.StateFlag.State_On | QStyle.StateFlag.State_Sunken))
        if not enabled:
            color = QColor("#4B5568")
        elif hover:
            color = QColor("#F1F5F9")
        else:
            color = QColor("#9CA8BE")

        pen = QPen(color, 1.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        r = QRectF(option.rect)
        cx, cy = r.center().x(), r.center().y()
        poly = QPolygonF(
            [
                QPointF(cx - 4.2, cy - 2.0),
                QPointF(cx, cy + 2.4),
                QPointF(cx + 4.2, cy - 2.0),
            ]
        )
        painter.drawPolyline(poly)
        painter.restore()


DARK_QSS = """
QMainWindow, QDialog {
    background-color: #0B0F17;
    color: #E6EAF2;
    font-family: "Segoe UI", "Inter", sans-serif;
    font-size: 13px;
}

QWidget {
    color: #E6EAF2;
    font-family: "Segoe UI", "Inter", sans-serif;
}

#Sidebar {
    background-color: #121723;
    border-right: 1px solid #222B3E;
}

#AppTitle {
    font-size: 15px;
    font-weight: 700;
    color: #FFFFFF;
}

#AppSubtitle {
    font-size: 11px;
    color: #9CA8BE;
}

QPushButton#NavBtn {
    background-color: transparent;
    border: 1px solid transparent;
    border-left: 3px solid transparent;
    border-radius: 9px;
    color: #A8B3C7;
    text-align: left;
    padding: 10px 12px 10px 11px;
    font-size: 13px;
    font-weight: 500;
}

QPushButton#NavBtn:hover {
    background-color: #1A2132;
    color: #FFFFFF;
}

QPushButton#NavBtn:checked {
    background-color: #1B2640;
    border: 1px solid #2F467A;
    border-left: 3px solid #3B7BFF;
    color: #FFFFFF;
    font-weight: 600;
}

QPushButton#NavBtn:focus {
    border-color: #5B8CFF;
}

QFrame#Card {
    background-color: #161C29;
    border: 1px solid #263147;
    border-radius: 12px;
}

QFrame#SidebarStatusCard {
    background-color: #161D2B;
    border: 1px solid #27324A;
    border-radius: 10px;
}

QFrame#MetricTile {
    background-color: #101521;
    border: 1px solid #232E45;
    border-radius: 10px;
}

QLabel#MetricLabel {
    color: #9CA8BE;
    font-size: 11px;
    font-weight: 600;
}

QLabel#MetricValue {
    color: #F8FAFC;
    font-size: 16px;
    font-weight: 700;
}

QFrame#BannerWarn {
    background-color: rgba(245, 158, 11, 0.14);
    border: 1px solid rgba(245, 158, 11, 0.45);
    border-radius: 10px;
}

QFrame#BannerInfo {
    background-color: rgba(59, 123, 255, 0.14);
    border: 1px solid rgba(91, 140, 255, 0.55);
    border-radius: 10px;
}

QFrame#ToastFrame {
    background-color: #1B2335;
    border: 1px solid #35476B;
    border-left: 4px solid #3B7BFF;
    border-radius: 10px;
}

QLabel#PageTitle {
    font-size: 21px;
    font-weight: 700;
    color: #FFFFFF;
}

QLabel#SectionTitle {
    font-size: 15px;
    font-weight: 600;
    color: #F3F6FC;
}

QLabel#MutedText {
    color: #9CA8BE;
    font-size: 12px;
}

QLabel#ReadOnlyBadge {
    background-color: #1E2738;
    border: 1px solid #33415C;
    border-radius: 8px;
    padding: 3px 9px;
    color: #9CA8BE;
    font-size: 11px;
    font-weight: 600;
}

QLabel#EmptyState {
    background-color: #0F141F;
    border: 1px dashed #2A364F;
    border-radius: 10px;
    color: #9CA8BE;
    font-size: 13px;
    padding: 24px;
}

QPushButton {
    background-color: #20283A;
    border: 1px solid #303C54;
    border-radius: 8px;
    padding: 8px 14px;
    color: #E6EAF2;
    font-weight: 500;
}

QPushButton:hover {
    background-color: #29344B;
    border-color: #445578;
}

QPushButton:pressed {
    background-color: #1A2130;
}

QPushButton:focus, QToolButton:focus {
    border: 1px solid #60A5FA;
}

QPushButton:disabled {
    background-color: #151A26;
    color: #5E6A82;
    border-color: #202738;
}

QPushButton#PrimaryBtn {
    background-color: #3B7BFF;
    border: 1px solid #558EFF;
    color: #FFFFFF;
    font-weight: 600;
}

QPushButton#PrimaryBtn:hover {
    background-color: #4D88FF;
}

QPushButton#PrimaryBtn:disabled {
    background-color: #1D3566;
    border-color: #294680;
    color: #8CA6D9;
}

QPushButton#SuccessBtn {
    background-color: #16804B;
    border: 1px solid #22A061;
    color: #FFFFFF;
    font-weight: 600;
}

QPushButton#SuccessBtn:hover {
    background-color: #1B9759;
}

QPushButton#SuccessBtn:disabled {
    background-color: #123D28;
    border-color: #1A5438;
    color: #70A388;
}

QPushButton#DangerBtn {
    background-color: rgba(239, 68, 68, 0.14);
    border: 1px solid rgba(239, 68, 68, 0.48);
    color: #FCA5A5;
    font-weight: 600;
}

QPushButton#DangerBtn:hover {
    background-color: rgba(239, 68, 68, 0.26);
}

QPushButton#DangerBtn:disabled {
    background-color: #1A1721;
    border-color: #2E242E;
    color: #6B575E;
}

QPushButton#WarnBtn {
    background-color: rgba(245, 158, 11, 0.16);
    border: 1px solid rgba(245, 158, 11, 0.52);
    color: #FCD34D;
    font-weight: 600;
}

QPushButton#WarnBtn:hover {
    background-color: rgba(245, 158, 11, 0.27);
}

QPushButton#WarnBtn:disabled {
    background-color: #1D1B1A;
    border-color: #362F24;
    color: #756951;
}

QPushButton#CollapseBtn {
    background-color: #111623;
    border: 1px solid #253047;
    border-radius: 8px;
    padding: 8px 12px;
    text-align: left;
    color: #D2DAE9;
    font-weight: 600;
}

QPushButton#CollapseBtn:hover {
    background-color: #171E2F;
    border-color: #36476A;
}

QToolButton#InfoBtn {
    background-color: #20283A;
    border: 1px solid #354361;
    border-radius: 10px;
    color: #93B4FF;
    font-weight: 700;
    font-size: 11px;
    min-width: 20px;
    max-width: 20px;
    min-height: 20px;
    max-height: 20px;
}

QToolButton#InfoBtn:hover {
    background-color: #2E3D5E;
    color: #FFFFFF;
    border-color: #5B8CFF;
}

QToolButton#GhostIconBtn {
    background-color: #182032;
    border: 1px solid #2D3952;
    border-radius: 8px;
    color: #B4C0D4;
    padding: 4px;
    min-width: 30px;
    min-height: 28px;
}

QToolButton#GhostIconBtn:hover {
    background-color: #24304A;
    border-color: #4D628C;
    color: #FFFFFF;
}

QComboBox, QLineEdit, QPlainTextEdit, QTextEdit {
    background-color: #0F141F;
    border: 1px solid #2C3750;
    border-radius: 8px;
    padding: 7px 10px;
    color: #E6EAF2;
    selection-background-color: #3B7BFF;
}

QComboBox {
    padding-right: 30px;
}

QComboBox:hover, QLineEdit:hover, QPlainTextEdit:hover {
    border-color: #3D4E70;
}

QComboBox:focus, QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus {
    border-color: #5B8CFF;
}

QComboBox:disabled, QLineEdit:disabled, QPlainTextEdit:disabled {
    background-color: #121622;
    border-color: #1F2739;
    color: #636F87;
}

QComboBox QAbstractItemView {
    background-color: #161C29;
    border: 1px solid #354463;
    border-radius: 6px;
    padding: 4px;
    selection-background-color: #274480;
    selection-color: #FFFFFF;
    color: #E6EAF2;
    outline: 0;
}

QPlainTextEdit#MonoEditor, QTextEdit#MonoLog {
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 12px;
    line-height: 1.45;
}

QTabWidget::pane {
    border: 1px solid #263147;
    border-radius: 10px;
    background-color: #161C29;
    top: -1px;
}

QTabBar::tab {
    background-color: #111622;
    border: 1px solid #253046;
    border-bottom: none;
    border-top-left-radius: 8px;
    border-top-right-radius: 8px;
    padding: 8px 14px;
    margin-right: 4px;
    color: #9CA8BE;
}

QTabBar::tab:hover:!selected {
    background-color: #171E2E;
    color: #E6EAF2;
}

QTabBar::tab:selected {
    background-color: #161C29;
    color: #FFFFFF;
    font-weight: 600;
    border-color: #3B5B9C;
}

QTableWidget {
    background-color: #0F141F;
    border: 1px solid #253046;
    border-radius: 8px;
    gridline-color: #1E273A;
    alternate-background-color: #131926;
    selection-background-color: #233B6E;
    selection-color: #FFFFFF;
}

QTableCornerButton::section {
    background-color: #171E2E;
    border: none;
    border-bottom: 1px solid #253046;
}

QHeaderView::section {
    background-color: #171E2E;
    color: #A4B0C6;
    border: none;
    border-bottom: 1px solid #253046;
    padding: 7px 10px;
    font-weight: 600;
}

QListWidget {
    background-color: #0F141F;
    border: 1px solid #253046;
    border-radius: 8px;
    padding: 4px;
    outline: 0;
}

QListWidget::item {
    padding: 6px 8px;
    border-radius: 6px;
    color: #E6EAF2;
}

QListWidget::item:hover {
    background-color: #1A2234;
}

QListWidget::item:selected {
    background-color: #233B6E;
    color: #FFFFFF;
}

QProgressBar {
    background-color: #101521;
    border: 1px solid #253046;
    border-radius: 7px;
    text-align: center;
    color: #E6EAF2;
    font-size: 11px;
    font-weight: 600;
    min-height: 16px;
}

QProgressBar::chunk {
    background-color: #3B7BFF;
    border-radius: 6px;
}

QProgressBar#BusyBar {
    background-color: #121723;
    border: none;
    border-radius: 0px;
    min-height: 3px;
    max-height: 3px;
}

QProgressBar#BusyBar::chunk {
    background-color: #3B7BFF;
    border-radius: 0px;
}

QToolTip {
    background-color: #1B2335;
    border: 1px solid #3C507A;
    border-radius: 6px;
    color: #F1F5F9;
    padding: 6px 10px;
    font-size: 12px;
}

QMenu {
    background-color: #161C29;
    border: 1px solid #2E3A54;
    border-radius: 8px;
    padding: 6px;
    color: #E6EAF2;
}

QMenu::item {
    padding: 7px 24px 7px 14px;
    border-radius: 6px;
}

QMenu::item:selected {
    background-color: #233B6E;
    color: #FFFFFF;
}

QMenu::item:disabled {
    color: #5E6A82;
}

QMenu::separator {
    height: 1px;
    background: #253046;
    margin: 4px 8px;
}

QScrollArea, QScrollArea > QWidget > QWidget, #ScrollPage {
    border: none;
    background-color: #0B0F17;
}

QScrollBar:vertical {
    background: transparent;
    width: 8px;
    margin: 2px;
}

QScrollBar::handle:vertical {
    background: #2E3850;
    border-radius: 4px;
    min-height: 30px;
}

QScrollBar::handle:vertical:hover {
    background: #445376;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}

QCheckBox, QRadioButton {
    spacing: 8px;
    color: #E2E8F4;
    padding: 2px 4px;
    border-radius: 6px;
}

QCheckBox:focus, QRadioButton:focus {
    background-color: rgba(59, 123, 255, 0.12);
}

QCheckBox:disabled, QRadioButton:disabled {
    color: #636F87;
}
"""


def create_nav_icon(name: str, color: str = "#9CA8BE", size: int = 18, badge: bool = False) -> QIcon:
    """Render crisp 2x HiDPI vector outline icons with QPainter (no QtSvg dependency)."""
    dpr = 2
    pix = QPixmap(size * dpr, size * dpr)
    pix.setDevicePixelRatio(dpr)
    pix.fill(Qt.GlobalColor.transparent)

    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.scale(size / 24.0, size / 24.0)

    pen = QPen(
        QColor(color),
        1.75,
        Qt.PenStyle.SolidLine,
        Qt.PenCapStyle.RoundCap,
        Qt.PenJoinStyle.RoundJoin,
    )
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)

    if name == "home":
        shield = QPainterPath()
        shield.moveTo(12, 3)
        shield.lineTo(20, 6.2)
        shield.quadTo(20, 14.5, 12, 21)
        shield.quadTo(4, 14.5, 4, 6.2)
        shield.closeSubpath()
        p.drawPath(shield)
        p.drawPolyline(QPolygonF([QPointF(8.8, 12.2), QPointF(11.1, 14.5), QPointF(15.5, 9.6)]))
    elif name == "settings":
        # Three horizontal sliders
        for y, kx in ((6.5, 15.0), (12.0, 9.0), (17.5, 14.0)):
            p.drawLine(QPointF(4, y), QPointF(kx - 2.3, y))
            p.drawLine(QPointF(kx + 2.3, y), QPointF(20, y))
            p.drawEllipse(QPointF(kx, y), 2.3, 2.3)
    elif name == "tg":
        plane = QPainterPath()
        plane.moveTo(20.5, 4.5)
        plane.lineTo(3.5, 11.2)
        plane.lineTo(9.8, 13.8)
        plane.lineTo(17.5, 7.5)
        plane.lineTo(11.5, 14.8)
        plane.lineTo(16.8, 19.5)
        plane.closeSubpath()
        p.drawPath(plane)
    elif name == "lists":
        for y in (7.0, 12.0, 17.0):
            p.drawLine(QPointF(9.5, y), QPointF(20, y))
            p.drawEllipse(QPointF(5.2, y), 1.3, 1.3)
    elif name == "diag":
        pulse = QPolygonF(
            [
                QPointF(3, 12.5),
                QPointF(7.2, 12.5),
                QPointF(9.8, 6.0),
                QPointF(13.8, 18.0),
                QPointF(16.6, 10.5),
                QPointF(21, 10.5),
            ]
        )
        p.drawPolyline(pulse)
    elif name == "help":
        p.drawEllipse(QPointF(12, 12), 9, 9)
        qpath = QPainterPath()
        qpath.moveTo(9.4, 9.4)
        qpath.cubicTo(9.4, 7.6, 14.6, 7.6, 14.6, 9.6)
        qpath.cubicTo(14.6, 11.4, 12.0, 11.5, 12.0, 13.6)
        p.drawPath(qpath)
        p.setBrush(QColor(color))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(QPointF(12.0, 16.8), 1.1, 1.1)
    elif name == "eye":
        eye = QPainterPath()
        eye.moveTo(2.5, 12)
        eye.quadTo(12, 5.2, 21.5, 12)
        eye.quadTo(12, 18.8, 2.5, 12)
        p.drawPath(eye)
        p.drawEllipse(QPointF(12, 12), 2.8, 2.8)
    elif name == "eye_off":
        eye = QPainterPath()
        eye.moveTo(2.5, 12)
        eye.quadTo(12, 5.2, 21.5, 12)
        eye.quadTo(12, 18.8, 2.5, 12)
        p.drawPath(eye)
        p.drawLine(QPointF(4, 19), QPointF(20, 5))
    elif name == "chevron_down":
        p.drawPolyline(QPolygonF([QPointF(6.5, 9.5), QPointF(12.0, 15.0), QPointF(17.5, 9.5)]))
    elif name == "chevron_right":
        p.drawPolyline(QPolygonF([QPointF(9.5, 6.5), QPointF(15.0, 12.0), QPointF(9.5, 17.5)]))
    elif name == "warn":
        tri = QPolygonF([QPointF(12, 4), QPointF(21, 19.5), QPointF(3, 19.5)])
        p.drawPolygon(tri)
        p.drawLine(QPointF(12, 10), QPointF(12, 14.2))
        p.setBrush(QColor(color))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(QPointF(12, 16.8), 1.0, 1.0)

    if badge:
        p.setBrush(QColor("#3B7BFF"))
        p.setPen(QPen(QColor("#121723"), 2.0))
        p.drawEllipse(QPointF(19.5, 4.5), 3.3, 3.3)

    p.end()
    return QIcon(pix)


def create_app_icon(active: bool = True) -> QIcon:
    size = 64
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)

    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)

    grad = QLinearGradient(0, 0, size, size)
    if active:
        grad.setColorAt(0.0, QColor("#3B7BFF"))
        grad.setColorAt(1.0, QColor("#1D4ED8"))
    else:
        grad.setColorAt(0.0, QColor("#475569"))
        grad.setColorAt(1.0, QColor("#1E293B"))

    # Shield silhouette
    shield = QPainterPath()
    shield.moveTo(32, 5)
    shield.lineTo(54, 13)
    shield.quadTo(54, 41, 32, 58)
    shield.quadTo(10, 41, 10, 13)
    shield.closeSubpath()

    p.fillPath(shield, grad)
    p.setPen(QPen(QColor(255, 255, 255, 70), 2))
    p.drawPath(shield)

    # Lightning bolt inside shield
    bolt = QPainterPath()
    bolt.moveTo(35, 16)
    bolt.lineTo(22, 34)
    bolt.lineTo(31, 34)
    bolt.lineTo(28, 48)
    bolt.lineTo(42, 29)
    bolt.lineTo(33, 29)
    bolt.closeSubpath()
    p.fillPath(bolt, QColor("#FFFFFF"))

    # Status dot
    dot_color = QColor("#22C55E") if active else QColor("#EF4444")
    p.setBrush(dot_color)
    p.setPen(QPen(QColor("#0B0F17"), 3))
    p.drawEllipse(42, 42, 16, 16)

    p.end()
    return QIcon(pix)
