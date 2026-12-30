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
    """Obsidian Fusion-based style drawing emerald checkboxes, radios, and crisp chevrons."""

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
            painter.setPen(QPen(QColor("#22D3EE"), 1.3))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(box.adjusted(-1.5, -1.5, 1.5, 1.5), 5.0, 5.0)

        if not enabled:
            fill = QColor("#172824") if (checked or indeterminate) else QColor("#11151D")
            border = QColor("#25303F")
        elif checked or indeterminate:
            fill = QColor("#18CC8F") if hover else QColor("#10B981")
            border = QColor("#34D399")
        else:
            fill = QColor("#151C26") if hover else QColor("#0D1016")
            border = QColor("#34D399") if hover else QColor("#334155")

        painter.setBrush(fill)
        painter.setPen(QPen(border, 1.3))
        painter.drawRoundedRect(box.adjusted(0.5, 0.5, -0.5, -0.5), 4.0, 4.0)

        if checked:
            mark_color = QColor("#6EE7B7") if not enabled else QColor("#04130D")
            pen = QPen(mark_color, 2.1, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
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
            mark_color = QColor("#6EE7B7") if not enabled else QColor("#04130D")
            painter.setPen(QPen(mark_color, 2.1, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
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
            painter.setPen(QPen(QColor("#22D3EE"), 1.3))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawEllipse(circle.adjusted(-1.5, -1.5, 1.5, 1.5))

        if not enabled:
            fill = QColor("#172824") if checked else QColor("#11151D")
            border = QColor("#25303F")
        elif checked:
            fill = QColor("#18CC8F") if hover else QColor("#10B981")
            border = QColor("#34D399")
        else:
            fill = QColor("#151C26") if hover else QColor("#0D1016")
            border = QColor("#34D399") if hover else QColor("#334155")

        painter.setBrush(fill)
        painter.setPen(QPen(border, 1.3))
        painter.drawEllipse(circle.adjusted(0.5, 0.5, -0.5, -0.5))

        if checked:
            dot_color = QColor("#6EE7B7") if not enabled else QColor("#04130D")
            painter.setBrush(dot_color)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawEllipse(circle.center(), 3.2, 3.2)

        painter.restore()

    def _draw_chevron_down(self, option: QStyleOption, painter: QPainter) -> None:
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        state = option.state
        enabled = bool(state & QStyle.StateFlag.State_Enabled)
        hover = bool(state & (QStyle.StateFlag.State_MouseOver | QStyle.StateFlag.State_On | QStyle.StateFlag.State_Sunken))
        if not enabled:
            color = QColor("#475569")
        elif hover:
            color = QColor("#F3F6FA")
        else:
            color = QColor("#8B97A8")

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
    background-color: #090B0E;
    color: #F3F6FA;
    font-family: "Segoe UI", "Inter", sans-serif;
    font-size: 13px;
}

QWidget {
    color: #F3F6FA;
    font-family: "Segoe UI", "Inter", sans-serif;
}

#Sidebar {
    background-color: #0E1116;
    border-right: 1px solid #1C222B;
}

#AppTitle {
    font-size: 15px;
    font-weight: 700;
    color: #FFFFFF;
}

#AppSubtitle {
    font-size: 11px;
    color: #8B97A8;
}

QPushButton#NavBtn {
    background-color: transparent;
    border: 1px solid transparent;
    border-left: 3px solid transparent;
    border-radius: 10px;
    color: #9AA6B8;
    text-align: left;
    padding: 10px 12px 10px 11px;
    font-size: 13px;
    font-weight: 500;
}

QPushButton#NavBtn:hover {
    background-color: #161B24;
    color: #F3F6FA;
}

QPushButton#NavBtn:checked {
    background-color: #10241E;
    border: 1px solid #1E4D3B;
    border-left: 3px solid #10B981;
    color: #FFFFFF;
    font-weight: 600;
}

QPushButton#NavBtn:focus {
    border-color: #22D3EE;
}

QFrame#Card {
    background-color: #12161D;
    border: 1px solid #202733;
    border-radius: 14px;
}

QFrame#HeroCard {
    background-color: #12181E;
    border: 1px solid #223438;
    border-radius: 16px;
}

QFrame#SidebarStatusCard {
    background-color: #131720;
    border: 1px solid #222A37;
    border-radius: 12px;
}

QFrame#MetricTile {
    background-color: #0F131A;
    border: 1px solid #222B39;
    border-radius: 12px;
}

QLabel#MetricLabel {
    color: #8B97A8;
    font-size: 11px;
    font-weight: 600;
}

QLabel#MetricValue {
    color: #F3F6FA;
    font-size: 16px;
    font-weight: 700;
}

QFrame#BannerWarn {
    background-color: rgba(245, 158, 11, 0.14);
    border: 1px solid rgba(245, 158, 11, 0.45);
    border-radius: 12px;
}

QFrame#BannerInfo {
    background-color: rgba(6, 182, 212, 0.13);
    border: 1px solid rgba(34, 211, 238, 0.48);
    border-radius: 12px;
}

QFrame#BannerAppUpdate {
    background-color: rgba(16, 185, 129, 0.14);
    border: 1px solid rgba(52, 211, 153, 0.55);
    border-radius: 12px;
}

QFrame#ToastFrame {
    background-color: #161C24;
    border: 1px solid #2A3544;
    border-left: 4px solid #10B981;
    border-radius: 11px;
}

QFrame#LogDrawer {
    background-color: #12161D;
    border: 1px solid #202733;
    border-radius: 12px;
}

QPushButton#LogDrawerBtn {
    background-color: transparent;
    border: none;
    border-radius: 8px;
    padding: 4px 6px;
    text-align: left;
    color: #DCE4EE;
    font-weight: 600;
}

QPushButton#LogDrawerBtn:hover {
    background-color: #171D27;
}

QLabel#PageTitle {
    font-size: 22px;
    font-weight: 700;
    color: #FFFFFF;
}

QLabel#HeroTitle {
    font-size: 22px;
    font-weight: 700;
    color: #FFFFFF;
}

QLabel#SectionTitle {
    font-size: 15px;
    font-weight: 600;
    color: #F3F6FA;
}

QLabel#MutedText {
    color: #8B97A8;
    font-size: 12px;
}

QLabel#ModeChip {
    background-color: #161C25;
    border: 1px solid #263142;
    border-radius: 8px;
    padding: 4px 10px;
    font-size: 11px;
    color: #D2DCE8;
    font-weight: 500;
}

QLabel#ReadOnlyBadge {
    background-color: #181E28;
    border: 1px solid #2C3646;
    border-radius: 8px;
    padding: 3px 9px;
    color: #8B97A8;
    font-size: 11px;
    font-weight: 600;
}

QLabel#EmptyState {
    background-color: #0D1016;
    border: 1px dashed #252E3D;
    border-radius: 12px;
    color: #8B97A8;
    font-size: 13px;
    padding: 24px;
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

QPushButton:pressed {
    background-color: #131820;
}

QPushButton:focus, QToolButton:focus {
    border: 1px solid #22D3EE;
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

QPushButton#PrimaryBtn:pressed {
    background-color: #0EA372;
}

QPushButton#PrimaryBtn:disabled {
    background-color: #13382D;
    border-color: #1B4D3E;
    color: #6EA893;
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

QPushButton#AccentBtn:disabled {
    background-color: #111C21;
    border-color: #1D3038;
    color: #547A82;
}

QPushButton#SuccessBtn {
    background-color: #147D56;
    border: 1px solid #22A875;
    color: #FFFFFF;
    font-weight: 600;
}

QPushButton#SuccessBtn:hover {
    background-color: #189466;
}

QPushButton#SuccessBtn:disabled {
    background-color: #113427;
    border-color: #194A38;
    color: #689986;
}

QPushButton#DangerBtn {
    background-color: rgba(239, 68, 68, 0.13);
    border: 1px solid rgba(239, 68, 68, 0.45);
    color: #FCA5A5;
    font-weight: 600;
}

QPushButton#DangerBtn:hover {
    background-color: rgba(239, 68, 68, 0.25);
}

QPushButton#DangerBtn:disabled {
    background-color: #171419;
    border-color: #2B2027;
    color: #665258;
}

QPushButton#DangerSolidBtn {
    background-color: #DC2626;
    border: 1px solid #F87171;
    color: #FFFFFF;
    font-weight: 700;
}

QPushButton#DangerSolidBtn:hover {
    background-color: #EF4444;
}

QPushButton#DangerSolidBtn:pressed {
    background-color: #B91C1C;
}

QPushButton#DangerSolidBtn:disabled {
    background-color: #3B181A;
    border-color: #5C2326;
    color: #9E6E70;
}

QPushButton#WarnBtn {
    background-color: rgba(245, 158, 11, 0.15);
    border: 1px solid rgba(245, 158, 11, 0.50);
    color: #FCD34D;
    font-weight: 600;
}

QPushButton#WarnBtn:hover {
    background-color: rgba(245, 158, 11, 0.26);
}

QPushButton#WarnBtn:disabled {
    background-color: #191815;
    border-color: #302B20;
    color: #70644E;
}

QPushButton#OptionTile {
    background-color: #161B24;
    border: 1px solid #252E3D;
    border-radius: 11px;
    padding: 0px;
    text-align: left;
}

QPushButton#OptionTile:hover {
    background-color: #1B222D;
    border-color: #37465C;
}

QPushButton#OptionTile:checked {
    background-color: #0F261F;
    border: 2px solid #10B981;
}

QPushButton#CollapseBtn {
    background-color: #0F131A;
    border: 1px solid #222B39;
    border-radius: 9px;
    padding: 8px 12px;
    text-align: left;
    color: #D5DEE9;
    font-weight: 600;
}

QPushButton#CollapseBtn:hover {
    background-color: #151B24;
    border-color: #324054;
}

QToolButton#InfoBtn {
    background-color: #1A202B;
    border: 1px solid #2E394B;
    border-radius: 10px;
    color: #6EE7B7;
    font-weight: 700;
    font-size: 11px;
    min-width: 20px;
    max-width: 20px;
    min-height: 20px;
    max-height: 20px;
}

QToolButton#InfoBtn:hover {
    background-color: #19342C;
    color: #FFFFFF;
    border-color: #10B981;
}

QToolButton#GhostIconBtn {
    background-color: #171D26;
    border: 1px solid #283344;
    border-radius: 9px;
    color: #A8B5C6;
    padding: 4px;
    min-width: 30px;
    min-height: 28px;
}

QToolButton#GhostIconBtn:hover {
    background-color: #1E2836;
    border-color: #34D399;
    color: #FFFFFF;
}

QComboBox, QLineEdit, QPlainTextEdit, QTextEdit {
    background-color: #0D1016;
    border: 1px solid #252E3C;
    border-radius: 9px;
    padding: 7px 10px;
    color: #F3F6FA;
    selection-background-color: #10B981;
    selection-color: #04130D;
}

QComboBox {
    padding-right: 30px;
}

QComboBox:hover, QLineEdit:hover, QPlainTextEdit:hover {
    border-color: #37455B;
}

QComboBox:focus, QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus {
    border-color: #22D3EE;
}

QComboBox:disabled, QLineEdit:disabled, QPlainTextEdit:disabled {
    background-color: #0F1319;
    border-color: #1B222D;
    color: #5C677A;
}

QComboBox QAbstractItemView {
    background-color: #12161D;
    border: 1px solid #2B3648;
    border-radius: 8px;
    padding: 4px;
    selection-background-color: #12382D;
    selection-color: #FFFFFF;
    color: #F3F6FA;
    outline: 0;
}

QPlainTextEdit#MonoEditor, QTextEdit#MonoLog {
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 12px;
    line-height: 1.45;
}

QTabWidget::pane {
    border: 1px solid #202733;
    border-radius: 12px;
    background-color: #12161D;
    top: -1px;
}

QTabBar::tab {
    background-color: #0E1117;
    border: 1px solid #1E2532;
    border-bottom: none;
    border-top-left-radius: 9px;
    border-top-right-radius: 9px;
    padding: 8px 14px;
    margin-right: 4px;
    color: #8B97A8;
}

QTabBar::tab:hover:!selected {
    background-color: #151A23;
    color: #F3F6FA;
}

QTabBar::tab:selected {
    background-color: #12161D;
    color: #FFFFFF;
    font-weight: 600;
    border-color: #1F5240;
}

QTableWidget {
    background-color: #0D1016;
    border: 1px solid #202733;
    border-radius: 10px;
    gridline-color: #19202B;
    alternate-background-color: #10151D;
    selection-background-color: #13382D;
    selection-color: #FFFFFF;
}

QTableCornerButton::section {
    background-color: #151A22;
    border: none;
    border-bottom: 1px solid #202733;
}

QHeaderView::section {
    background-color: #151A22;
    color: #9AA6B8;
    border: none;
    border-bottom: 1px solid #202733;
    padding: 7px 10px;
    font-weight: 600;
}

QListWidget {
    background-color: #0D1016;
    border: 1px solid #202733;
    border-radius: 10px;
    padding: 4px;
    outline: 0;
}

QListWidget::item {
    padding: 6px 8px;
    border-radius: 7px;
    color: #F3F6FA;
}

QListWidget::item:hover {
    background-color: #161C26;
}

QListWidget::item:selected {
    background-color: #13382D;
    color: #FFFFFF;
}

QProgressBar {
    background-color: #0D1117;
    border: 1px solid #222A37;
    border-radius: 7px;
    text-align: center;
    color: #F3F6FA;
    font-size: 11px;
    font-weight: 600;
    min-height: 16px;
}

QProgressBar::chunk {
    background-color: #10B981;
    border-radius: 6px;
}

QProgressBar#BusyBar {
    background-color: #0E1116;
    border: none;
    border-radius: 0px;
    min-height: 3px;
    max-height: 3px;
}

QProgressBar#BusyBar::chunk {
    background-color: #10B981;
    border-radius: 0px;
}

QToolTip {
    background-color: #161D26;
    border: 1px solid #2D404B;
    border-radius: 7px;
    color: #F3F6FA;
    padding: 6px 10px;
    font-size: 12px;
}

QMenu {
    background-color: #12161D;
    border: 1px solid #263040;
    border-radius: 9px;
    padding: 6px;
    color: #F3F6FA;
}

QMenu::item {
    padding: 7px 24px 7px 14px;
    border-radius: 6px;
}

QMenu::item:selected {
    background-color: #13382D;
    color: #FFFFFF;
}

QMenu::item:disabled {
    color: #556173;
}

QMenu::separator {
    height: 1px;
    background: #202733;
    margin: 4px 8px;
}

QScrollArea, QScrollArea > QWidget > QWidget, #ScrollPage {
    border: none;
    background-color: #090B0E;
}

QScrollBar:vertical {
    background: transparent;
    width: 8px;
    margin: 2px;
}

QScrollBar::handle:vertical {
    background: #283242;
    border-radius: 4px;
    min-height: 30px;
}

QScrollBar::handle:vertical:hover {
    background: #3B4960;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}

QCheckBox, QRadioButton {
    spacing: 8px;
    color: #E2E8F0;
    padding: 2px 4px;
    border-radius: 6px;
}

QCheckBox:focus, QRadioButton:focus {
    background-color: rgba(16, 185, 129, 0.12);
}

QCheckBox:disabled, QRadioButton:disabled {
    color: #5C677A;
}
"""


def create_nav_icon(name: str, color: str = "#8B97A8", size: int = 18, badge: bool = False) -> QIcon:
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
    elif name == "refresh":
        p.drawArc(QRectF(4.5, 4.5, 15, 15), 40 * 16, 290 * 16)
        p.drawPolyline(QPolygonF([QPointF(15.5, 4.8), QPointF(19.2, 5.2), QPointF(18.5, 9.0)]))
    elif name == "bolt":
        bolt = QPolygonF(
            [
                QPointF(13.5, 3.2),
                QPointF(6.2, 13.0),
                QPointF(11.6, 13.0),
                QPointF(10.2, 20.8),
                QPointF(17.8, 10.6),
                QPointF(12.2, 10.6),
            ]
        )
        p.drawPolygon(bolt)
    elif name == "arrow_right":
        p.drawLine(QPointF(5, 12), QPointF(19, 12))
        p.drawPolyline(QPolygonF([QPointF(13.5, 6.5), QPointF(19, 12), QPointF(13.5, 17.5)]))
    elif name == "download":
        p.drawLine(QPointF(12, 4), QPointF(12, 15.5))
        p.drawPolyline(QPolygonF([QPointF(7.5, 11.2), QPointF(12, 15.8), QPointF(16.5, 11.2)]))
        p.drawPolyline(QPolygonF([QPointF(5, 16.5), QPointF(5, 19.5), QPointF(19, 19.5), QPointF(19, 16.5)]))
    elif name == "vpn":
        p.drawRoundedRect(QRectF(5.5, 10.5, 13.0, 9.5), 2.5, 2.5)
        p.drawArc(QRectF(8.0, 4.5, 8.0, 11.0), 0, 180 * 16)
        p.drawEllipse(QPointF(12.0, 15.2), 1.4, 1.4)
    elif name == "trash":
        p.drawLine(QPointF(4.5, 6.5), QPointF(19.5, 6.5))
        p.drawPolyline(QPolygonF([QPointF(9.2, 6.5), QPointF(9.2, 4.2), QPointF(14.8, 4.2), QPointF(14.8, 6.5)]))
        p.drawRoundedRect(QRectF(6.5, 6.5, 11.0, 13.2), 1.8, 1.8)
        p.drawLine(QPointF(10.0, 10.2), QPointF(10.0, 16.2))
        p.drawLine(QPointF(14.0, 10.2), QPointF(14.0, 16.2))

    if badge:
        p.setBrush(QColor("#10B981"))
        p.setPen(QPen(QColor("#0E1116"), 2.0))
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
        grad.setColorAt(0.0, QColor("#10B981"))
        grad.setColorAt(1.0, QColor("#0D9488"))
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
    p.setPen(QPen(QColor(255, 255, 255, 75), 2))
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
    dot_color = QColor("#34D399") if active else QColor("#EF4444")
    p.setBrush(dot_color)
    p.setPen(QPen(QColor("#090B0E"), 3))
    p.drawEllipse(42, 42, 16, 16)

    p.end()
    return QIcon(pix)


def interface_stylesheet(theme: str) -> str:
    color_themes = {
        "indigo": {
            "#090B0E": "#0C1120",
            "#0E1116": "#11192D",
            "#131821": "#18223A",
            "#0D1016": "#121C31",
            "#161B24": "#202E4A",
            "#171D28": "#202E4A",
            "#10B981": "#819BFF",
            "#34D399": "#9EB4FF",
            "#6EE7B7": "#B4C3FF",
            "#1E4D3B": "#465FAD",
            "#10241E": "#1E2B53",
        },
        "plum": {
            "#090B0E": "#130D16",
            "#0E1116": "#1D1320",
            "#131821": "#25192A",
            "#0D1016": "#1E1522",
            "#161B24": "#2D2033",
            "#171D28": "#302338",
            "#10B981": "#D9A2EA",
            "#34D399": "#E3B6F1",
            "#6EE7B7": "#EAC8F4",
            "#1E4D3B": "#704A7D",
            "#10241E": "#36213B",
        },
    }
    if theme in color_themes:
        stylesheet = DARK_QSS
        for original, color in color_themes[theme].items():
            stylesheet = stylesheet.replace(original, color)
        return stylesheet
    if theme != "oled":
        return DARK_QSS
    palette = {
        "#090B0E": "#000000",
        "#0E1116": "#000000",
        "#0B0E12": "#000000",
        "#0D1016": "#000000",
        "#0F131A": "#060606",
        "#0B0F14": "#000000",
        "#131821": "#080808",
        "#131820": "#080808",
        "#12161D": "#080808",
        "#161B24": "#111111",
        "#171D28": "#111111",
        "#1C222B": "#272727",
        "#283344": "#303030",
        "#090C10": "#000000",
    }
    stylesheet = DARK_QSS
    for normal, oled in palette.items():
        stylesheet = stylesheet.replace(normal, oled)
    return (
        stylesheet
        + """
#Sidebar, #ScrollPage, QMainWindow, QDialog, QScrollArea {
    background-color: #000000;
}
QLabel { background-color: transparent; }
"""
    )
