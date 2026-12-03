"""Check boxes drawn as a tick, and radio buttons drawn as a ring and dot.

The stylesheet used to paint a checked box as a solid accent block. Qt draws a check indicator itself whenever the
sheet has a QCheckBox::indicator rule, so the sheet leaves check boxes and item-view checks to this small proxy
style: the same rounded box and border as before, plus an accent tick. Radio buttons use the same treatment: a
circle with an accent ring and a centre dot, so a selected Yes/No option cannot be mistaken for a filled check box.
It reads the palette at paint time, so both themes (and any future accent) work without extra images or resources.
"""

from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QApplication, QProxyStyle, QStyle, QStyleFactory

from ryzage_gui.ui import theme

SIZE = 16             # the indicator's size, as the stylesheet used to set it
RADIUS = 4.0
TICK_WIDTH = 1.8


class CheckStyle(QProxyStyle):
    """Fusion, with check boxes and item-view checks drawn as a box plus an accent tick, and radio buttons as a ring
    with an accent centre dot."""

    def __init__(self):
        super().__init__(QStyleFactory.create("Fusion"))

    def name(self):  # noqa: N802 - Qt name
        # Report the base style: restoring a saved style name (tests) then gets Fusion back instead of
        # an unknown "CheckStyle" that setStyle() cannot create.
        return "Fusion"

    def pixelMetric(self, metric, option=None, widget=None):  # noqa: N802 - Qt name
        if metric in (QStyle.PixelMetric.PM_IndicatorWidth, QStyle.PixelMetric.PM_IndicatorHeight,
                      QStyle.PixelMetric.PM_ExclusiveIndicatorWidth,
                      QStyle.PixelMetric.PM_ExclusiveIndicatorHeight):
            return SIZE
        return super().pixelMetric(metric, option, widget)

    def drawPrimitive(self, element, option, painter, widget=None):  # noqa: N802 - Qt name
        if element in (QStyle.PrimitiveElement.PE_IndicatorCheckBox,
                       QStyle.PrimitiveElement.PE_IndicatorItemViewItemCheck):
            self._paint_check(option, painter)
            return
        if element == QStyle.PrimitiveElement.PE_IndicatorRadioButton:
            self._paint_radio(option, painter)
            return
        super().drawPrimitive(element, option, painter, widget)

    def _colours(self, option):
        """Border and mark colours for the current state, shared by check boxes and radios."""
        colours = theme.colors()
        enabled = bool(option.state & QStyle.StateFlag.State_Enabled)
        hover = bool(option.state & QStyle.StateFlag.State_MouseOver) and enabled
        border = QColor(colours["border"] if not enabled else
                        colours["accent"] if hover else colours["check"])
        mark = QColor(colours["accent"] if enabled else colours["muted"])
        return border, mark

    def _paint_radio(self, option, painter):
        border, mark = self._colours(option)
        checked = bool(option.state & QStyle.StateFlag.State_On)

        rect = QRectF(option.rect).adjusted(0.5, 0.5, -0.5, -0.5)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(QPen(border, 1.0))
        painter.setBrush(QColor(theme.colors()["input"]))
        painter.drawEllipse(rect)
        if checked:
            dot = rect.adjusted(rect.width() * 0.30, rect.height() * 0.30,
                                -rect.width() * 0.30, -rect.height() * 0.30)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(mark)
            painter.drawEllipse(dot)
        painter.restore()

    def _paint_check(self, option, painter):
        colours = theme.colors()
        border, tick = self._colours(option)
        checked = bool(option.state & QStyle.StateFlag.State_On)
        partial = bool(option.state & QStyle.StateFlag.State_NoChange)

        rect = QRectF(option.rect).adjusted(0.5, 0.5, -0.5, -0.5)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(QPen(border, 1.0))
        painter.setBrush(QColor(colours["input"]))
        painter.drawRoundedRect(rect, RADIUS, RADIUS)
        if checked or partial:
            painter.setPen(QPen(tick, TICK_WIDTH, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap,
                                Qt.PenJoinStyle.RoundJoin))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            width, height = rect.width(), rect.height()
            path = QPainterPath()
            if partial:
                path.moveTo(rect.left() + width * 0.28, rect.top() + height * 0.50)
                path.lineTo(rect.left() + width * 0.72, rect.top() + height * 0.50)
            else:
                path.moveTo(rect.left() + width * 0.24, rect.top() + height * 0.53)
                path.lineTo(rect.left() + width * 0.43, rect.top() + height * 0.73)
                path.lineTo(rect.left() + width * 0.78, rect.top() + height * 0.29)
            painter.drawPath(path)
        painter.restore()


def install():
    """Give the application the tick-and-radio drawing style (safe to call more than once)."""
    app = QApplication.instance()
    if app is None or isinstance(app.style(), CheckStyle):
        return
    app.setStyle(CheckStyle())
