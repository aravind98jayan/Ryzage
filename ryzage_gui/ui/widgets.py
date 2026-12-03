"""Custom-painted widgets (no matplotlib needed) and small reusable controls."""

from PySide6.QtCore import QPoint, QPointF, QRect, QRectF, QSize, Qt, QTimer, QVariantAnimation, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QFontMetrics, QIcon, QPainter, QPen, QPixmap
from PySide6.QtWidgets import (
    QComboBox, QDoubleSpinBox, QLayout, QAbstractButton, QButtonGroup, QFrame, QHBoxLayout, QLabel,
    QProgressBar, QPushButton, QScrollArea, QSizePolicy, QSpinBox, QStackedWidget, QToolButton, QVBoxLayout, QWidget,
)

from ryzage_gui.core.dashboard import BUCKET_LABELS, BUCKETS
from ryzage_gui.core.exporters import VERDICT_COLORS, verdict_color
from ryzage_gui.core.settings import (
    SCHEDULE_MULTIPLIERS, SCHEDULE_UNITS, SIZE_MB, SIZE_RANGES, SIZE_UNITS,
)
from ryzage_gui.core.viewmodel import short_verdict
from ryzage_gui.ui import motion, theme

ENTROPY_FLAG = 7.2


def _repolish(widget):
    widget.style().unpolish(widget)
    widget.style().polish(widget)


class ToggleSwitch(QAbstractButton):
    """A two-position switch (off = left, on = right) with a sliding knob. Used for Basic / Pro."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setFixedSize(40, 22)                 # fits the 160 px sidebar beside the Basic / Pro labels
        self._pos = 0.0
        self._anim = None
        self.toggled.connect(self._slide)

    def setChecked(self, checked):
        quiet = self.signalsBlocked()
        super().setChecked(checked)
        if quiet:                                   # set from code (not by the user): jump, do not animate
            self._stop()
            self._pos = 1.0 if self.isChecked() else 0.0
            self.update()

    def _stop(self):
        if self._anim is not None:
            try:
                self._anim.valueChanged.disconnect()
                self._anim.stop()
                self._anim.deleteLater()
            except RuntimeError:
                pass
            self._anim = None

    def _slide(self, checked):
        target = 1.0 if checked else 0.0
        self._stop()
        if not motion.ENABLED:
            self._pos = target
            self.update()
            return
        anim = QVariantAnimation(self)
        anim.setDuration(180)
        anim.setStartValue(self._pos)
        anim.setEndValue(target)
        anim.setEasingCurve(motion.smooth())
        anim.valueChanged.connect(self._step)
        self._anim = anim
        anim.start()

    def _step(self, value):
        self._pos = float(value)
        self.update()

    def sizeHint(self):
        return self.size()

    def paintEvent(self, _event):
        c = theme.colors()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        track = QColor(c["accent"]) if self._pos > 0.5 else QColor(c["panel2"])
        painter.setPen(QPen(QColor(c["accent"] if self.hasFocus() else c["border"]), 1.5 if self.hasFocus() else 1))
        painter.setBrush(QBrush(track))
        painter.drawRoundedRect(QRectF(0.5, 0.5, w - 1, h - 1), (h - 1) / 2, (h - 1) / 2)
        d = h - 8
        x = 4 + (w - h) * self._pos
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QBrush(QColor(c["on_accent"] if self._pos > 0.5 else c["text"])))
        painter.drawEllipse(QRectF(x, 4, d, d))


class NoticeBar(QWidget):
    """Banners in the sidebar (vault reminder, files moved to the Recycle Bin), each with a close button."""
    dismissed = Signal(int)                 # notice id

    def __init__(self, parent=None):
        super().__init__(parent)
        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(8)

    def set_notices(self, notices):
        while self._layout.count():
            item = self._layout.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()
        for notice in notices:
            frame = QFrame()
            frame.setObjectName("notice")
            row = QHBoxLayout(frame)
            row.setContentsMargins(10, 8, 6, 8)
            row.setSpacing(6)
            body = QLabel(notice["text"])
            body.setObjectName("noticebody")
            body.setWordWrap(True)
            body.setTextFormat(Qt.TextFormat.PlainText)
            close = QToolButton()
            close.setText("\u00d7")
            close.setObjectName("noticeclose")
            close.setToolTip("Dismiss")
            close.setCursor(Qt.CursorShape.PointingHandCursor)
            close.clicked.connect(lambda _=False, i=notice["id"]: self.dismissed.emit(i))
            row.addWidget(body, 1)
            row.addWidget(close, 0, Qt.AlignmentFlag.AlignTop)
            self._layout.addWidget(frame)
        self.setVisible(bool(notices))


class _Sweep:
    """Mixin: `_t` runs 0 -> 1 when `sweep()` is called, so charts can draw themselves in."""
    _t = 1.0

    def sweep(self, duration=900):
        if not motion.ENABLED:
            self._t = 1.0
            self.update()
            return
        old = getattr(self, "_sweep_anim", None)
        if old is not None:
            try:
                old.valueChanged.disconnect()
                old.finished.disconnect()
                old.stop()
                old.deleteLater()        # otherwise every refresh leaves another animation object behind
            except RuntimeError:
                pass
        self._t = 0.0
        anim = QVariantAnimation(self)
        anim.setDuration(duration)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.setEasingCurve(motion.smooth())
        anim.valueChanged.connect(self._sweep_step)
        anim.finished.connect(self._sweep_done)
        self._sweep_anim = anim
        anim.start()

    def _sweep_step(self, value):
        self._t = float(value)
        self.update()

    def _sweep_done(self):
        self._t = 1.0
        self.update()


class ScoreGauge(_Sweep, QWidget):
    """270-degree arc gauge showing the risk score."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._score, self._max, self._verdict = 0, 100, ""
        self._color = QColor("#94a3b8")
        self.setMinimumSize(190, 190 + self.LABEL_STRIP)

    LABEL_STRIP = 30                 # room under the ring for the verdict, so it never sits on the ring's open part

    def set_value(self, score, max_score, verdict):
        changed = (score, verdict) != getattr(self, "_last", None)
        self._last = (score, verdict)
        self._score, self._max, self._verdict = score, max(max_score, 1), short_verdict(verdict)
        self._color = QColor(verdict_color(verdict))
        if changed:
            self.sweep(800)
        else:
            self.update()

    def paintEvent(self, event):
        c = theme.colors()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        area_h = self.height() - self.LABEL_STRIP
        side = min(self.width(), area_h) - 30
        rect = QRectF((self.width() - side) / 2, (area_h - side) / 2, side, side)

        track = QPen(QColor(c["border"]), 14)
        track.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(track)
        p.drawArc(rect, 225 * 16, -270 * 16)

        value = QPen(self._color, 14)
        value.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(value)
        p.drawArc(rect, 225 * 16, int(-270 * 16 * min(self._score / self._max, 1.0) * self._t))

        p.setPen(QColor(c["text"]))
        big = QFont(self.font())
        big.setPointSize(30)
        big.setBold(True)
        p.setFont(big)
        p.drawText(QRectF(rect.x(), rect.y() + side * 0.22, side, side * 0.3), Qt.AlignmentFlag.AlignCenter, str(int(round(self._score * self._t))))

        small = QFont(self.font())
        small.setPointSize(9)
        p.setFont(small)
        p.setPen(QColor(c["muted"]))
        p.drawText(QRectF(rect.x(), rect.y() + side * 0.50, side, side * 0.12), Qt.AlignmentFlag.AlignCenter,
                   "of {}".format(self._max))
        label = QFont(self.font())
        label.setPointSize(10)
        label.setBold(True)
        room = max(40, self.width() - 12)
        while label.pointSize() > 7 and QFontMetrics(label).horizontalAdvance(self._verdict) > room:
            label.setPointSize(label.pointSize() - 1)         # shrink to fit instead of cutting the verdict short
        p.setFont(label)
        p.setPen(self._color)
        text = QFontMetrics(label).elidedText(self._verdict, Qt.TextElideMode.ElideRight, room)
        p.drawText(QRectF(6, area_h, self.width() - 12, self.LABEL_STRIP), Qt.AlignmentFlag.AlignCenter, text)
        p.end()


class WrapLabel(QLabel):
    """A word-wrapped label that always gets the height its wrapped text needs. A plain wrapped QLabel inside nested
    layouts is often given room for one line only, which cut the second line of the category descriptions off."""

    def __init__(self, text="", parent=None):
        super().__init__(text, parent)
        self.setWordWrap(True)
        self._fitting = False

    def setText(self, text):  # noqa: N802 - Qt name
        # Wrapped labels are reused in pop-ups. Clear the previous height so
        # the next message can size its card to the new text.
        self.setMinimumHeight(0)
        super().setText(text)
        self.updateGeometry()

    def resizeEvent(self, event):  # noqa: N802 - Qt name
        super().resizeEvent(event)
        if self._fitting or self.width() < 20:
            return
        self._fitting = True
        try:
            m = self.contentsMargins()
            need = self.heightForWidth(self.width()) + m.top() + m.bottom()      # the label's own margins were cut off the end of the text
            if need > 0 and need != self.minimumHeight():
                self.setMinimumHeight(need)
        finally:
            self._fitting = False


class ExpandableBreakdown(QWidget):
    """Score categories as clickable rows. Click one to see what it checks and
    the exact evidence behind its points."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(2)
        self._open = set()
        self._details = []
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

    def set_details(self, details):
        self._details = list(details)
        while self._layout.count():
            item = self._layout.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()
        for detail in self._details:
            self._layout.addWidget(self._row(detail))

    def _row(self, detail):
        box = QFrame()
        layout = QVBoxLayout(box)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        header = QHBoxLayout()
        header.setSpacing(8)
        opened = detail["key"] in self._open
        toggle = QPushButton(("\u25BE  " if opened else "\u25B8  ") + detail["title"])
        toggle.setProperty("section", True)
        toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        toggle.setToolTip("Click to see what this category checks and what was found")
        bar = QProgressBar()
        bar.setRange(0, max(detail["cap"], 1))
        bar.setValue(min(detail["points"], max(detail["cap"], 1)))
        bar.setTextVisible(False)
        bar.setFixedWidth(80)
        value = QLabel("{}/{}".format(detail["points"], detail["cap"]))
        value.setObjectName("muted")
        value.setMinimumWidth(44)
        header.addWidget(toggle, 1)
        header.addWidget(bar)
        header.addWidget(value)
        layout.addLayout(header)
        body = WrapLabel("<span style='color:{}'>{}</span><br>{}".format(
            theme.colors()["muted"], _esc(detail["description"]), "<br>".join("&bull; " + _esc(l) for l in detail["lines"])))
        body.setTextFormat(Qt.TextFormat.RichText)
        body.setWordWrap(True)
        body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        body.setContentsMargins(20, 4, 4, 8)
        layout.addWidget(body)
        body.setVisible(opened)                         # only after it has a parent: shown before that it opens as a window of its own

        def flip(_checked=False, key=detail["key"], title=detail["title"]):
            now_open = not body.isVisible()
            body.setVisible(now_open)
            toggle.setText(("\u25BE  " if now_open else "\u25B8  ") + title)
            (self._open.add if now_open else self._open.discard)(key)
        toggle.clicked.connect(flip)
        return box


def _esc(text):
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


LEVEL_COLORS = {"Strong": "#ef4444", "Moderate": "#f59e0b", "Minor": "#38bdf8"}


class ExplainView(QScrollArea):
    """'Explain this finding': one collapsible card per signal, each saying what it is, why it matters,
    innocent causes and how to verify it. Built lazily by the detail panel, only when its tab is opened."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)       # no scroll bar to see: the wheel scrolls
        self.viewport().setAutoFillBackground(False)
        self._holder = QWidget()
        self._layout = QVBoxLayout(self._holder)
        self._layout.setContentsMargins(4, 4, 4, 4)
        self._layout.setSpacing(8)
        self.setWidget(self._holder)
        self._open = set()

    def clear(self):
        while self._layout.count():
            item = self._layout.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()

    def set_content(self, data):
        self.clear()
        self._open.clear()
        muted = theme.colors()["muted"]
        for line in data["summary"]:
            label = WrapLabel(_esc(line))
            label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self._layout.addWidget(label)
        for card in data["cards"]:
            self._layout.addWidget(self._card(card, muted))
        self._layout.addStretch(1)

    def _card(self, card, muted):
        key = card["family"]
        opened = key in self._open
        frame = QFrame()
        frame.setObjectName("card")
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(2)
        color = LEVEL_COLORS.get(card["level"], "#94a3b8")
        title = "{}  \u00b7  {}".format(card["title"], card["level"])
        toggle = QPushButton(("\u25BE  " if opened else "\u25B8  ") + title)
        toggle.setProperty("section", True)
        toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        toggle.setStyleSheet("text-align:left; border-left: 3px solid {}; padding-left:8px;".format(color))
        layout.addWidget(toggle)
        parts = ["<b>What it is.</b> " + _esc(card["what"]), "<b>Why it matters.</b> " + _esc(card["why"]),
                 "<b>Innocent causes.</b> " + _esc(card["innocent"]),
                 "<b>How to check it yourself</b><br>" + "<br>".join("&bull; " + _esc(v) for v in card["verify"])]
        if card["evidence"]:
            parts.insert(0, "<span style='color:{}'>Found: {}</span>".format(
                muted, _esc("; ".join(card["evidence"][:3]))))
        body = WrapLabel("<br><br>".join(parts))
        body.setTextFormat(Qt.TextFormat.RichText)
        body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        body.setContentsMargins(12, 6, 4, 6)
        layout.addWidget(body)
        body.setVisible(opened)                         # only after it has a parent: shown before that it opens as a window of its own

        def flip(_checked=False):
            now_open = not body.isVisible()
            body.setVisible(now_open)
            toggle.setText(("\u25BE  " if now_open else "\u25B8  ") + title)
            (self._open.add if now_open else self._open.discard)(key)
        toggle.clicked.connect(flip)
        return frame


class DonutChart(_Sweep, QWidget):
    """Verdict mix as a ring, with the total in the middle."""

    COLORS = {"CRITICAL": VERDICT_COLORS["CRITICAL"], "HIGH": VERDICT_COLORS["HIGH"], "MEDIUM": VERDICT_COLORS["MEDIUM"],
              "LOW": VERDICT_COLORS["LOW"], "CLEAN": VERDICT_COLORS["NO INDICATORS"], "TEST": VERDICT_COLORS["TEST"]}

    def __init__(self, parent=None):
        super().__init__(parent)
        self._counts = {}
        self.setMinimumSize(150, 150)

    def set_counts(self, counts):
        changed = dict(counts) != self._counts
        self._counts = dict(counts)
        if changed:
            self.sweep(900)
        else:
            self.update()

    def paintEvent(self, event):
        c = theme.colors()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        side = min(self.width(), self.height()) - 24
        rect = QRectF((self.width() - side) / 2, (self.height() - side) / 2, side, side)
        total = sum(self._counts.get(b, 0) for b in BUCKETS)
        pen = QPen(QColor(c["border"]), 16)
        p.setPen(pen)
        p.drawArc(rect, 0, 360 * 16)
        if total:
            start = 90 * 16
            for bucket in BUCKETS:
                n = self._counts.get(bucket, 0)
                if not n:
                    continue
                span = -int(round(360 * 16 * n / total * self._t))
                pen = QPen(QColor(self.COLORS[bucket]), 16)
                p.setPen(pen)
                p.drawArc(rect, start, span)
                start += span
        p.setPen(QColor(c["text"]))
        big = QFont(self.font())
        big.setPointSize(22)
        big.setBold(True)
        p.setFont(big)
        p.drawText(QRectF(rect.x(), rect.y() + side * 0.28, side, side * 0.3), Qt.AlignmentFlag.AlignCenter, str(total))
        small = QFont(self.font())
        small.setPointSize(9)
        p.setFont(small)
        p.setPen(QColor(c["muted"]))
        p.drawText(QRectF(rect.x(), rect.y() + side * 0.54, side, side * 0.16), Qt.AlignmentFlag.AlignCenter, "scans")
        p.end()

    @classmethod
    def legend_html(cls, counts):
        parts = ["<span style='color:{}'>&#9679;</span> {} <b>{}</b>".format(cls.COLORS[b], BUCKET_LABELS[b], counts.get(b, 0))
                 for b in BUCKETS]
        return "<br>".join(parts)


class TrendBars(_Sweep, QWidget):
    """Scans per day for the last 7 days; the red part is HIGH/CRITICAL."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._days = []
        self._hover = -1
        self.setMinimumHeight(150)
        self.setMouseTracking(True)

    day_clicked = Signal(object)            # datetime.date of the bar that was clicked

    def set_data(self, days):
        changed = list(days) != self._days
        self._days = list(days)
        if changed:
            self.sweep(900)
        else:
            self.update()

    def mousePressEvent(self, event):
        if self._days:
            slot = self.width() / len(self._days)
            index = int(event.position().x() // slot)
            if 0 <= index < len(self._days):
                self.day_clicked.emit(self._days[index]["date"])

    def mouseMoveEvent(self, event):
        self.setCursor(Qt.CursorShape.PointingHandCursor if self._days else Qt.CursorShape.ArrowCursor)
        index = int(event.position().x() // (self.width() / len(self._days))) if self._days else -1
        if index != self._hover:
            self._hover = index
            self.update()

    def leaveEvent(self, event):  # noqa: N802 - Qt name
        if self._hover != -1:
            self._hover = -1
            self.update()
        super().leaveEvent(event)

    def paintEvent(self, event):
        c = theme.colors()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        if not self._days:
            p.end()
            return
        top, bottom = 18, 22
        plot_h = self.height() - top - bottom
        slot = self.width() / len(self._days)
        peak = max(max(d["total"] for d in self._days), 1)
        for i, d in enumerate(self._days):
            if i == self._hover:                          # the day under the cursor is highlighted
                wash = QColor(c["accent"])
                wash.setAlpha(80)
                edge = QColor(c["accent"])
                edge.setAlpha(170)
                p.setPen(QPen(edge, 1))
                p.setBrush(QBrush(wash))
                p.drawRoundedRect(QRectF(i * slot + 2, 2, slot - 4, self.height() - 4), 8, 8)
            x = i * slot + slot * 0.2
            w = slot * 0.6
            h = plot_h * d["total"] / peak * self._t
            y = top + plot_h - h
            p.setPen(Qt.PenStyle.NoPen)
            if d["total"]:
                p.setBrush(QBrush(QColor(c["accent"])))
                p.drawRoundedRect(QRectF(x, y, w, h), 4, 4)
                if d["high"]:
                    hh = h * d["high"] / d["total"]
                    p.setBrush(QBrush(QColor("#ef4444")))
                    p.drawRoundedRect(QRectF(x, top + plot_h - hh, w, hh), 4, 4)
                p.setPen(QColor(c["text"]))
                p.drawText(QRectF(i * slot, y - 16, slot, 14), Qt.AlignmentFlag.AlignCenter, str(d["total"]))
            else:
                p.setBrush(QBrush(QColor(c["border"])))
                p.drawRoundedRect(QRectF(x, top + plot_h - 3, w, 3), 1.5, 1.5)
            p.setPen(QColor(c["muted"]))
            p.drawText(QRectF(i * slot, self.height() - bottom + 4, slot, 16), Qt.AlignmentFlag.AlignCenter,
                       d["date"].strftime("%a"))
        p.end()


class SectionChart(QWidget):
    """Entropy (0-8) per PE section; sections above the packing threshold are red."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._sections = []
        self.setMinimumHeight(190)

    def set_sections(self, sections):
        self._sections = list(sections or [])
        self.update()

    def paintEvent(self, event):
        c = theme.colors()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        if not self._sections:
            p.setPen(QColor(c["muted"]))
            p.drawText(QRectF(self.rect()), Qt.AlignmentFlag.AlignCenter, "No section data (not a PE file)")
            p.end()
            return
        left, bottom, top = 34, 30, 12
        plot_h = self.height() - bottom - top
        plot_w = self.width() - left - 8

        p.setPen(QPen(QColor(c["border"]), 1))
        for tick in (0, 2, 4, 6, 8):
            y = top + plot_h * (1 - tick / 8)
            p.drawLine(QPointF(left, y), QPointF(left + plot_w, y))
            p.setPen(QColor(c["muted"]))
            p.drawText(QRectF(0, y - 8, left - 6, 16), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, str(tick))
            p.setPen(QPen(QColor(c["border"]), 1))

        slot = plot_w / len(self._sections)
        bar_w = min(slot * 0.6, 56)
        for i, s in enumerate(self._sections):
            h = plot_h * min(s["entropy"] / 8, 1)
            x = left + i * slot + (slot - bar_w) / 2
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(QColor("#ef4444" if s.get("flagged") else c["accent"])))
            p.drawRoundedRect(QRectF(x, top + plot_h - h, bar_w, h), 4, 4)
            p.setPen(QColor(c["muted"]))
            name = QFontMetrics(p.font()).elidedText(s["name"] or "?", Qt.TextElideMode.ElideRight, int(slot))
            p.drawText(QRectF(left + i * slot, self.height() - bottom + 4, slot, 18), Qt.AlignmentFlag.AlignCenter, name)

        y = top + plot_h * (1 - ENTROPY_FLAG / 8)
        p.setPen(QPen(QColor("#ef4444"), 1, Qt.PenStyle.DashLine))
        p.drawLine(QPointF(left, y), QPointF(left + plot_w, y))
        p.end()


class VerdictBadge(QLabel):
    def __init__(self, parent=None, compact=False):
        super().__init__(parent)
        self._compact = compact
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_verdict("")

    def set_verdict(self, verdict):
        if not verdict:
            self.hide()
            return
        self.setText(short_verdict(verdict))
        if self._compact:                  # the Scan page's attention rows keep the badge, a little smaller
            self.setStyleSheet("background:{};color:#0b1020;border-radius:9px;padding:2px 9px;"
                               "font-size:11px;font-weight:700;".format(verdict_color(verdict)))
        else:
            self.setStyleSheet("background:{};color:#0b1020;border-radius:11px;padding:3px 12px;font-weight:700;".format(
                verdict_color(verdict)))
        # Never show() a badge that has no parent: Qt makes it a tiny top-level window that flashes for a few
        # milliseconds until the badge is put into a layout. Every badge is now created with its parent.
        if self.parentWidget() is not None:
            self.show()


class StatCard(QFrame):
    """One number in the session summary. Clickable: it filters the results table below it."""

    clicked = Signal()

    def __init__(self, title, parent=None, tooltip=""):
        super().__init__(parent)
        self.setObjectName("card")
        self.setProperty("statcard", True)
        self._active = False
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        if tooltip:
            self.setToolTip(tooltip)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(2)
        self._title = QLabel(title)
        self._title.setObjectName("muted")
        self._value = QLabel("0")
        self._value.setObjectName("statValue")
        layout.addWidget(self._title)
        layout.addWidget(self._value)

    def set_value(self, value, color=None):
        self._value.setText(str(value))
        self._value.setStyleSheet("color:{};".format(color) if color else "")

    def set_active(self, active):
        """Draw this card as the current filter (clicking it again clears the filter)."""
        active = bool(active)
        if active == self._active:
            return
        self._active = active
        self.setProperty("active", active)
        _repolish(self)

    def mouseReleaseEvent(self, event):  # noqa: N802 - Qt name
        if event.button() == Qt.MouseButton.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event):  # noqa: N802 - Qt name
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.clicked.emit()
            event.accept()
            return
        super().keyPressEvent(event)


def hide_spin_buttons(box):
    """Hide a number box's native up/down arrows; the value is typed.

    ButtonSymbols.NoButtons looks like the obvious switch, but Fusion then lays the inner text field out one pixel
    wide (the value is there but cannot be read). Zero-sized subcontrols leave the text field at full width.
    """
    box.setStyleSheet(
        "QSpinBox::up-button, QSpinBox::down-button, QDoubleSpinBox::up-button, QDoubleSpinBox::down-button "
        "{ width: 0px; height: 0px; border: none; background: transparent; }")


def build_schedule_editor(value, unit):
    """A number box with a unit menu beside it for the scan interval.

    Changing the unit keeps the interval and converts the number (24 hours -> 1 day -> 1440 minutes), so the
    choice is never silently changed. Returns (row widget, number box, unit menu).
    """
    unit = unit if unit in SCHEDULE_UNITS else "hours"
    row = QWidget()
    layout = QHBoxLayout(row)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(8)
    box = NoWheelSpinBox()
    box.setMinimumWidth(90)
    box.setAlignment(Qt.AlignmentFlag.AlignCenter)       # the number sits in the middle of the box, not at the left
    hide_spin_buttons(box)                                # type the number: no tiny up/down arrows
    box.setKeyboardTracking(False)
    menu = Combo()
    for key, label, tip in (
        ("minutes", "Minutes", "Useful for frequent checks; scans start after the previous run finishes."),
        ("hours", "Hours", "Run scheduled scans at this many hours apart."),
        ("days", "Days", "Run scheduled scans at this many days apart."),
    ):
        menu.addItem(label, key)
        menu.setItemData(menu.count() - 1, tip, Qt.ItemDataRole.ToolTipRole)
    state = {"unit": unit}

    def refresh_tooltips():
        box.setToolTip("How many {} between scheduled scans ({} to {}).".format(
            state["unit"], *SCHEDULE_UNITS[state["unit"]]))
        menu.setToolTip(menu.currentData(Qt.ItemDataRole.ToolTipRole) or "Choose the time unit for scheduled scans.")

    def apply(new_value, new_unit, convert=False):
        """Show <new_value> in <new_unit>. convert=True keeps the interval when the unit changes."""
        new_unit = new_unit if new_unit in SCHEDULE_UNITS else "hours"
        try:
            new_value = int(new_value)
        except (TypeError, ValueError):
            new_value = 24
        if convert and new_unit != state["unit"]:
            seconds = new_value * SCHEDULE_MULTIPLIERS[state["unit"]]
            new_value = int(round(seconds / SCHEDULE_MULTIPLIERS[new_unit]))
        low, high = SCHEDULE_UNITS[new_unit]
        menu.blockSignals(True)
        box.blockSignals(True)                  # one change, one valueChanged: no half-converted interval
        menu.setCurrentIndex(max(0, menu.findData(new_unit)))
        box.setRange(low, high)
        box.setValue(max(low, min(high, new_value)))
        box.blockSignals(False)
        menu.blockSignals(False)
        state["unit"] = new_unit
        refresh_tooltips()

    def change_unit(_index):
        apply(box.value(), menu.currentData(), convert=True)

    menu.currentIndexChanged.connect(change_unit)
    box._sched_apply = apply                   # used by set_schedule_editor() when settings are reloaded
    apply(value, unit)
    layout.addWidget(box)
    layout.addWidget(menu)
    return row, box, menu


def set_schedule_editor(box, menu, value, unit):
    """Show a stored interval in an editor built by build_schedule_editor, without converting it.

    The settings page is reloaded whenever the wizard or another page changes the schedule, so the stored number
    and unit must appear exactly as stored; converting here would turn 24 hours into 1 day on every reload.
    """
    apply = getattr(box, "_sched_apply", None)
    if apply is not None:
        apply(value, unit)


def build_size_editor(value_mb, unit):
    """A number box with a KB / MB / GB menu for the "skip files larger than" limit.

    The limit is kept in MB. Changing the menu only changes how that same limit is shown; the limit itself does
    not move until the number is edited. A number typed in GB (1.5) therefore becomes exactly 1536 MB.
    Returns (row widget, number box, unit menu).
    """
    unit = unit if unit in SIZE_UNITS else "MB"
    row = QWidget()
    layout = QHBoxLayout(row)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(8)
    box = NoWheelDoubleSpinBox()
    box.setMinimumWidth(90)
    box.setAlignment(Qt.AlignmentFlag.AlignCenter)
    hide_spin_buttons(box)                                # type the number: no tiny up/down arrows
    box.setKeyboardTracking(False)
    menu = Combo()
    for key, label, tip in (
        ("KB", "KB", "Kilobytes: 1 KB = 1024 bytes. Useful for a strict size cap."),
        ("MB", "MB", "Megabytes: 1 MB = 1024 KB. The usual choice."),
        ("GB", "GB", "Gigabytes: 1 GB = 1024 MB. For large archives and installers."),
    ):
        menu.addItem(label, key)
        menu.setItemData(menu.count() - 1, tip, Qt.ItemDataRole.ToolTipRole)
    state = {"mb": 0.0, "unit": unit}

    def refresh_tooltips():
        box.setToolTip("Files larger than this are skipped. 0 means no limit.")
        menu.setToolTip(menu.currentData(Qt.ItemDataRole.ToolTipRole) or "Choose the size unit.")

    def show_mb(mb):
        low, high = SIZE_RANGES[state["unit"]]
        # Small values need decimals in a larger unit, otherwise 500 KB would read "0 MB" (which means no limit).
        if state["unit"] == "KB":
            decimals = 0
        elif state["unit"] == "MB":
            decimals = 0 if mb == 0 or mb >= 1 else (2 if mb >= 0.01 else 3)
        else:
            decimals = 0 if mb == 0 else (3 if mb >= 1 else 6)
        box.blockSignals(True)                       # showing a value is not an edit
        box.setDecimals(decimals)
        box.setRange(low, high)
        box.setValue(max(low, min(high, mb / SIZE_MB[state["unit"]])))
        box.blockSignals(False)

    def apply(mb, new_unit):
        try:
            mb = float(mb)
        except (TypeError, ValueError):
            mb = 0.0
        state["mb"] = max(0.0, min(4096.0, mb))
        state["unit"] = new_unit if new_unit in SIZE_UNITS else "MB"
        menu.blockSignals(True)
        menu.setCurrentIndex(max(0, menu.findData(state["unit"])))
        menu.blockSignals(False)
        show_mb(state["mb"])
        refresh_tooltips()

    def edited(value):
        state["mb"] = max(0.0, min(4096.0, value * SIZE_MB[state["unit"]]))

    def change_unit(_index):
        box.interpretText()                          # commit a half-typed number before converting
        new_unit = menu.currentData()
        if new_unit == state["unit"]:
            return
        state["unit"] = new_unit
        show_mb(state["mb"])
        refresh_tooltips()

    box.valueChanged.connect(edited)
    menu.currentIndexChanged.connect(change_unit)
    box._size_apply = apply                          # used by set_size_editor() when settings are reloaded
    box._size_mb = lambda: state["mb"]
    apply(value_mb, unit)
    layout.addWidget(box)
    layout.addWidget(menu)
    return row, box, menu


def set_size_editor(box, menu, value_mb, unit):
    """Show a stored size limit in an editor built by build_size_editor."""
    apply = getattr(box, "_size_apply", None)
    if apply is not None:
        apply(value_mb, unit)


class DropZone(QFrame):
    """Drop files/folders here, or click to browse."""

    paths_dropped = Signal(list)
    clicked = Signal()
    drag_active = Signal(bool)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("drop")
        self.setAcceptDrops(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(110)
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        # WrapLabel, not a plain QLabel: a wrapped label inside nested layouts is often given room for its first
        # line only, which cut the last line of the hint ("executed") off at the bottom of the box on a scaled display.
        title = WrapLabel("Drop files or folders here to analyze")
        title.setObjectName("h2")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hint = WrapLabel("or click to browse\nfiles are analyzed statically and never executed")
        hint.setObjectName("muted")
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)   # two short lines fit the narrower middle panel
        for label in (title, hint):
            # Take the full width of the box so the text wraps once, at the box edge, instead of at its own
            # size hint (which made the title wrap in a wide box and then ran out of height).
            label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        layout.addWidget(title)
        layout.addWidget(hint)

    def _set_hover(self, value):
        self.setProperty("hover", value)
        _repolish(self)

    def mousePressEvent(self, event):
        self.clicked.emit()

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self._set_hover(True)
            self.drag_active.emit(True)

    def dragLeaveEvent(self, event):
        self._set_hover(False)
        self.drag_active.emit(False)

    def dropEvent(self, event):
        self._set_hover(False)
        self.drag_active.emit(False)
        paths = [u.toLocalFile() for u in event.mimeData().urls() if u.isLocalFile()]
        if paths:
            self.paths_dropped.emit(paths)
            event.acceptProposedAction()


def make_app_icon():
    """Window, taskbar and tray icon: every size the .ico carries, plus the full-size PNG."""
    import os

    base = os.path.join(os.path.dirname(__file__), "assets")
    icon = QIcon()
    for name in ("ryzage-logo.ico", "ryzage-logo.png"):
        path = os.path.join(base, name)
        if os.path.exists(path):
            icon.addFile(path)
    if icon.isNull() or not icon.availableSizes():
        pixmap = QPixmap(os.path.join(base, "ryzage-logo.png"))
        if pixmap.isNull():
            raise RuntimeError("Could not load the Ryzage logo from {}".format(base))
        return QIcon(pixmap)
    return icon



class FlowLayout(QLayout):
    """Lays widgets out left to right and wraps to a new line when the row is full (like flex-wrap in the preview),
    so a row of buttons never forces the panel wider than the window."""

    def __init__(self, parent=None, spacing=8, justify=False):
        super().__init__(parent)
        self._items = []
        self._space = spacing
        self._justify = justify                        # spread items to both edges when they fit on one line
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item):  # noqa: N802 - Qt name
        self._items.append(item)

    def addStretch(self, _=0):  # noqa: N802 - lets callers written for a box layout keep working
        pass

    def count(self):
        return len(self._items)

    def itemAt(self, index):  # noqa: N802
        return self._items[index] if 0 <= index < len(self._items) else None

    def takeAt(self, index):  # noqa: N802
        return self._items.pop(index) if 0 <= index < len(self._items) else None

    def expandingDirections(self):  # noqa: N802
        return Qt.Orientation(0)

    def hasHeightForWidth(self):  # noqa: N802
        return True

    def heightForWidth(self, width):  # noqa: N802
        return self._do(QRect(0, 0, width, 0), True)

    def setGeometry(self, rect):  # noqa: N802
        super().setGeometry(rect)
        self._do(rect, False)

    def sizeHint(self):  # noqa: N802
        return self.minimumSize()

    def minimumSize(self):  # noqa: N802
        size = QSize()
        for item in self._items:
            size = size.expandedTo(item.minimumSize())
        m = self.contentsMargins()
        return size + QSize(m.left() + m.right(), m.top() + m.bottom())

    def _do(self, rect, test):
        m = self.contentsMargins()
        area = rect.adjusted(m.left(), m.top(), -m.right(), -m.bottom())
        lines, line, line_h = [], [], 0
        x = area.x()
        for item in self._items:
            if item.isEmpty():                          # a hidden widget takes no room
                continue
            hint = item.sizeHint()
            if x + hint.width() > area.right() + 1 and line_h > 0:
                lines.append((line, line_h))
                line, line_h, x = [], 0, area.x()
            line.append((item, hint))
            x += hint.width() + self._space
            line_h = max(line_h, hint.height())
        if line:
            lines.append((line, line_h))
        if test:
            return (sum(h for _, h in lines) + self._space * max(0, len(lines) - 1)
                    + m.top() + m.bottom())
        y = area.y()
        for line, line_h in lines:
            gap = self._space
            if self._justify and len(line) > 1:
                used = sum(hint.width() for _, hint in line)
                gap = max(self._space, (area.width() - used) / (len(line) - 1))
            x = area.x()
            for item, hint in line:
                item.setGeometry(QRect(QPoint(round(x), y), hint))
                x += hint.width() + gap
            y += line_h + self._space
        return y - self._space - rect.y() + m.bottom()


class TileRow(QLayout):
    """Equal-width tiles in as few rows as the width allows: all across when there is room, then two by two, then one
    column (`max_cols` caps the number across). A tile never gets narrower than `min_tile`, so nothing is cut off and no horizontal scrollbar is needed."""

    def __init__(self, parent=None, spacing=12, min_tile=150, max_cols=None):
        super().__init__(parent)
        self._items = []
        self._space = spacing
        self._min_tile = min_tile
        self._max_cols = max_cols
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item):  # noqa: N802 - Qt name
        self._items.append(item)

    def count(self):
        return len(self._items)

    def itemAt(self, index):  # noqa: N802
        return self._items[index] if 0 <= index < len(self._items) else None

    def takeAt(self, index):  # noqa: N802
        return self._items.pop(index) if 0 <= index < len(self._items) else None

    def expandingDirections(self):  # noqa: N802
        return Qt.Orientation(0)

    def hasHeightForWidth(self):  # noqa: N802
        return True

    def columns_for(self, width):
        """How many tiles go side by side at this width. The count always divides the tiles evenly (4 tiles: 4, 2, 1)
        so there is never a lone tile left over on the last row."""
        n = len(self._items)
        cols = max(1, min(self._max_cols or n, (width + self._space) // (self._min_tile + self._space)))
        while cols > 1 and n % cols:
            cols -= 1
        return cols

    def heightForWidth(self, width):  # noqa: N802
        return self._do(QRect(0, 0, width, 0), True)

    def minimumHeightForWidth(self, width):  # noqa: N802
        return self._do(QRect(0, 0, width, 0), True)

    def setGeometry(self, rect):  # noqa: N802
        super().setGeometry(rect)
        self._do(rect, False)

    def sizeHint(self):  # noqa: N802
        cols = max(1, min(self._max_cols or len(self._items), len(self._items)))
        width = self._min_tile * cols + self._space * (cols - 1)
        return QSize(width, self.heightForWidth(width))

    def minimumSize(self):  # noqa: N802
        return QSize(self._min_tile, 0)

    def _do(self, rect, test):
        items = [i for i in self._items if not i.isEmpty()]
        if not items:
            return 0
        cols = self.columns_for(rect.width())
        tile_w = (rect.width() - (cols - 1) * self._space) // cols
        y = rect.y()
        for start in range(0, len(items), cols):
            row = items[start:start + cols]
            row_h = max((i.heightForWidth(tile_w) if i.hasHeightForWidth() else i.sizeHint().height()) for i in row)
            if not test:
                for k, item in enumerate(row):
                    item.setGeometry(QRect(rect.x() + k * (tile_w + self._space), y, tile_w, row_h))
            y += row_h + self._space
        return y - self._space - rect.y()


class Combo(QComboBox):
    """A drop-down whose list is one flat panel.

    Two separate things used to show as a grey line above and below the options. Windows drew its own frame around
    the popup (switched off once, before the list is first shown), and Qt's popup container - a QFrame - paints its
    own fill in the few pixels it keeps above and below the list. The container ignores the palette; a widget
    stylesheet is the only way to make it the same colour as the list, so the whole popup reads as one surface.
    """

    def __init__(self, parent=None):
        super().__init__(parent)
        self._popup_unframed = False

    def wheelEvent(self, event):  # noqa: N802 - Qt name
        """A page that scrolls must not change the choice under the pointer. A click opens the list instead."""
        event.ignore()

    def paintEvent(self, event):  # noqa: N802 - Qt name
        """The flat field has no border and no native arrow; draw one small chevron in the theme's muted colour."""
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        pen = QPen(QColor(theme.colors()["muted"]), 1.5)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(pen)
        x = self.width() - 13
        y = self.height() // 2
        painter.drawLine(x - 4, y - 2, x, y + 2)
        painter.drawLine(x, y + 2, x + 4, y - 2)

    def showPopup(self):  # noqa: N802 - Qt name
        popup = self.view().window()
        if not self._popup_unframed:
            popup.setWindowFlags(
                Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint
                | Qt.WindowType.NoDropShadowWindowHint)
            self._popup_unframed = True
        # The container keeps a few pixels above and below the list and paints them with the Fusion style's own
        # grey. A widget stylesheet makes it fill that inset with the list colour, so no band shows; re-applied
        # here so a theme change is picked up on the next open.
        fill = theme.colors()["panel2"]
        sheet = "QFrame {{ background: {}; border: 0; }}".format(fill)
        if popup.styleSheet() != sheet:
            popup.setStyleSheet(sheet)
        view = self.view()
        # A narrow combo (the Watch folders Protection menu) used to clip its longer choices, because the list was
        # never wider than the closed field. Widen the list to its longest option; the field itself keeps its width.
        widest = view.sizeHintForColumn(0) + 2 * view.frameWidth() + 24
        screen = self.screen()
        limit = screen.availableGeometry().width() - 40 if screen is not None else widest
        view.setMinimumWidth(min(max(self.width(), widest), limit))
        super().showPopup()


class NoWheelSpinBox(QSpinBox):
    """A number box that ignores the wheel: scrolling the settings page past it must not change its value."""

    def wheelEvent(self, event):  # noqa: N802 - Qt name
        event.ignore()


class NoWheelDoubleSpinBox(QDoubleSpinBox):
    """A decimal number box that ignores the wheel, for the KB / MB / GB size limit."""

    def wheelEvent(self, event):  # noqa: N802 - Qt name
        event.ignore()


class TabButton(QPushButton):
    """A tab with a little slack either side of its label.

    The stylesheet's padding left the text rectangle exactly as wide as the label, so at a scaled display the
    first and last glyph were clipped. The extra width goes to the label only; the underline is unchanged.
    """

    SLACK = 8

    def sizeHint(self):  # noqa: N802 - Qt name
        hint = super().sizeHint()
        return QSize(hint.width() + self.SLACK, hint.height())


class WrapTabs(QWidget):
    """Tabs whose labels wrap onto a second line instead of hiding behind scroll arrows: every option is always
    visible. The same small API as QTabWidget for what the detail panel uses."""

    currentChanged = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(8)
        self._bar = QWidget()
        self._flow = FlowLayout(self._bar, spacing=4)
        self._stack = QStackedWidget()
        self._group = QButtonGroup(self)
        self._group.setExclusive(True)
        self._buttons = []
        self._group.idClicked.connect(self.setCurrentIndex)
        outer.addWidget(self._bar)
        outer.addWidget(self._stack, 1)

    def addTab(self, widget, name):  # noqa: N802 - Qt name
        index = len(self._buttons)
        button = TabButton(self._label(name))
        button.setProperty("tab", True)
        button.setCheckable(True)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._group.addButton(button, index)
        self._flow.addWidget(button)
        self._buttons.append(button)
        self._stack.addWidget(widget)
        if index == 0:
            button.setChecked(True)
        return index

    @staticmethod
    def _label(name):
        """A lone '&' in a button caption is Qt's keyboard-shortcut marker: 'ATT&CK' showed as 'ATTCK' with an underlined C."""
        return str(name).replace("&", "&&")

    def setTabText(self, index, name):  # noqa: N802 - Qt name
        if 0 <= index < len(self._buttons):
            self._buttons[index].setText(self._label(name))

    def count(self):
        return len(self._buttons)

    def currentIndex(self):  # noqa: N802
        return self._stack.currentIndex()

    def currentWidget(self):  # noqa: N802
        return self._stack.currentWidget()

    def setCurrentIndex(self, index, animate=True):  # noqa: N802
        if not 0 <= index < len(self._buttons):
            return
        changed = index != self._stack.currentIndex()
        if changed and not animate:
            motion.cancel_page_transition(self._stack)
        old_index = self._stack.currentIndex()
        old_picture = motion.snapshot_current(self._stack) if changed and animate else None
        direction = 1 if index >= old_index else -1
        self._buttons[index].setChecked(True)
        self._stack.setCurrentIndex(index)
        if changed:
            self.currentChanged.emit(index)
            if animate:
                motion.page_transition(self._stack, direction, old_picture)

    def setTabVisible(self, index, visible):  # noqa: N802
        if 0 <= index < len(self._buttons):
            self._buttons[index].setVisible(visible)
            self._flow.invalidate()

    def set_bar_visible(self, visible):
        self._bar.setVisible(visible)


class ArrowTabs(WrapTabs):
    """Tabs on ONE line. When they do not all fit, « and » buttons at the ends move the row sideways (they appear only
    then). Same small API as WrapTabs. The tab row itself has no scroll bar."""

    STEP = 140          # pixels moved by one press of « or »

    def __init__(self, parent=None):
        QWidget.__init__(self, parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(8)
        self._bar = QWidget()
        bar = QHBoxLayout(self._bar)
        bar.setContentsMargins(0, 0, 0, 0)
        bar.setSpacing(4)
        self._left = self._arrow("\u00ab", "Show tabs further left", -1)
        self._right = self._arrow("\u00bb", "Show tabs further right", 1)
        self._strip = QScrollArea()
        self._strip.setFrameShape(QFrame.Shape.NoFrame)
        self._strip.setWidgetResizable(True)
        self._strip.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._strip.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._strip.viewport().setAutoFillBackground(False)
        self._inner = QWidget()
        self._inner.setAutoFillBackground(False)
        self._row = QHBoxLayout(self._inner)
        self._row.setContentsMargins(0, 0, 0, 0)
        self._row.setSpacing(4)
        self._strip.setWidget(self._inner)
        # The strip scrolls, so it must never set the panel's minimum width. Asked for the width of every tab it made
        # the analysis panel need 433 px at the 960 px window minimum, where only 399 px is available, so the verdict
        # badge and the right end of the text were cut off. Ignored lets the strip take whatever the panel gives it.
        strip_policy = self._strip.sizePolicy()
        strip_policy.setHorizontalPolicy(QSizePolicy.Policy.Ignored)
        self._strip.setSizePolicy(strip_policy)
        bar.addWidget(self._left)
        bar.addWidget(self._strip, 1)
        bar.addWidget(self._right)
        self._stack = QStackedWidget()
        self._group = QButtonGroup(self)
        self._group.setExclusive(True)
        self._buttons = []
        self._group.idClicked.connect(self.setCurrentIndex)
        self._strip.horizontalScrollBar().valueChanged.connect(self._sync_arrows)
        self._strip.horizontalScrollBar().rangeChanged.connect(self._sync_arrows)
        outer.addWidget(self._bar)
        outer.addWidget(self._stack, 1)
        self._left.hide()
        self._right.hide()

    def _arrow(self, text, tip, direction):
        button = QToolButton()
        button.setObjectName("tabArrow")
        button.setText(text)
        button.setToolTip(tip)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.setAutoRepeat(True)
        button.setAutoRepeatInterval(90)
        button.clicked.connect(lambda _=False, d=direction: self._move(d))
        return button

    def _move(self, direction):
        bar = self._strip.horizontalScrollBar()
        bar.setValue(bar.value() + direction * self.STEP)

    def _sync_arrows(self, *_):
        bar = self._strip.horizontalScrollBar()
        overflow = bar.maximum() > 0
        self._left.setVisible(overflow)
        self._right.setVisible(overflow)
        self._left.setEnabled(bar.value() > bar.minimum())
        self._right.setEnabled(bar.value() < bar.maximum())

    def _fix_height(self):
        self._strip.setFixedHeight(self._inner.sizeHint().height() + 2)

    def addTab(self, widget, name):  # noqa: N802 - Qt name
        index = len(self._buttons)
        button = TabButton(self._label(name))
        button.setProperty("tab", True)
        button.setCheckable(True)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._group.addButton(button, index)
        self._row.addWidget(button)
        self._buttons.append(button)
        self._stack.addWidget(widget)
        if index == 0:
            button.setChecked(True)
        self._fix_height()
        return index

    def setCurrentIndex(self, index, animate=True):  # noqa: N802
        super().setCurrentIndex(index, animate=animate)
        if 0 <= index < len(self._buttons):
            QTimer.singleShot(0, lambda b=self._buttons[index]: self._strip.ensureWidgetVisible(b, 24, 0))

    def setTabVisible(self, index, visible):  # noqa: N802
        if 0 <= index < len(self._buttons):
            self._buttons[index].setVisible(visible)
            QTimer.singleShot(0, self._sync_arrows)

    def resizeEvent(self, event):  # noqa: N802 - Qt name
        super().resizeEvent(event)
        QTimer.singleShot(0, self._sync_arrows)


class ElidedLabel(QLabel):
    """A one-or-few-line label that never makes its panel wider: text that does not fit is cut with an ellipsis (each
    line on its own), and the full text is in the tooltip. Plain text only."""

    def __init__(self, text="", mode=Qt.TextElideMode.ElideRight, parent=None):
        super().__init__(parent)
        self._full = ""
        self._mode = mode
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setMinimumWidth(10)
        self.setText(text)

    def full_text(self):
        return self._full

    def setText(self, text):  # noqa: N802 - Qt name
        self._full = text or ""
        self.setToolTip(self._full)
        self._elide()

    def resizeEvent(self, event):  # noqa: N802 - Qt name
        super().resizeEvent(event)
        self._elide()

    def _elide(self):
        width = max(self.width() - 2, 10)
        metrics = self.fontMetrics()
        shown = "\n".join(metrics.elidedText(line, self._mode, width) for line in self._full.split("\n"))
        if shown != super().text():
            super().setText(shown)

    def sizeHint(self):  # noqa: N802
        metrics = self.fontMetrics()
        lines = self._full.split("\n")
        return QSize(40, metrics.lineSpacing() * max(1, len(lines)) + 2)

    def minimumSizeHint(self):  # noqa: N802
        return QSize(10, self.sizeHint().height())
