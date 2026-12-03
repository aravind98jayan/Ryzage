"""Startup intro: a greeting cycles on a calm surface, then a curved curtain rises to reveal the app.

A Qt port of the Ruixen UI "Arc Reveal Hero" component (https://ruixen.com/r/arc-reveal-hero, MIT License,
Copyright (c) 2025 Ruixen UI). The arc is the same quadratic bezier moved upward by one 0..1 progress value, the
greeting cycle and the easings match the original, and reduced-motion and click/key-to-skip are honoured.

MIT License

Copyright (c) 2025 Ruixen UI

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
"""

from PySide6.QtCore import QElapsedTimer, QEvent, QRect, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath
from PySide6.QtWidgets import QWidget

from ryzage_gui.ui import fonts, theme
from ryzage_gui.ui.wave import reduced_motion

# The original defaults, with a short set of words that suits this app. The first word is held for `hold` ms, the
# last one a little longer, then the curtain rises.
DEFAULT_GREETINGS = ("Quiet.", "Sharp.", "Private.", "Calm.", "Ready.")
GREETING_HOLD = 520
GREETING_FADE = 420
LAST_EXTRA = 220
REVEAL_MS = 1500
FADE_MS = 180
TICK_MS = 16

# The loading surface keeps the wizard's footprint on every launch, so the first run and later runs open at the
# same size. It is still fitted to the screen with an 80 px margin, like the wizard and the main window.
STAGE_WIDTH, STAGE_HEIGHT = 903, 651


def stage_size(screen=None):
    """The intro's size: the wizard's preferred size, fitted to `screen` with an 80 px margin."""
    if screen is None:
        return QSize(STAGE_WIDTH, STAGE_HEIGHT)
    available = screen.availableGeometry()
    return QSize(min(STAGE_WIDTH, max(640, available.width() - 80)),
                 min(STAGE_HEIGHT, max(460, available.height() - 80)))


def _bezier(x1, y1, x2, y2, t):
    """The y of a CSS cubic-bezier(x1, y1, x2, y2) at x = t (solved by bisection: plenty exact for 16 ms frames)."""
    t = max(0.0, min(1.0, t))
    lo, hi = 0.0, 1.0
    for _ in range(24):
        mid = (lo + hi) / 2.0
        x = 3 * (1 - mid) ** 2 * mid * x1 + 3 * (1 - mid) * mid * mid * x2 + mid ** 3
        if x < t:
            lo = mid
        else:
            hi = mid
    u = (lo + hi) / 2.0
    return 3 * (1 - u) ** 2 * u * y1 + 3 * (1 - u) * u * u * y2 + u ** 3


class ArcRevealOverlay(QWidget):
    """Covers its parent while the intro plays, then reveals it and deletes itself (through play_once)."""

    finished = Signal()

    def __init__(self, parent, greetings=None, hold=GREETING_HOLD, reveal_ms=REVEAL_MS, fade_ms=FADE_MS):
        super().__init__(parent)
        self._greetings = tuple(greetings or DEFAULT_GREETINGS)
        self._hold = max(1, int(hold))
        self._reveal_ms = max(1, int(reveal_ms))
        self._fade_ms = max(1, int(fade_ms))
        self._phase = "intro"
        self._index = 0
        self._progress = 0.0
        self._fade = 1.0
        self._started = False
        self._reveal_start = 0
        self._fade_start = 0
        self._elapsed = QElapsedTimer()
        self._timer = QTimer(self)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self._tick)
        # The surface is painted with an alpha during the final fade, so the widget must not erase its background:
        # the app underneath (or the wizard's wave field) has to show through.
        self.setAttribute(Qt.WidgetAttribute.WA_NoSystemBackground, True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setGeometry(parent.rect())
        parent.installEventFilter(self)

    # ---- lifecycle ---------------------------------------------------
    def eventFilter(self, obj, event):  # noqa: N802 - Qt name
        if obj is self.parentWidget() and event.type() == QEvent.Type.Resize:
            self.setGeometry(self.parentWidget().rect())
        return False

    def showEvent(self, event):  # noqa: N802 - Qt name
        super().showEvent(event)
        self.raise_()
        self.setGeometry(self.parentWidget().rect())
        self.setFocus()
        if self._started:
            return
        self._started = True
        if reduced_motion():
            self._finish()
            return
        self._elapsed.start()
        self._timer.start(TICK_MS)

    # ---- interaction -------------------------------------------------
    def mousePressEvent(self, event):  # noqa: N802 - Qt name
        self._skip()

    def keyPressEvent(self, event):  # noqa: N802 - Qt name
        self._skip()

    def _skip(self):
        if self._phase == "fade":
            return
        self._progress = 1.0                       # a full curtain first, so skipping does not flash the surface
        self._phase = "fade"
        self._fade_start = self._elapsed.elapsed()

    # ---- animation ---------------------------------------------------
    def _tick(self):
        elapsed = self._elapsed.elapsed()
        if self._phase == "intro":
            self._index = min(len(self._greetings) - 1, int(elapsed // self._hold))
            if elapsed >= len(self._greetings) * self._hold + LAST_EXTRA:
                self._phase = "reveal"
                self._reveal_start = elapsed
        elif self._phase == "reveal":
            p = min(1.0, (elapsed - self._reveal_start) / self._reveal_ms)
            self._progress = _bezier(0.85, 0.0, 0.15, 1.0, p)
            if p >= 1.0:
                self._progress = 1.0
                self._phase = "fade"
                self._fade_start = elapsed
        elif self._phase == "fade":
            f = min(1.0, (elapsed - self._fade_start) / self._fade_ms)
            self._fade = 1.0 - _bezier(0.4, 0.0, 0.2, 1.0, f)
            if f >= 1.0:
                self._finish()
                return
        self.update()

    def _finish(self):
        self._timer.stop()
        self.hide()
        self.finished.emit()

    # ---- painting ----------------------------------------------------
    def _font(self):
        size = max(38, min(72, int(min(self.width(), self.height()) * 0.085)))
        # The app's bundled display face (the same one as the Ryzage wordmark) keeps the few words identical on every
        # PC; it is also what the offscreen previews show, so the review images match a real launch.
        font = QFont(fonts.family())
        font.setPixelSize(size)
        font.setWeight(QFont.Weight.DemiBold)
        font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, -size * 0.02)
        return font

    def paintEvent(self, event):  # noqa: N802 - Qt name
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        palette = theme.colors()
        painter.setOpacity(self._fade)
        painter.fillRect(self.rect(), QColor(palette["text"]))
        if self._phase == "intro":
            self._paint_greeting(painter, palette)
        else:
            self._paint_curtain(painter, palette)
        painter.end()

    def _paint_greeting(self, painter, palette):
        elapsed = self._elapsed.elapsed() if self._elapsed.isValid() else 0
        slot = elapsed - self._index * self._hold
        p = max(0.0, min(1.0, slot / GREETING_FADE))
        e = _bezier(0.22, 1.0, 0.36, 1.0, p)
        painter.setFont(self._font())
        painter.setPen(QColor(palette["bg"]))
        area = self.rect().adjusted(24, 0, -24, 0)
        painter.setOpacity(self._fade * e)
        painter.drawText(QRect(area.x(), area.y() + int((1 - e) * 8), area.width(), area.height()),
                         Qt.AlignmentFlag.AlignCenter, self._greetings[self._index])
        if self._index > 0 and e < 1.0:
            painter.setOpacity(self._fade * (1 - e))
            painter.drawText(QRect(area.x(), area.y() - int(e * 8), area.width(), area.height()),
                             Qt.AlignmentFlag.AlignCenter, self._greetings[self._index - 1])

    def _paint_curtain(self, painter, palette):
        width, height = self.width(), self.height()
        if width <= 0 or height <= 0:
            return
        edge = 110 - self._progress * 140          # the original 100-unit viewBox, stretched to the widget
        control = edge + 25
        ey = edge / 100.0 * height
        cy = control / 100.0 * height
        path = QPainterPath()
        path.moveTo(0, ey)
        path.quadTo(width / 2.0, cy, width, ey)
        path.lineTo(width, height)
        path.lineTo(0, height)
        path.closeSubpath()
        painter.setOpacity(self._fade)
        painter.fillPath(path, QColor(palette["bg"]))


_played = False


def play_once(parent):
    """Play the intro over `parent` once per app launch. Returns the overlay, or None when it is skipped."""
    global _played
    if _played:
        return None
    _played = True
    if reduced_motion():
        return None
    overlay = ArcRevealOverlay(parent)
    overlay.finished.connect(overlay.deleteLater)
    overlay.show()
    return overlay


def reset():
    """Forget that the intro already played (tests and the self-test use this)."""
    global _played
    _played = False
