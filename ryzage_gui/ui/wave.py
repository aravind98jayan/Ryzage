"""Wave Lines: a field of dense vertical lines that ripple with two layered sine waves and bunch around the pointer.

A Qt port of the AI Canvas "Wave Lines" component (https://github.com/aicanvas-me/aicanvas, MIT License,
Copyright (c) 2026 AI Canvas). The spacing, amplitudes, frequencies, hover boost, local repulsion and per-frame
time step are the original ones; the drawing is done with QPainter instead of a browser canvas so it can sit behind
the first-run wizard on this PySide6 desktop app.

MIT License

Copyright (c) 2026 AI Canvas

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

import math

from PySide6.QtCore import QElapsedTimer, QEvent, Qt, QTimer
from PySide6.QtGui import QColor, QCursor, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QApplication, QWidget

from ryzage_gui.ui import theme

# The original tuning values, kept together so the port stays recognisably the same animation.
SPACING = 32          # distance between the vertical lines
ROW_STEP = 4          # sample every 4 px down each line
AMP = 18              # resting wave amplitude
FREQ_Y = 0.015
FREQ_X = 0.006
HOVER_BOOST = 5.0     # how much the field grows while the pointer is over it
LOCAL_AMP = 58        # strength of the local repulsion around the pointer
LOCAL_RADIUS = 220    # reach of that repulsion
LINE_A_DARK = 0.55    # line alpha on a dark surface
LINE_A_LIGHT = 0.75   # line alpha on a light surface
STEP = 0.003          # the original advances time by this much per frame (at 60 fps)
FPS_MIN = 60
FPS_MAX = 144         # follow the screen, but stop short of very high refresh rates to keep the paint cheap
POINTER_TAU = 0.035   # seconds for the fold to glide after the pointer
FOLD_IN_TAU = 0.05    # seconds for the fold to appear
FOLD_OUT_TAU = 0.12   # seconds for the fold to relax when the pointer leaves
HOVER_TAU_IN = 0.92   # the original 0.018 per frame at 60 fps, expressed as a time constant
HOVER_TAU_OUT = 1.65  # the original 0.010 per frame at 60 fps


def reduced_motion():
    """True when the user asked the system for less motion (or set RYZAGE_REDUCED_MOTION=1)."""
    import os
    import sys
    forced = os.environ.get("RYZAGE_REDUCED_MOTION", "").strip().lower()
    if forced in ("1", "true", "yes", "on"):
        return True
    if sys.platform == "win32":
        try:
            import ctypes
            enabled = ctypes.c_int(1)
            # SPI_GETCLIENTAREAANIMATION: the Windows "Show animations" switch.
            ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(enabled), 0)
            return not enabled.value
        except Exception:  # noqa: BLE001 - a missing Win32 call must not stop the app
            return False
    return False


class WaveLines(QWidget):
    """Animated line background. Draws itself; put the page content in a child layout on top."""

    def __init__(self, parent=None, alpha_dark=LINE_A_DARK, alpha_light=LINE_A_LIGHT):
        super().__init__(parent)
        self._alpha_dark = float(alpha_dark)
        self._alpha_light = float(alpha_light)
        self._t = 0.0
        self._hover = 0.0
        self._mouse = None                      # smoothed (x, y) in this widget's coordinates, or None
        self._target = None                     # raw pointer position from the events
        self._fold = 0.0                        # local repulsion strength, eased in and out
        self._clock = QElapsedTimer()
        self._last_ns = 0
        self._interval_ms = self._frame_ms()
        self._high_res = False
        self._timer = QTimer(self)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.timeout.connect(self._tick)
        self._paused = False
        self.setAttribute(Qt.WidgetAttribute.WA_OpaquePaintEvent, True)
        self.setMouseTracking(True)
        self._app = QApplication.instance()
        self._filtering = False

    # ---- timing ------------------------------------------------------
    def _frame_ms(self):
        """One frame at the screen's refresh rate, kept between 60 and 144 fps."""
        rate = 0.0
        try:
            rate = float(self.screen().refreshRate())
        except (AttributeError, RuntimeError):
            pass
        if rate <= 0:
            rate = float(FPS_MIN)
        rate = max(float(FPS_MIN), min(float(FPS_MAX), rate))
        return max(1, int(round(1000.0 / rate)))

    def _hold_timer_resolution(self):
        # Windows rounds ordinary timers to ~15.6 ms, which is the real cap on smoothness: ask for 1 ms while the
        # field is running (the scroll glide and the hash stream use the same reference-counted helper).
        if self._high_res:
            return
        try:
            from ryzage_gui.core import timerres
            timerres.begin()
            self._high_res = True
        except Exception:  # noqa: BLE001 - timing polish only, never fatal
            pass

    def _release_timer_resolution(self):
        if not self._high_res:
            return
        self._high_res = False
        try:
            from ryzage_gui.core import timerres
            timerres.end()
        except Exception:  # noqa: BLE001
            pass

    def _start(self):
        if self._paused or reduced_motion() or self._timer.isActive():
            return
        self._interval_ms = self._frame_ms()
        self._clock.start()
        self._last_ns = 0
        self._timer.start(self._interval_ms)
        self._hold_timer_resolution()

    def _stop(self):
        self._timer.stop()
        self._release_timer_resolution()

    # ---- lifecycle ---------------------------------------------------
    def showEvent(self, event):  # noqa: N802 - Qt name
        super().showEvent(event)
        self._install_filter()
        self._start()

    def hideEvent(self, event):  # noqa: N802 - Qt name
        self._stop()
        self._remove_filter()
        super().hideEvent(event)

    def pause(self):
        """Stop the frames (the startup intro covers the wizard for a moment)."""
        self._paused = True
        self._stop()

    def resume(self):
        self._paused = False
        if self.isVisible():
            self._start()

    def _install_filter(self):
        # The wizard body sits on top of the lines, so mouse moves over its labels and table never reach this
        # widget. Mouse tracking on those children (a widget only gets move events with tracking on, unless a
        # button is held) plus a small application filter maps them back here, so the hover reaction works
        # across the whole page instead of only on the bare strips at the edges.
        if self._app is not None and not self._filtering:
            for child in self.findChildren(QWidget):
                child.setMouseTracking(True)
            self._app.installEventFilter(self)
            self._filtering = True

    def _remove_filter(self):
        if self._app is not None and self._filtering:
            self._app.removeEventFilter(self)
            self._filtering = False

    def eventFilter(self, obj, event):  # noqa: N802 - Qt name
        if event.type() == QEvent.Type.MouseMove:
            try:
                local = self.mapFromGlobal(event.globalPosition().toPoint())
            except (AttributeError, RuntimeError):
                return False
            self._target = (local.x(), local.y()) if self.rect().contains(local) else None
        return False

    # ---- pointer -----------------------------------------------------
    def mouseMoveEvent(self, event):  # noqa: N802 - Qt name
        pos = event.position().toPoint()
        self._target = (pos.x(), pos.y())

    def leaveEvent(self, event):  # noqa: N802 - Qt name
        # Entering a child widget also sends its parent a leave event; only drop the pointer when it really left.
        if not self.rect().contains(self.mapFromGlobal(QCursor.pos())):
            self._target = None
        super().leaveEvent(event)

    # ---- animation ---------------------------------------------------
    def _tick(self):
        now = self._clock.nsecsElapsed()
        dt = (now - self._last_ns) / 1e9 if self._last_ns else 1.0 / 60.0
        self._last_ns = now
        dt = max(0.001, min(dt, 0.05))                 # a stall must not jump the field across the screen
        self._t += STEP * dt * 60.0                    # the original per-frame step, at any refresh rate
        target = 1.0 if self._target is not None else 0.0
        tau = HOVER_TAU_IN if target else HOVER_TAU_OUT
        self._hover += (target - self._hover) * (1.0 - math.exp(-dt / tau))
        self._glide(dt)
        self.update()

    def _glide(self, dt):
        """Ease the fold after the pointer instead of snapping it to each mouse event."""
        if self._target is not None:
            tx, ty = self._target
            if self._mouse is None:
                self._mouse = (tx, ty)
            else:
                follow = 1.0 - math.exp(-dt / POINTER_TAU)
                mx, my = self._mouse
                self._mouse = (mx + (tx - mx) * follow, my + (ty - my) * follow)
            self._fold += (1.0 - self._fold) * (1.0 - math.exp(-dt / FOLD_IN_TAU))
        elif self._mouse is not None:
            self._fold *= math.exp(-dt / FOLD_OUT_TAU)
            if self._fold < 0.02:
                self._fold = 0.0
                self._mouse = None

    def _line_alpha(self):
        return self._alpha_dark if not theme.is_light() else self._alpha_light

    def paintEvent(self, event):  # noqa: N802 - Qt name
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        palette = theme.colors()
        painter.fillRect(self.rect(), QColor(palette["bg"]))

        width, height = self.width(), self.height()
        if width <= 0 or height <= 0:
            painter.end()
            return

        dark = not theme.is_light()
        base = (255, 255, 255) if dark else (28, 25, 22)
        alpha = max(0.0, min(1.0, self._line_alpha()))
        pen = QPen(QColor(base[0], base[1], base[2], int(round(alpha * 255))))
        pen.setWidthF(0.8)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(pen)

        cols = int(math.ceil(width / SPACING)) + 2
        rows = int(math.ceil(height / ROW_STEP)) + 1
        ox = (width % SPACING) / 2.0

        amplitude = AMP * (1 + self._hover * HOVER_BOOST)
        mx, my = self._mouse if self._mouse is not None else (-99999.0, -99999.0)
        r2 = LOCAL_RADIUS * LOCAL_RADIUS
        t = self._t

        for column in range(cols):
            rx = ox + column * SPACING
            path = QPainterPath()
            prev_x = prev_y = 0.0
            for row in range(rows + 1):
                ry = row * ROW_STEP
                wx = (amplitude * math.sin(ry * FREQ_Y + rx * FREQ_X + t)
                      + amplitude * 0.38 * math.sin(ry * FREQ_Y * 1.6 + rx * FREQ_X * 1.4 + t * 1.5 + 1.1))
                wy = amplitude * 0.12 * math.cos(rx * FREQ_X * 0.9 + ry * FREQ_Y * 0.4 + t * 0.8)

                dx = rx - mx
                dy = ry - my
                dist2 = dx * dx + dy * dy
                px = py = 0.0
                if dist2 < r2 * 4:
                    push = LOCAL_AMP * math.exp(-dist2 / (r2 * 0.5)) * self._fold
                    dist = math.sqrt(dist2) or 1.0
                    px = (dx / dist) * push
                    py = (dy / dist) * push

                x = rx + wx + px
                y = ry + wy + py
                if row == 0:
                    path.moveTo(x, y)
                else:
                    path.quadTo(prev_x, prev_y, (prev_x + x) / 2.0, (prev_y + y) / 2.0)
                prev_x, prev_y = x, y
            path.lineTo(prev_x, prev_y)
            painter.drawPath(path)

        painter.end()
