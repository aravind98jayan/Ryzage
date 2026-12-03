"""Motion C, "Fluid & springy": soft fades, a slight spring on page changes, staggered card entrances and
charts that sweep in. One module owns every animation so it can be switched off in one place
(Settings > Animations) and so widgets stay free of animation plumbing.

Rules that keep it safe: effects are removed when an animation ends (a lingering opacity effect makes text
render blurry and costs memory), a running animation is stopped before its widget gets a new one, and
nothing here ever raises into the caller.
"""

import math
import time

from PySide6.QtCore import QEvent, QObject, Qt, QEasingCurve, QParallelAnimationGroup, QPoint, QPropertyAnimation, QTimer, QVariantAnimation
from PySide6.QtGui import QPainter, QPalette, QPixmap, QRegion
from PySide6.QtWidgets import QAbstractItemView, QGraphicsOpacityEffect, QPlainTextEdit, QWidget

ENABLED = True
FADE_MS, SLIDE_MS, STAGGER_MS = 320, 420, 55
PAGE_IN_SLIDE_MS, PAGE_IN_SLIDE_PX = 240, 18


def set_enabled(value):
    global ENABLED
    ENABLED = bool(value)


def smooth():
    return QEasingCurve(QEasingCurve.Type.OutCubic)


def spring(overshoot=0.7):
    curve = QEasingCurve(QEasingCurve.Type.OutBack)
    curve.setOvershoot(overshoot)
    return curve


def _stop_previous(widget, home=None):
    """Stop a running animation on this widget. A stopped slide would leave the page offset, so `home` puts it back."""
    old = getattr(widget, "_motion_anim", None)
    if old is not None:
        try:
            old.stop()
        except RuntimeError:
            pass
    widget._motion_anim = None
    if home is not None:
        try:
            widget.move(home)
        except RuntimeError:
            pass


def _fade_animation(widget, duration, home=None):
    _stop_previous(widget, home)
    effect = QGraphicsOpacityEffect(widget)
    effect.setOpacity(0.0)
    widget.setGraphicsEffect(effect)
    anim = QPropertyAnimation(effect, b"opacity", widget)
    anim.setDuration(duration)
    anim.setStartValue(0.0)
    anim.setEndValue(1.0)
    anim.setEasingCurve(smooth())

    def finished():
        try:
            if widget.graphicsEffect() is effect:
                widget.setGraphicsEffect(None)
        except RuntimeError:
            pass
    anim.finished.connect(finished)
    return anim


def fade_in(widget, duration=FADE_MS, delay=0):
    """Fade a widget in, optionally after `delay` ms (the widget stays invisible until then)."""
    if not ENABLED or widget is None:
        return
    try:
        anim = _fade_animation(widget, duration)
        widget._motion_anim = anim
        if delay:
            QTimer.singleShot(delay, lambda a=anim: _start_if_current(widget, a))
        else:
            anim.start()
    except RuntimeError:
        pass


def _start_if_current(widget, anim):
    try:
        if widget._motion_anim is anim:
            anim.start()
    except RuntimeError:          # the widget was deleted during the delay
        pass


def stagger(widgets, step=STAGGER_MS, duration=FADE_MS):
    """Fade widgets in one after another."""
    if not ENABLED:
        return
    for index, widget in enumerate(w for w in widgets if w is not None):
        fade_in(widget, duration, delay=index * step)


def page_in(page, direction=1):
    """A page change: a short spring slide in the direction of travel (+1 = from the right)."""
    if not ENABLED or page is None:
        return

    def start():
        try:
            end = QPoint(0, 0)           # pages sit at the origin of the stacked widget; never trust a mid-slide pos()
            group = QParallelAnimationGroup(page)
            slide = QPropertyAnimation(page, b"pos", page)
            slide.setDuration(PAGE_IN_SLIDE_MS)
            slide.setStartValue(QPoint(end.x() + PAGE_IN_SLIDE_PX * direction, end.y()))
            slide.setEndValue(end)
            slide.setEasingCurve(spring())
            group.addAnimation(slide)
            page._motion_anim = group
            group.finished.connect(lambda: page.move(end))
            group.start()
        except RuntimeError:
            pass
    QTimer.singleShot(0, start)          # after the stacked widget has laid the new page out


# ---- the page change used by the window: the old page and the new page as two still pictures that cross-fade -------------
PAGE_MS, PAGE_SLIDE_PX = 300, 32


class _Veil(QWidget):
    """Draws two still pictures on top of the page stack: the page that is leaving fades out and drifts away, the page
    that is arriving fades in and slides into place. Drawing two pictures is a few milliseconds a frame; fading the live
    page (a graphics effect) re-drew every widget on it each frame, which is what made page changes feel heavy."""

    def __init__(self, parent):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.old = None
        self.new = None
        self.t = 0.0
        self.direction = 1

    def paintEvent(self, event):  # noqa: N802 - Qt name
        t = max(0.0, min(1.0, self.t))
        p = QPainter(self)
        if self.old is not None:
            fade_out = max(0.0, 1.0 - t / 0.45)                       # the old page is gone by 45% of the way
            if fade_out > 0.0:
                p.setOpacity(fade_out)
                p.drawPixmap(int(round(-self.direction * 0.35 * PAGE_SLIDE_PX * t)), 0, self.old)
        if self.new is not None:
            fade_in = max(0.0, min(1.0, (t - 0.15) / 0.85))            # the new page starts a little after the old one starts leaving
            p.setOpacity(fade_in)
            p.drawPixmap(int(round(self.direction * PAGE_SLIDE_PX * (1.0 - t))), 0, self.new)


def _picture(widget):
    """A transparent picture of a widget and its children only. A plain grab also paints the window background
    colour, which showed as a grey-brown wash over the whole page for a moment."""
    ratio = widget.devicePixelRatioF()
    pix = QPixmap(max(1, int(widget.width() * ratio)), max(1, int(widget.height() * ratio)))
    pix.setDevicePixelRatio(ratio)
    pix.fill(Qt.GlobalColor.transparent)
    widget.render(pix, QPoint(0, 0), QRegion(), QWidget.RenderFlag.DrawChildren)
    return pix


def _end_page_transition(stack):
    """Put the real page back and remove the pictures. Safe to call twice and when nothing is running."""
    veil = getattr(stack, "_motion_veil", None)
    stack._motion_veil = None
    anim = getattr(stack, "_motion_veil_anim", None)
    stack._motion_veil_anim = None
    page = getattr(stack, "_motion_veil_page", None)
    stack._motion_veil_page = None
    try:
        if anim is not None:
            anim.stop()
        if page is not None and stack.currentWidget() is page:
            page.show()
        if veil is not None:
            veil.hide()
            veil.deleteLater()
    except RuntimeError:
        pass


def cancel_page_transition(stack):
    """Cancel any in-flight snapshot when a view change must be immediate."""
    _end_page_transition(stack)


def snapshot_current(stack):
    """Call just BEFORE changing the page: a picture of the page that is on screen now (None when there is nothing to show)."""
    if not ENABLED or stack is None:
        return None
    try:
        _end_page_transition(stack)
        page = stack.currentWidget()
        if page is None or not page.isVisible() or stack.width() < 50:
            return None
        return _picture(page)
    except Exception:  # noqa: BLE001 - never raise into the caller
        return None


def page_transition(stack, direction=1, old=None):
    """Call just AFTER changing the page (and after it has been filled in), with the picture from snapshot_current().
    The old picture is on screen at once (so there is no blank moment), then the two pictures cross-fade. Everything
    happens in one go, so the real page is never seen half-way. Never leaves the real page hidden: any failure, a second
    page change, or a timeout puts it back."""
    if not ENABLED or stack is None:
        return
    _end_page_transition(stack)
    try:
        page = stack.currentWidget()
        if page is None or stack.width() < 50 or not page.isVisible():
            return
        if stack.layout() is not None:
            stack.layout().activate()
        if page.layout() is not None:
            page.layout().activate()
        new = _picture(page)                             # while the page is still shown, so every child is drawn
        veil = _Veil(stack)
        veil.old, veil.new, veil.direction = old, new, direction
        veil.setGeometry(stack.rect())
        stack._motion_veil, stack._motion_veil_page = veil, page
        page.hide()                                      # the real page waits; the pictures are what move
        veil.show()
        veil.raise_()
        anim = QVariantAnimation(veil)
        anim.setDuration(PAGE_MS)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve(QEasingCurve.Type.InOutCubic))

        def step(value):
            veil.t = float(value)
            veil.setGeometry(stack.rect())
            veil.update()
        anim.valueChanged.connect(step)
        anim.finished.connect(lambda: _end_page_transition(stack))
        stack._motion_veil_anim = anim
        anim.start()
        QTimer.singleShot(PAGE_MS + 600, lambda: _end_page_transition(stack) if stack._motion_veil is veil else None)
    except Exception:  # noqa: BLE001 - a transition must never leave the page hidden or raise into the caller
        _end_page_transition(stack)


def fast_scrolling(area):
    """Let Qt move an item view's pixels on scroll instead of repainting every visible cell.

    A stylesheet on a QTableWidget makes Qt treat its viewport as not opaque, so each scroll step redrew all
    visible rows: measured at 5.3 ms on a 1180x760 results table, against 0.4 ms once the viewport is marked
    opaque (Qt then blits and paints only the newly exposed strip).
    Only for views with an opaque background: QListWidget and the raw JSON panel are deliberately transparent.
    """
    try:
        viewport = area.viewport()
        if viewport.testAttribute(Qt.WidgetAttribute.WA_OpaquePaintEvent):
            return
        viewport.setAttribute(Qt.WidgetAttribute.WA_OpaquePaintEvent, True)
        filler = _OpaqueBackground(viewport)
        viewport.installEventFilter(filler)
        area._opaque_background = filler          # the filter has to outlive this call
    except (AttributeError, RuntimeError):
        pass


class _OpaqueBackground(QObject):
    """Fills a viewport with its own background before the view paints.

    WA_OpaquePaintEvent is what lets Qt blit on scroll, but it also stops Qt from erasing the area first, and an
    item view paints its rows without painting the background behind them. Without this fill the previous page
    (the first-run wizard showed step 1's text over step 2's table) or the old scroll position shows through.
    The brush is the one Qt itself erases with, so the result is identical to the un-optimised path.
    """

    def eventFilter(self, obj, event):  # noqa: N802 - Qt name
        if event.type() == QEvent.Type.Paint:
            try:
                painter = QPainter(obj)
                painter.fillRect(event.rect(), obj.palette().brush(QPalette.ColorRole.Base))
                painter.end()
            except RuntimeError:
                pass
        return False


class SmoothWheel(QObject):
    """Mouse-wheel scrolling that glides. Each notch moves a target and the scroll bar eases toward it a few
    milliseconds at a time, instead of jumping a whole step. Wheel and touch-pad input share the same eased motion.

    The step timer runs at the screen's own refresh rate (165 Hz -> every 6 ms), so every step lands on a frame.
    A fixed 8 ms timer on a 165 Hz screen lands on 1.3 refreshes per step, so some frames show two steps and some
    none: that uneven cadence is what makes a smooth glide look like 60 Hz."""

    STEP_PX = 1.0            # pixels moved per wheel unit (one notch is 120 units)
    HALF_LIFE_S = 0.055      # responsive glide without a long tail after each wheel notch
    MIN_INTERVAL_MS = 4      # never ask for more than 250 steps a second
    MAX_INTERVAL_MS = 16     # a 60 Hz screen needs one step per 16.7 ms
    FALLBACK_INTERVAL_MS = 8

    def __init__(self, area):
        super().__init__(area)
        self._area = area
        self._bar = area.verticalScrollBar()
        self._line_units = False
        self._unit_step = max(1, self._bar.singleStep())
        self._unit_pixels = 16
        if isinstance(area, QPlainTextEdit):
            self._line_units = True
            self._unit_pixels = max(1, area.fontMetrics().lineSpacing())
        elif isinstance(area, QAbstractItemView) and area.verticalScrollMode() == QAbstractItemView.ScrollMode.ScrollPerItem:
            self._line_units = True
            header = getattr(area, "verticalHeader", lambda: None)()
            self._unit_pixels = max(1, header.defaultSectionSize()) if header is not None else 24
        self._target = None
        self._pos = 0.0
        self._last = 0.0
        self._interval = self._native_interval()
        self._bar.destroyed.connect(self._stop)
        self._timer = QTimer(self)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.setInterval(self._interval)
        self._timer.timeout.connect(self._step)
        area.viewport().installEventFilter(self)

    def _native_interval(self):
        """One step per screen refresh, read when a gesture starts (the window may move between screens)."""
        try:
            screen = self._area.screen()
            hz = screen.refreshRate() if screen is not None else 0.0
        except Exception:  # noqa: BLE001 - an unknown screen just means the fallback rate
            hz = 0.0
        return self.interval_for(hz)

    @classmethod
    def interval_for(cls, hz):
        """Step interval for a screen refresh rate: 165 Hz -> 6 ms, 60 Hz -> 16 ms, unknown -> 8 ms."""
        try:
            hz = float(hz)
        except (TypeError, ValueError):
            return cls.FALLBACK_INTERVAL_MS
        if 24.0 <= hz <= 1000.0:
            return max(cls.MIN_INTERVAL_MS, min(cls.MAX_INTERVAL_MS, int(round(1000.0 / hz))))
        return cls.FALLBACK_INTERVAL_MS

    def _begin_gesture(self):
        self._pos = float(self._bar.value())
        self._target = self._pos
        self._last = time.monotonic()
        self._interval = self._native_interval()
        self._timer.setInterval(self._interval)
        self._hold_timer_resolution()

    def _hold_timer_resolution(self):
        """Windows rounds 6 ms timers to ~15.6 ms unless asked for 1 ms, which would undo the screen-matched step."""
        if getattr(self, "_high_res", False):
            return
        try:
            from ryzage_gui.core import timerres
            timerres.begin()
            self._high_res = True
        except Exception:  # noqa: BLE001 - timing only, never fatal
            self._high_res = False

    def _release_timer_resolution(self):
        if not getattr(self, "_high_res", False):
            return
        self._high_res = False
        try:
            from ryzage_gui.core import timerres
            timerres.end()
        except Exception:  # noqa: BLE001
            pass

    def eventFilter(self, obj, event):  # noqa: N802 - Qt name
        if event.type() != QEvent.Type.Wheel or not ENABLED:
            return False
        try:
            if event.modifiers() & Qt.KeyboardModifier.ControlModifier:
                return False
            pixels, angle = event.pixelDelta().y(), event.angleDelta().y()
            bar = self._bar
            if bar.maximum() <= bar.minimum():
                return False                              # nothing to scroll: let the wheel pass to whatever is behind
            delta = self._wheel_delta(pixels, angle)
            if not delta:
                return False
            if not self._timer.isActive():
                self._begin_gesture()
                self._timer.start()
            self._target = max(float(bar.minimum()), min(float(bar.maximum()), self._target + delta))
            event.accept()
            return True
        except RuntimeError:
            return False

    def _wheel_delta(self, pixels, angle):
        if self._line_units:
            # Text editors count lines and item-scrolling tables count rows.
            # Treating those scrollbar values as pixels made one wheel notch
            # jump roughly 100 lines/rows in Raw JSON and ATT&CK.
            return (-pixels * self._unit_step / self._unit_pixels if pixels else
                    -angle / 120.0 * 3 * self._unit_step)
        return -pixels if pixels else -angle * self.STEP_PX

    def _stop(self):
        self._timer.stop()
        self._target = None
        self._release_timer_resolution()

    def reset(self):
        """Stop a glide and show the top of the page (used when a page is opened again)."""
        self._stop()
        self._bar.setValue(self._bar.minimum())

    def _step(self):
        try:
            now = time.monotonic()
            dt, self._last = min(max(now - self._last, 0.001), 1 / 30), now
            if self._target is None:
                self._timer.stop()
                return
            frac = 1.0 - math.exp(-dt / self.HALF_LIFE_S)
            self._pos += (self._target - self._pos) * frac
            if abs(self._target - self._pos) < 0.75:
                self._pos = self._target
            self._set_value()
            if self._pos == self._target:
                self._finish()
        except RuntimeError:
            self._stop()

    def _set_value(self):
        value = int(round(self._pos))
        if value != self._bar.value():                    # an unchanged value would repaint for nothing
            self._bar.setValue(value)

    def _finish(self):
        self._timer.stop()
        self._target = None
        self._release_timer_resolution()
