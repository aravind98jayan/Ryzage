"""Provides a lightweight animated hash stream (panels and cards sit on top).

Cheap by design: each column's hex text is drawn once into a pixmap, a frame only moves those pixmaps, and only the
stretches that actually changed are repainted.
It runs only while the window is visible, not minimised and active. A governor lowers the frame rate if painting or the
window is ever slow, but never switches the stream off.
"""

import time

from PySide6.QtCore import QPoint, QRect, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPixmap, QRegion
from PySide6.QtWidgets import QAbstractScrollArea, QFrame, QScrollArea, QTabWidget, QWidget

from ryzage_gui.core import hashstream as hs
from ryzage_gui.ui import theme

CAPS = {"balanced": 60, "saver": 30, "gpu": 240}      # Smooth targets the display refresh, up to 240, using the stable renderer
class StreamRoot(QWidget):
    below_smooth = Signal(int)          # the rate had to drop under the smooth minimum (40 fps): the window shows a notice
    """The window's root widget: flat background colour, then the stream, then everything else on top."""

    DIM_ALPHA = 0.16             # how much the stream is toned down behind the analysis panel (0 = not at all): very slight

    GAP_REFRESH_S = 4.0          # how often the visible-gap map is rebuilt when nothing told us the layout changed

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("root")
        self._cols = []
        self._pix = []
        self._size = (0, 0)
        self._theme = None
        self._t0 = time.monotonic()
        self._gov = hs.Governor()
        self._scramble = 0
        self._font = QFont("Consolas")
        self._font.setStyleHint(QFont.StyleHint.Monospace)
        self._font.setPixelSize(13)
        self._last_tick = None
        self._ys = None                         # where each strip was last drawn; a frame repaints only what moved
        self._vis = None                        # per column: the stretches where the stream can be seen (no card or table on top)
        self._vis_size = (0, 0)
        self._vis_at = 0.0
        self._vis_dirty = True
        self._covers = []                       # the opaque widgets (cards, tables...) found at the last layout look
        self._dim_widget = None                 # the analysis panel: the stream is a little quieter behind it so its text reads easily
        self._hush_until = 0.0                  # no frames until this moment: a resize, page change or theme swap
        self._soft_until = 0.0                  # until this moment only every third frame is drawn: the user is scrolling
        self._soft_n = 0
        self._screen_checks = 0
        self._mode = "balanced"
        self._drag_active = False
        self._overlay_active = False
        self._frames = self._paints = 0         # measured, for the render benchmark (see probe())
        self._tick_s = self._paint_s = 0.0
        self._probe_at = time.monotonic()
        self._high_res = False                  # holding 1 ms timer resolution while frames are running
        self._timer = QTimer(self)
        self._timer.setTimerType(Qt.TimerType.PreciseTimer)
        self._timer.setInterval(self._gov.interval_ms)
        self._timer.timeout.connect(self._tick)
        self._timer.start()

    def set_dim_widget(self, widget):
        self._dim_widget = widget

    def _dim_rect(self):
        w = self._dim_widget
        if w is None or not w.isVisible():
            return None
        top_left = w.mapTo(self, QPoint(0, 0))
        return QRect(top_left, w.size())

    # ---- running -------------------------------------------------------
    def _hold_timer_resolution(self):
        """A 6 ms frame timer is rounded to ~15.6 ms by Windows unless 1 ms resolution is requested: that is why the
        report measured 66.8 fps achieved of a 165 target while each paint cost only 1.6 ms."""
        if self._high_res:
            return
        try:
            from ryzage_gui.core import timerres
            timerres.begin()
            self._high_res = True
        except Exception:  # noqa: BLE001 - timing only, never fatal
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

    def _should_run(self):
        win = self.window()
        # Windows transfers foreground focus to Explorer during an accepted file drag.
        # Keep the animation only while the drop zone reports that active handoff.
        return (not self._overlay_active and self.isVisible() and win is not None and not win.isMinimized() and
                (win.isActiveWindow() or self._drag_active))

    def set_overlay_active(self, active):
        """Freeze the moving background while an in-app overlay is visible."""
        self._overlay_active = bool(active)
        self._last_tick = None

    def set_drag_active(self, active):
        self._drag_active = bool(active)

    # ---- modes -----------------------------------------------------------
    @property
    def mode(self):
        return self._mode

    def set_mode(self, mode):
        """Set the background mode. "gpu" is the saved compatibility name for Smooth; all drawing uses the stable renderer."""
        mode = mode if mode in ("balanced", "saver", "gpu", "off") else "balanced"
        self._mode = mode
        if mode == "off":
            self._timer.stop()
            self._release_timer_resolution()
            self._ys = None
            self.update()
            return
        self._gov.set_cap(CAPS[mode])
        self._ys = None
        self._timer.setInterval(self._gov.interval_ms)
        if not self._timer.isActive():
            self._timer.start()
        self.update()

    def _prepare(self):
        if self._size != (self.width(), self.height()) or self._theme != theme.current_name():
            self._rebuild()
            self._ys = None

    def set_busy(self, busy):
        """Tell the governor a scan is running so the stream can ease its frame rate."""
        self._gov.busy = bool(busy)
        self._timer.setInterval(self._gov.interval_ms)

    def hush(self, ms=220):
        """Pause the frames for a moment. Scrolling, resizing and dragging the divider repaint the whole page, and the
        stream must not compete with that: it carries on by itself a fraction of a second after the last movement."""
        self._hush_until = max(self._hush_until, time.monotonic() + ms / 1000.0)

    def soften(self, ms=220):
        """Scrolling: the stream does not stop (it looked frozen), it moves at a third of its rate until the scrolling
        ends, which leaves the repaint time to the page that is moving."""
        self._soft_until = max(self._soft_until, time.monotonic() + ms / 1000.0)

    def invalidate_gaps(self):
        """The layout changed (another page or tab, a card opened...): look again at what covers the stream."""
        self._vis_dirty = True

    def showEvent(self, event):  # noqa: N802 - Qt name
        super().showEvent(event)
        self._check_screen()

    def resizeEvent(self, event):  # noqa: N802 - Qt name
        super().resizeEvent(event)
        self.hush(150)
        self.invalidate_gaps()

    def _check_screen(self):
        """Match the frame rate to the refresh rate of the screen the window is on (144 Hz -> every third refresh)."""
        try:
            screen = self.screen()
            hz = float(screen.refreshRate()) if screen is not None else 0.0
        except Exception:  # noqa: BLE001
            hz = 0.0
        if hz and abs(hz - (self._gov.refresh_hz or 0)) > 0.5:
            self._gov.set_refresh(hz)
            self._timer.setInterval(self._gov.interval_ms)

    def _tick(self):
        t_start = time.perf_counter()
        now = time.monotonic()
        if not self._should_run():
            self._last_tick = None
            self._release_timer_resolution()       # inactive or hidden: do not keep the machine on a fast tick
            return
        self._hold_timer_resolution()
        self._screen_checks += 1
        if self._screen_checks % 240 == 0:
            self._check_screen()
        if self._last_tick is not None:                       # how late was this tick? (the window's own lag)
            verdict = self._gov.record_lag((now - self._last_tick) * 1000.0 - self._timer.interval())
            if verdict:
                self._timer.setInterval(self._gov.interval_ms)
                self._notice()
        self._last_tick = now
        if self._mode == "off":
            return
        # UI updates (theme repolish, page changes, pop-ups) pause the stream.
        if now < self._hush_until:
            return
        if now < self._soft_until:
            self._soft_n += 1
            if self._soft_n % 3:
                return
        else:
            self._soft_n = 0
        self._scramble += 1
        if self._scramble % 12 == 0 and self._pix:            # change a few characters now and then, like a live stream
            self._rebuild_one(self._scramble // 12 % len(self._pix))
        self._advance(now)
        self._frames += 1
        self._tick_s += time.perf_counter() - t_start

    def _advance(self, now):
        """Move every strip to its place for this instant and repaint only the stretches that changed, and only where
        the stream can be seen (the cards and tables are skipped). Plain integer maths and one update() per stretch:
        no region arithmetic in the frame loop."""
        if not self._cols or self._size != (self.width(), self.height()):
            self.update()                                       # first frame or a resize: the paint rebuilds everything
            return
        h = self.height()
        t = now - self._t0
        old = self._ys
        new = [int(hs.y_at(col, t, h)) for col in self._cols]
        self._ys = new
        if old is None:
            self.update()
            return
        vis = self._visible(now)
        for i, col in enumerate(self._cols):
            spans = [(max(a, 0), min(b, h)) for a, b in hs.dirty_spans(old[i], new[i], col.strip_height)]
            if vis is not None:
                spans = hs.clip_spans(spans, vis[i])
            for top, bottom in spans:
                if bottom > top:
                    self.update(col.x, top, hs.COL_WIDTH, bottom - top)

    # ---- where the stream is visible -------------------------------------
    def _is_cover(self, w):
        """True for widgets that paint their own opaque background, so the stream behind them is never seen."""
        if isinstance(w, QFrame) and w.objectName() in ("card", "kpi", "drop", "notice"):
            return True
        if isinstance(w, QAbstractScrollArea):
            return not isinstance(w, QScrollArea)          # tables and text boxes are opaque; the page scroll areas are not
        return isinstance(w, QTabWidget)

    def _visible(self, now):
        """For each column, the stretches (top, bottom) where nothing opaque sits on top of it. Rebuilt when the layout
        changed or every few seconds; None (repaint everything that moved) if it cannot be worked out."""
        size = (self.width(), self.height())
        if not self._vis_dirty and size == self._vis_size and now - self._vis_at < self.GAP_REFRESH_S:
            return self._vis                                   # (None here means "could not be worked out": do not try every frame)
        try:
            if self._vis_dirty or not self._covers or now - self._vis_at >= self.GAP_REFRESH_S:
                self._covers = [w for w in self.findChildren(QWidget) if self._is_cover(w)]
            region = QRegion(self.rect())
            for w in self._covers:
                if w.isVisible():
                    tl = w.mapTo(self, QPoint(0, 0))
                    region = region.subtracted(QRegion(QRect(tl, w.size())))
            h = self.height()
            vis = []
            for col in self._cols:
                part = region.intersected(QRegion(QRect(col.x, 0, hs.COL_WIDTH, h)))
                vis.append(hs.merge_intervals([(r.top(), r.bottom() + 1) for r in part.rects()]))
            self._vis = vis
        except Exception:  # noqa: BLE001 - a deleted widget while we looked, or a Qt without QRegion.rects(): repaint all
            self._vis = None
            self._covers = []
        self._vis_size, self._vis_at, self._vis_dirty = size, now, False
        return self._vis

    # ---- pixmaps -------------------------------------------------------
    def _colors(self):
        pal = theme.colors()
        light = theme.is_light()
        return QColor(pal["accent"]), QColor(pal["accent_hover"]), (0.36 if light else 0.42), (0.62 if light else 0.85)

    def _render(self, col):
        """One column: a thin vertical line of single characters. Row 0 is the head at the top (the leading edge as the
        line rises); the trail fades towards the bottom."""
        base, head, body_a, head_a = self._colors()
        dpr = self.devicePixelRatioF() or 1.0
        pm = QPixmap(int(hs.COL_WIDTH * dpr), int(col.strip_height * dpr))
        pm.setDevicePixelRatio(dpr)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        p.setFont(self._font)
        count = len(col.texts)
        for i, text in enumerate(col.texts):
            fade = 1.0 - i / float(count)
            color = QColor(head if i == 0 else base)
            p.setOpacity(head_a if i == 0 else body_a * fade ** 1.4)
            p.setPen(color)
            p.drawText(QRectF(0, i * hs.ROW_HEIGHT, hs.COL_WIDTH, hs.ROW_HEIGHT), Qt.AlignmentFlag.AlignCenter, text)
        p.end()
        return pm

    def _rebuild_one(self, index):
        import random
        col = self._cols[index]
        rng = random.Random(time.monotonic_ns())
        col.texts[rng.randrange(len(col.texts))] = hs.hex_rows(rng, 1)[0]
        self._pix[index] = self._render(col)

    def _rebuild(self):
        self._size = (self.width(), self.height())
        self._theme = theme.current_name()
        self._cols = hs.plan(self.width(), self.height())
        self._pix = [self._render(c) for c in self._cols]
        self._vis = None
        self._vis_dirty = True

    # ---- painting ------------------------------------------------------
    def paintEvent(self, event):  # noqa: N802 - Qt name
        t0 = time.perf_counter()
        p = QPainter(self)
        try:
            p.setClipRegion(event.region())
            p.fillRect(event.rect(), QColor(theme.colors()["bg"]))
            if not self.isVisible() or self._mode == "off":
                return                                   # the background is static in Off mode
            self._prepare()
            h = self.height()
            if self._ys is None:
                now = time.monotonic() - self._t0
                self._ys = [int(hs.y_at(col, now, h)) for col in self._cols]
            area = event.rect()                         # the bounding box is enough: a column outside it is skipped cheaply
            for col, pm, y in zip(self._cols, self._pix, self._ys):
                if col.x < area.right() and col.x + hs.COL_WIDTH > area.left() and y < area.bottom() and y + col.strip_height > area.top():
                    p.drawPixmap(col.x, y, pm)
            dim = self._dim_rect()
            if dim is not None and self.DIM_ALPHA > 0:
                dim = dim.intersected(area)
                if not dim.isEmpty():
                    tone = QColor(theme.colors()["bg"])
                    tone.setAlphaF(self.DIM_ALPHA)
                    p.fillRect(dim, tone)
        finally:
            p.end()
        elapsed = time.perf_counter() - t0
        self._paints += 1
        self._paint_s += elapsed
        verdict = self._gov.record(elapsed * 1000.0)
        if verdict == "slower":
            self._timer.setInterval(self._gov.interval_ms)
            self._notice()

    def _notice(self):
        if self._gov.smooth_warning():
            self.below_smooth.emit(int(self._gov.fps))

    # ---- measurements --------------------------------------------------
    def probe(self):
        """What the stream cost since the last sample (called by the render benchmark between runs)."""
        now = time.monotonic()
        dt, self._probe_at = now - self._probe_at, now
        frames, paints, tick_s, paint_s = self._frames, self._paints, self._tick_s, self._paint_s
        self._frames = self._paints = 0
        self._tick_s = self._paint_s = 0.0
        if dt <= 0:
            return {}
        return {"fps": round(frames / dt, 1), "target": self._gov.fps,
                "mode": self._mode, "tick_ms": round(tick_s / frames * 1000, 2) if frames else 0.0,
                "paints_s": round(paints / dt, 1), "paint_ms": round(paint_s / paints * 1000, 2) if paints else 0.0,
                "cost_pct": round((tick_s + paint_s) / dt * 100, 1)}
