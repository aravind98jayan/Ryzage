"""The 'hash stream' background: thin vertical lines of single hex characters drifting up from the bottom of the window.

This file has no Qt in it, so the layout, timing and the self-protecting frame governor can be tested.
The painting itself is in ui/streambg.py.
"""

import random

COL_WIDTH = 22          # pixels between columns (one character wide each)
ROW_HEIGHT = 15         # pixels per character
MIN_ROWS, MAX_ROWS = 10, 24
MIN_SPEED, MAX_SPEED = 30.0, 80.0   # pixels per second
HEX = "0123456789abcdef"


class Column:
    __slots__ = ("x", "speed", "rows", "phase", "texts")

    def __init__(self, x, speed, rows, phase, texts):
        self.x, self.speed, self.rows, self.phase, self.texts = x, speed, rows, phase, texts

    @property
    def strip_height(self):
        return self.rows * ROW_HEIGHT


def hex_rows(rng, count):
    """`count` single hex characters, one per row."""
    return [HEX[rng.getrandbits(4)] for _ in range(count)]


def plan(width, height, seed=7):
    """One column per COL_WIDTH pixels, each with its own speed, length and starting point."""
    rng = random.Random(seed)
    columns = []
    for i in range(max(0, int(width) // COL_WIDTH + 1)):
        rows = rng.randint(MIN_ROWS, MAX_ROWS)
        columns.append(Column(i * COL_WIDTH + 7, rng.uniform(MIN_SPEED, MAX_SPEED), rows,
                              rng.uniform(0, max(1, height) + rows * ROW_HEIGHT), hex_rows(rng, rows)))
    return columns


def y_at(col, t, height):
    """Top of the column's strip at time t (seconds). It rises: it enters below the window and leaves above it.
    Row 0 (the top character) is the bright leading head; the trail fades towards the bottom."""
    span = max(1, height) + col.strip_height
    return height - ((col.phase + t * col.speed) % span)


def dirty_spans(y_old, y_new, strip_h):
    """The vertical stretches of one column that must be repainted when its strip moves from y_old to y_new: the
    area the strip covered or now covers, not the whole window. A big jump (the strip wrapped round from the bottom
    to the top) is two separate stretches."""
    if y_old is None or abs(y_new - y_old) > strip_h:
        spans = [(y_new, y_new + strip_h)]
        if y_old is not None:
            spans.append((y_old, y_old + strip_h))
        return spans
    return [(min(y_old, y_new), max(y_old, y_new) + strip_h)]


def clip_spans(spans, visible):
    """Cut dirty stretches down to the parts of a column where the stream can actually be seen.
    `spans` and `visible` are lists of (top, bottom) pairs; `visible` is sorted and does not overlap.
    Pure integer maths, so it costs almost nothing per frame (a QRegion operation per column per frame did not)."""
    out = []
    for a, b in spans:
        if b <= a:
            continue
        for c, d in visible:
            if d <= a:
                continue
            if c >= b:
                break
            lo, hi = max(a, c), min(b, d)
            if hi > lo:
                out.append((lo, hi))
    return out


def merge_intervals(pairs):
    """Sort (top, bottom) pairs and join the ones that touch or overlap."""
    out = []
    for a, b in sorted(p for p in pairs if p[1] > p[0]):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def fps_for(refresh_hz, cap):
    """The frame rate at or below `cap` that is a whole fraction of the screen's refresh rate (144 Hz -> 48 fps, every
    third refresh), so frames land on screen at an even rhythm instead of alternating between 2 and 3 refreshes.
    With an unknown refresh rate (0) it is simply `cap`."""
    cap = int(cap)
    try:
        hz = float(refresh_hz)
    except (TypeError, ValueError):
        return cap
    if not 24 <= hz <= 1000:
        return cap
    n = 1
    while hz / n > cap + 0.5:
        n += 1
    return max(1, int(round(hz / n)))


class Governor:
    """Keeps the effect from ever making the app slow, without ever switching it off (the stream is always on).

    It looks at how long each paint takes and how late the window's timer ticks are. If either is too high it steps
    down to the next lower frame rate (never below LOWEST_FPS); when the window is calm again it steps back up."""

    LIMIT_MS = 8.0
    WINDOW = 30
    IDLE_CAP = 240               # as smooth as the screen allows: the stream runs at the screen's own refresh rate (up to 240)
    BUSY_CAP = 240               # scans run separately; keep the stream at the display rate and let the governor adapt to load
    UNKNOWN_FPS = 60             # when the screen's refresh rate cannot be read
    MIN_SMOOTH_FPS = 40          # below this the movement no longer looks smooth: the window shows a one-line notice
    LOWER_STEPS = (120, 90, 60, 48, 40, 30, 20, 12)
    PAINT_SHARE = 0.8            # a paint that takes more than this share of one frame cannot keep up with the rate
    LAG_LIMIT_MS = 12.0          # a timer tick this late, on average, means the window is struggling
    LAG_OK_MS = 5.0
    CALM_WINDOWS = 4             # calm windows in a row before it speeds up again (prevents flip-flopping)

    def __init__(self, limit_ms=None, window=None, refresh_hz=0):
        self.limit = limit_ms if limit_ms is not None else self.LIMIT_MS
        self.window = window if window is not None else self.WINDOW
        self.level = 0
        self.stopped = False         # kept for old callers: the stream is never stopped by the governor any more
        self._samples = []
        self._lags = []
        self._calm = 0
        self.busy = False            # set while a scan is running: the window has plenty to do already
        self.refresh_hz = 0
        self.steps = ()
        self.busy_fps = self.BUSY_CAP
        self.idle_cap = self.IDLE_CAP
        self._warned = False
        self.set_refresh(refresh_hz)

    def set_refresh(self, refresh_hz):
        """Build the ladder of frame rates for this screen. Level 0 is the smoothest."""
        self.refresh_hz = refresh_hz
        try:
            known = 24 <= float(refresh_hz) <= 1000
        except (TypeError, ValueError):
            known = False
        top = fps_for(refresh_hz, self.idle_cap) if known else min(self.UNKNOWN_FPS, self.idle_cap)
        self.steps = (top,) + tuple(s for s in self.LOWER_STEPS if s < top)
        self.busy_fps = min(top, fps_for(refresh_hz, self.BUSY_CAP) if known else self.BUSY_CAP)
        self.level = min(self.level, len(self.steps) - 1)

    def set_cap(self, cap):
        """Highest frame rate allowed (Settings > Background animation). The ladder is rebuilt for it."""
        self.idle_cap = max(12, int(cap))
        self.set_refresh(self.refresh_hz)

    @property
    def fps(self):
        fps = self.steps[min(self.level, len(self.steps) - 1)]
        return min(fps, self.busy_fps) if self.busy else fps

    def smooth_warning(self):
        """True once each time the rate has had to drop below MIN_SMOOTH_FPS (the window shows a notice); it re-arms
        when the rate is back at or above it."""
        if self.fps >= self.MIN_SMOOTH_FPS:
            self._warned = False
            return False
        if self._warned:
            return False
        self._warned = True
        return True

    @property
    def interval_ms(self):
        return max(1, int(round(1000.0 / self.fps)))

    def record_lag(self, late_ms):
        """Feed how late a timer tick fired (the window's own responsiveness). Returns 'slower', 'faster' or None."""
        self._lags.append(max(0.0, late_ms))
        if len(self._lags) < self.window:
            return None
        avg = sum(self._lags) / len(self._lags)
        self._lags = []
        if avg > self.LAG_LIMIT_MS and self.level < len(self.steps) - 1:
            self.level += 1
            self._calm = 0
            return "slower"
        if avg < self.LAG_OK_MS and self.level > 0:
            self._calm += 1
            if self._calm >= self.CALM_WINDOWS:
                self.level -= 1
                self._calm = 0
                return "faster"
        else:
            self._calm = 0
        return None

    def record(self, ms):
        """Feed one paint time. Returns None or 'slower' when the rate was lowered."""
        self._samples.append(ms)
        if len(self._samples) < self.window:
            return None
        avg = sum(self._samples) / len(self._samples)
        self._samples = []
        if avg > min(self.limit, self.PAINT_SHARE * self.interval_ms) and self.level < len(self.steps) - 1:
            self.level += 1
            return "slower"
        return None
