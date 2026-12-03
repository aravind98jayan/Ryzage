"""High-resolution timers while an animation is running.

Windows schedules ordinary timers on a ~15.6 ms tick unless an application asks otherwise. A 6 ms animation timer
then fires on time, then ~10 ms late, then on time again: the app achieves about 65-90 frames a second no matter
what the screen can do (a 165 Hz screen was achieving only 66.8 fps). Asking for
1 ms timer granularity for the length of an animation makes the ticks land where they were asked for, and it is
released as soon as the animation stops so idle power use is unchanged. Reference-counted, so a scroll glide and the
background stream can share it without one releasing the other's request.
"""

import os

_depth = 0


def _winmm():
    import ctypes
    return ctypes.windll.winmm


def begin():
    """Ask for 1 ms timer resolution (does nothing off Windows)."""
    global _depth
    _depth += 1
    if _depth != 1 or os.name != "nt":
        return
    try:
        _winmm().timeBeginPeriod(1)
    except Exception:  # noqa: BLE001 - timing polish only, never fatal
        pass


def end():
    """Release the request; the last caller restores the normal timer tick."""
    global _depth
    _depth = max(0, _depth - 1)
    if _depth or os.name != "nt":
        return
    try:
        _winmm().timeEndPeriod(1)
    except Exception:  # noqa: BLE001
        pass


def active():
    return _depth > 0
