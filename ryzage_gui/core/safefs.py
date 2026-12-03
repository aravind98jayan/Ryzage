"""File-system checks that cannot freeze the app.

On Windows a disconnected network share can block os.path.isdir()/exists() for
tens of seconds. These helpers run the check on a daemon thread and give up
after a short timeout; a path that timed out is treated as unavailable for a
while, so repeated checks do not pile up stuck threads.
"""

import os
import threading
import time

TIMEOUT = 1.5
HUNG_TTL = 30.0

_hung = {}              # path -> monotonic time the check timed out
_lock = threading.Lock()


def _check(fn, path, timeout):
    now = time.monotonic()
    with _lock:
        started = _hung.get(path)
        if started is not None:
            if now - started < HUNG_TTL:
                return False
            del _hung[path]
    box = []

    def work():
        try:
            box.append(bool(fn(path)))
        except Exception:
            box.append(False)

    thread = threading.Thread(target=work, name="safefs", daemon=True)
    thread.start()
    thread.join(timeout)
    if box:
        return box[0]
    with _lock:
        _hung[path] = time.monotonic()
    return False


def isdir(path, timeout=None):
    return _check(os.path.isdir, path, TIMEOUT if timeout is None else timeout)


def exists(path, timeout=None):
    return _check(os.path.exists, path, TIMEOUT if timeout is None else timeout)


def identity(path, timeout=None):
    """(device, inode) of a folder, or None when it is missing or does not answer in time. Used to notice that a
    watched folder was deleted and recreated, without ever blocking on a dead network share."""
    box = []

    def stat_it(p):
        st = os.stat(p)
        box.append((st.st_dev, st.st_ino))
        return True

    if _check(stat_it, path, TIMEOUT if timeout is None else timeout) and box:
        return box[0]
    return None


def is_unresponsive(path):
    with _lock:
        started = _hung.get(path)
    return started is not None and time.monotonic() - started < HUNG_TTL


def reset():
    with _lock:
        _hung.clear()
