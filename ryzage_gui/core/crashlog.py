"""Writes unexpected errors to a log file instead of losing them.

A GUI app has no console: an exception inside a button handler or a worker thread would vanish. This keeps
a small log (data folder, errors.log, about 1 MB at most, one older copy) so a bug report can include real
details, and never raises itself.
"""

import datetime
import os
import sys
import threading
import traceback

from ryzage_gui.core import paths

MAX_BYTES = 1_000_000
_installed = False


def log_path():
    return os.path.join(paths.data_dir(), "errors.log")


def record(kind, exc_type, exc, tb):
    """Append one entry. Returns True if it was written."""
    try:
        path = log_path()
        try:
            if os.path.getsize(path) > MAX_BYTES:
                os.replace(path, path + ".1")
        except OSError:
            pass
        text = "".join(traceback.format_exception(exc_type, exc, tb))
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("--- {} [{}] ---\n{}\n".format(datetime.datetime.now().isoformat(timespec="seconds"), kind, text))
        return True
    except Exception:  # noqa: BLE001 - the logger must never be the thing that fails
        return False


def install():
    """Route uncaught exceptions (main thread, worker threads, Qt slots) into the log, then to the normal handler."""
    global _installed
    if _installed:
        return
    _installed = True
    previous = sys.excepthook

    def hook(exc_type, exc, tb):
        if not issubclass(exc_type, KeyboardInterrupt):
            record("main", exc_type, exc, tb)
        previous(exc_type, exc, tb)

    def thread_hook(args):
        if args.exc_type is not SystemExit:
            record("thread " + (args.thread.name if args.thread else "?"), args.exc_type, args.exc_value, args.exc_traceback)

    sys.excepthook = hook
    threading.excepthook = thread_hook
