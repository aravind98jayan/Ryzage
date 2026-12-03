"""Runs a batch scan in a separate operating-system process.

Why: the analysis is pure Python and holds the interpreter lock for long stretches (entropy and string scans of
multi-megabyte files). In the same process that starves the window thread, which shows up as stutter and a jerky
background while a scan runs. In its own process the scan cannot slow the window at all, and a native crash inside a
parser (pefile once did this) can no longer take the whole app down.

This module has no Qt in it, so it is testable on its own. `run_batch` is a generator that yields small tuples:

    ("start", path, index, total)   a file is about to be analysed
    ("result", report)              a finished report (a plain dict)
    ("error", path, message)        one file failed; the batch carries on
    ("done", summary)               the batch is over (summary as service.scan_files returns it)
    ("crashed", last_path, summary) the worker process died part-way; summary counts what finished

It raises WorkerUnavailable, before yielding anything, when the worker process cannot be started at all; the caller
then scans in-process instead.
"""

import multiprocessing
import os
import queue
import sqlite3
import time


class WorkerUnavailable(Exception):
    """The scan worker process could not be started or never said it was ready."""


READY_TIMEOUT = 60.0          # a cold start imports pefile, yara and the rules; this is generous on a slow disk
POLL = 0.05


def _seen_checker():
    """A read-only look at the 'seen files' table, for incremental scans. Never writes, never repairs: the worker must
    not be able to damage the history file. Returns skip(path) -> bool, or None if the table cannot be read."""
    try:
        from ryzage_gui.core import paths
        target = paths.history_db()
        if not os.path.exists(target):
            return None
        db = sqlite3.connect("file:{}?mode=ro".format(target.replace("\\", "/").replace("?", "%3f")), uri=True, timeout=5)
        db.row_factory = sqlite3.Row
    except Exception:  # noqa: BLE001
        return None

    def skip(path):
        stat = os.stat(path)
        row = db.execute("SELECT size, mtime FROM seen WHERE path = ?", (path,)).fetchone()
        return bool(row) and row["size"] == stat.st_size and abs(row["mtime"] - stat.st_mtime) < 1e-6
    return skip


def _worker(paths, opts, out, cancel, pause):
    """Entry point of the worker process."""
    try:
        parent = multiprocessing.parent_process()
    except Exception:  # noqa: BLE001
        parent = None

    def cancelled():
        if cancel.is_set():
            return True
        return parent is not None and not parent.is_alive()      # the app is gone: stop instead of scanning on

    try:
        from ryzage_gui.core import exclusions, service
        service.engine.signature_mod.OS_TRUST_ENABLED = bool(opts.get("os_trust"))
        matcher = exclusions.ExclusionMatcher(opts.get("exclusions") or [])
        skip = _seen_checker() if opts.get("incremental") else None
        out.put(("ready",))

        def started(path, index, total):
            while pause.is_set() and not cancelled():
                time.sleep(0.1)
            out.put(("start", path, index, total))

        def finished(report):
            out.put(("result", report))

        summary = service.scan_files(
            paths, use_vt=opts.get("use_vt", False), max_size_mb=opts.get("max_size_mb", 100),
            recursive=opts.get("recursive", True), on_start=started,
            on_result=finished,
            on_error=lambda path, message: out.put(("error", path, message)),
            is_cancelled=cancelled, skip=skip, is_excluded=matcher)
        out.put(("done", summary))
    except BaseException as exc:  # noqa: BLE001 - the parent must always hear how this ended
        out.put(("fatal", "{}: {}".format(type(exc).__name__, exc)))


def run_batch(paths, opts, is_cancelled, is_paused):
    ctx = multiprocessing.get_context("spawn")           # the same behaviour on Windows, Linux and the packaged app
    out, cancel, pause = ctx.Queue(), ctx.Event(), ctx.Event()
    try:
        proc = ctx.Process(target=_worker, args=(list(paths), dict(opts), out, cancel, pause), daemon=True)
        proc.start()
    except Exception as exc:  # noqa: BLE001
        raise WorkerUnavailable(str(exc))
    counts = {"ok": 0, "failed": 0, "skipped": 0, "total": 0}
    last_path, ready, finished = "", False, False
    started_at = time.monotonic()
    paused_now = False
    try:
        while True:
            if is_cancelled():
                cancel.set()
            want = bool(is_paused())
            if want != paused_now:
                paused_now = want
                (pause.set if want else pause.clear)()
            try:
                msg = out.get(timeout=POLL)
            except queue.Empty:
                if proc.is_alive():
                    if not ready and time.monotonic() - started_at > READY_TIMEOUT:
                        raise WorkerUnavailable("the scan worker did not start in time")
                    continue
                try:                                              # it has exited: take whatever it left behind
                    msg = out.get(timeout=0.3)
                except queue.Empty:
                    if not ready:
                        raise WorkerUnavailable("the scan worker exited before it was ready (code {})".format(proc.exitcode))
                    yield ("crashed", last_path, dict(counts, failed=counts["failed"] + 1, cancelled=False, excluded=0))
                    finished = True
                    return
            kind = msg[0]
            if kind == "ready":
                ready = True
            elif kind == "fatal":
                if not ready:
                    raise WorkerUnavailable(msg[1])
                yield ("crashed", last_path, dict(counts, failed=counts["failed"] + 1, cancelled=False, excluded=0))
                finished = True
                return
            else:
                if kind == "start":
                    last_path, counts["total"] = msg[1], msg[3]
                elif kind == "result":
                    counts["ok"] += 1
                elif kind == "error":
                    counts["failed"] += 1
                yield msg
                if kind == "done":
                    finished = True
                    return
    finally:
        cancel.set()
        pause.clear()
        proc.join(timeout=1.5 if finished else 0.2)
        if proc.is_alive():
            proc.terminate()
            proc.join(timeout=1.0)
        try:
            proc.close()                       # release the process handle now rather than whenever it is garbage collected
        except Exception:  # noqa: BLE001
            pass
        try:
            out.close()
            out.cancel_join_thread()
        except Exception:  # noqa: BLE001
            pass
