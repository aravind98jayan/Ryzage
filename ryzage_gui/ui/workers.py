"""Background execution so the window never freezes during analysis."""

from PySide6.QtCore import QObject, QThread, Signal

import os

from ryzage_gui.core import dashboard, hashlists, hold, service


class ScanThread(QThread):
    """Runs one batch. The analysis happens in a separate process (core/scanproc.py) so it can never starve the window
    of the interpreter lock; this thread only relays the worker's messages as signals. If the worker process cannot be
    started, the batch is scanned in this thread instead (slower for the window, but it still works)."""

    file_started = Signal(str, int, int)   # path, index, total
    result = Signal(object)                # report dict
    file_failed = Signal(str, str)         # path, message
    batch_done = Signal(object)            # summary dict

    def __init__(self, paths, use_vt, max_size_mb, recursive, parent=None, skip=None, is_excluded=None,
                 exclusions=None, incremental=False, os_trust=False):
        super().__init__(parent)
        self._is_excluded = is_excluded
        self._paths, self._use_vt = list(paths), use_vt
        self._max_size_mb, self._recursive = max_size_mb, recursive
        self._skip = skip
        self._opts = {"use_vt": bool(use_vt), "max_size_mb": max_size_mb, "recursive": bool(recursive),
                      "exclusions": list(exclusions or []), "incremental": bool(incremental), "os_trust": bool(os_trust)}
        self._cancel = False
        self._paused = False

    def cancel(self):
        self._cancel = True

    def pause(self, paused=True):
        """Hold the batch before the next file (the file being analysed finishes first). pause(False) resumes."""
        self._paused = bool(paused)

    @property
    def paused(self):
        return self._paused

    def run(self):
        from ryzage_gui.core import scanproc
        try:
            self._run_in_process(scanproc)
            return
        except scanproc.WorkerUnavailable:
            pass
        self._run_inline()

    def _run_in_process(self, scanproc):
        for msg in scanproc.run_batch(self._paths, self._opts, lambda: self._cancel, lambda: self._paused):
            kind = msg[0]
            if kind == "start":
                self.file_started.emit(msg[1], msg[2], msg[3])
            elif kind == "result":
                self.result.emit(msg[1])
            elif kind == "error":
                self.file_failed.emit(msg[1], msg[2])
            elif kind == "crashed":
                self.file_failed.emit(msg[1], "The analysis engine stopped unexpectedly on this file, so it was skipped "
                                              "and the scan ended. Scan the remaining files again.")
                self.batch_done.emit(msg[2])
            elif kind == "done":
                self.batch_done.emit(msg[1])

    def _run_inline(self):
        def started(path, index, total):
            while self._paused and not self._cancel:
                self.msleep(100)
            self.file_started.emit(path, index, total)
            self.msleep(2)          # give the window thread a turn between files (Python threads share one lock)

        summary = service.scan_files(
            self._paths, use_vt=self._use_vt, max_size_mb=self._max_size_mb, recursive=self._recursive,
            on_start=started, on_result=self.result.emit, on_error=self.file_failed.emit,
            is_cancelled=lambda: self._cancel, skip=self._skip, is_excluded=self._is_excluded)
        self.batch_done.emit(summary)


class WatchBridge(QObject):
    """Lets the watcher thread hand reports to the GUI thread safely."""
    report_ready = Signal(object, object)   # path, report


class DashboardThread(QThread):
    """Builds the dashboard data off the UI thread (database queries and file-existence checks)."""

    ready = Signal(object)

    def __init__(self, store, settings, monitor, parent=None):
        super().__init__(parent)
        self._store, self._settings, self._monitor = store, settings, monitor

    def run(self):
        try:
            statuses = self._monitor.statuses(self._settings.locations, self._settings.protection_enabled)
            self.ready.emit(dashboard.build(self._store, self._settings, statuses))
        except Exception:
            pass          # a failed refresh must never take the app down; the next one will retry


class CsvExportThread(QThread):
    """Writes the History CSV off the UI thread: every row means reading and parsing a stored report, which takes
    seconds for thousands of rows and would freeze the window."""

    progress = Signal(int, int)             # rows written, total
    done = Signal(int, str)                 # rows written, error text ("" when fine)

    def __init__(self, store, ids, path, parent=None):
        super().__init__(parent)
        self._store, self._ids, self._path = store, list(ids), path
        self._cancel = False

    def cancel(self):
        self._cancel = True

    def run(self):
        from ryzage_gui.core import exporters
        total, written = len(self._ids), [0]

        def reports():
            for scan_id in self._ids:
                if self._cancel:
                    return
                report = self._store.get(scan_id)
                if report:
                    written[0] += 1
                    if written[0] % 100 == 0:
                        self.progress.emit(written[0], total)
                    yield report
        try:
            exporters.export_csv(reports(), self._path)
        except OSError as exc:
            self.done.emit(written[0], str(exc))
            return
        except Exception as exc:  # noqa: BLE001
            self.done.emit(written[0], "Export failed: {}".format(exc))
            return
        self.done.emit(written[0], "cancelled" if self._cancel else "")


class HashImportThread(QThread):
    """Reads a known-good hash list and stores it, off the UI thread (lists can hold millions of hashes)."""

    done = Signal(str, int, str)            # list name, hashes added, error text ("" when fine)

    def __init__(self, store, path, parent=None):
        super().__init__(parent)
        self._store, self._path = store, path
        self.source = os.path.basename(path) or path

    def run(self):
        found = [0]

        def counted():
            for item in hashlists.iter_hashes(self._path):
                found[0] += 1
                yield item
        try:
            added = self._store.import_known_good(self.source, counted())
            if not found[0]:
                self.done.emit(self.source, 0, "No hashes were found in this file. A hash list holds MD5, SHA-1 or SHA-256 "
                                               "values (32, 40 or 64 hexadecimal characters), one per line or in a CSV column.")
                return
            self.done.emit(self.source, added, "")
        except hashlists.HashListError as exc:
            self.done.emit(self.source, 0, str(exc))
        except Exception as exc:  # noqa: BLE001 - never let an import take the app down
            self.done.emit(self.source, 0, "Import failed: {}".format(exc))


class HoldThread(QThread):
    """Moves a flagged file into the vault off the UI thread (a big file on another drive takes a moment to copy)."""
    done = Signal(object, object)            # report, result dict from core.hold.hold

    def __init__(self, store, settings, report, no_hold, parent=None):
        super().__init__(parent)
        self._store, self._settings, self._report, self._no_hold = store, settings, report, set(no_hold)

    def run(self):
        result = hold.hold(self._store, self._settings, self._report, self._no_hold)
        self.done.emit(self._report, result)


class BackgroundTaskThread(QThread):
    """Creates or removes the OS scheduled job that cleans the vault while the app is closed (PowerShell / systemctl
    take a second or two, so never on the window thread)."""
    done = Signal(bool, str)

    def __init__(self, enabled, parent=None):
        super().__init__(parent)
        self._enabled = bool(enabled)

    def run(self):
        try:
            from ryzage_gui.core import background
            ok, message = background.sync(self._enabled)
        except Exception as exc:  # noqa: BLE001
            ok, message = False, str(exc)
        self.done.emit(ok, message)


class UpdateCheckThread(QThread):
    """One request to the GitHub releases API (started only when the user asks for it)."""

    done = Signal(object)                   # result dict from core.updates.check

    def __init__(self, version, parent=None):
        super().__init__(parent)
        self._version = version

    def run(self):
        from ryzage_gui.core import updates
        self.done.emit(updates.check(self._version))


class UpdateDownloadThread(QThread):
    """Downloads the installer and checks its SHA-256 (started only when the user presses Update now)."""

    progress = Signal(int, int)             # bytes so far, total (0 = unknown)
    done = Signal(str, str)                 # installer path, error text ("" when fine)

    def __init__(self, installer, parent=None):
        super().__init__(parent)
        self._installer = installer

    def run(self):
        from ryzage_gui.core import updates
        try:
            path = updates.download_installer(self._installer, progress=lambda a, b: self.progress.emit(a, b))
            self.done.emit(path, "")
        except updates.UpdateError as exc:
            self.done.emit("", str(exc))
        except Exception as exc:  # noqa: BLE001
            self.done.emit("", "The update failed: {}".format(exc))


def is_running(thread):
    """True if a QThread object is alive and running. A thread that deleted itself (deleteLater) raises RuntimeError
    when touched, which must read as "not running", never crash the app."""
    if thread is None:
        return False
    try:
        return bool(thread.isRunning())
    except RuntimeError:
        return False
