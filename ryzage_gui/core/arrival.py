"""Hold on arrival: a new runnable file is moved out of its folder the moment it has finished arriving, scanned while it
waits inside the app, and then put back (clean) or kept in the vault (anything else) for the user to decide.

A static scanner cannot stop a file being opened during the second or two a scan takes, but a file that is not in its
folder cannot be double-clicked. Nothing is ever deleted here: every file is either put back, vaulted, or (if the app is
closed in the middle) put back the next time the app starts. The move is a rename inside the same drive when it can be.
"""

import os
import shutil
import threading
import time
import uuid

from ryzage_gui.core import paths, quarantine

# Runnable or launchable types: programs, installers, scripts, shortcuts, archives and Office files that can carry macros.
RUNNABLE_EXTENSIONS = frozenset((
    ".exe", ".msi", ".msix", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".hta", ".lnk", ".jar", ".cpl", ".reg", ".appx", ".zip", ".rar", ".7z", ".iso", ".docm", ".xlsm", ".pptm", ".dotm", ".xlam"))
BURST_LIMIT = 25            # more new runnable files than this in BURST_WINDOW seconds is an unpacked program or a build: not held
BURST_WINDOW = 10.0
CLEAN_VERDICTS = ("LOW",)   # plus anything that starts with "NO INDICATORS"
SHUTTING_DOWN = threading.Event()   # set when the app is closing: nothing new is taken
ADS = ":Zone.Identifier"    # the "downloaded from the internet" mark (Windows)


def is_runnable(path):
    return os.path.splitext(str(path))[1].lower() in RUNNABLE_EXTENSIONS


def is_clean(verdict):
    verdict = str(verdict or "")
    return verdict in CLEAN_VERDICTS or verdict.startswith("NO INDICATORS")


def _read_mark(path):
    if os.name != "nt":
        return None
    try:
        with open(path + ADS, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def _write_mark(path, data):
    if data and os.name == "nt":
        try:
            with open(path + ADS, "wb") as fh:
                fh.write(data)
        except OSError:
            pass


def _move(src, dst):
    mark = _read_mark(src)
    shutil.move(src, dst)
    if mark is not None:
        _write_mark(dst, mark)       # a move to another drive is a copy, which loses the mark; a rename keeps it (rewriting is harmless)


class ArrivalGuard:
    """One per watched location that has "Hold new files" switched on."""

    def __init__(self, store, no_hold=None, clock=time.monotonic):
        self.store = store
        self._no_hold = no_hold or (lambda: ())
        self._clock = clock
        self._times = []
        self._lock = threading.Lock()
        self.burst_seen = False

    def wants(self, path):
        if not is_runnable(path) or not os.path.isfile(path) or quarantine.is_protected_location(path):
            return False
        now = self._clock()
        with self._lock:
            self._times = [t for t in self._times if now - t <= BURST_WINDOW]
            if len(self._times) >= BURST_LIMIT:
                self.burst_seen = True
                return False
            self._times.append(now)
        return True

    def take(self, path):
        """Move the file into the app's waiting folder. Returns a handle, or None (the file is then scanned where it is)."""
        if SHUTTING_DOWN.is_set() or not self.wants(path):
            return None
        folder = os.path.join(paths.arrival_dir(), uuid.uuid4().hex[:12])
        stored = os.path.join(folder, os.path.basename(path))
        arrival_id = None
        try:
            os.makedirs(folder)
            arrival_id = self.store.add_arrival(path, stored)         # written first: if the app dies now, start-up puts it back
            _move(path, stored)
        except OSError:
            self._forget(arrival_id, folder)
            return None
        return {"id": arrival_id, "original": path, "stored": stored, "folder": folder}

    def _forget(self, arrival_id, folder):
        if arrival_id is not None:
            try:
                self.store.remove_arrival(arrival_id)
            except Exception:  # noqa: BLE001
                pass
        try:
            os.rmdir(folder)
        except OSError:
            pass

    def put_back(self, taken):
        """Return the file to its folder (never over an existing file). Returns the final path, or None if it could not."""
        try:
            target = quarantine._unique_target(taken["original"])
            os.makedirs(os.path.dirname(taken["original"]), exist_ok=True)
            _move(taken["stored"], target)
        except (OSError, quarantine.QuarantineError):
            return None
        self._forget(taken["id"], taken["folder"])
        return target

    def finish(self, taken, report):
        """Decide what happens to a scanned file. Never raises. Returns {"status": "restored"|"held"|"failed", ...}."""
        report["file"] = taken["original"]                      # the scan ran on the waiting copy; the report names the real place
        risk = report.get("risk_assessment") or {}
        sha = (report.get("hashes") or {}).get("sha256")
        trusted = bool(sha) and (self.store.is_trusted(sha) or self.store.is_restored(sha) or sha in set(self._no_hold()))
        if trusted or is_clean(risk.get("verdict")):
            target = self.put_back(taken)
            if target:
                return {"status": "restored", "path": target, "verdict": risk.get("verdict"), "message": "put back"}
        try:                                                    # flagged (or it could not be put back): keep it safe in the vault
            qid = quarantine.quarantine_file(self.store, report, held=True, source=taken["stored"])
        except Exception as exc:  # noqa: BLE001
            return {"status": "failed", "message": "kept safely inside Ryzage until the next start: {}".format(exc)}
        self._forget(taken["id"], taken["folder"])
        return {"status": "held", "qid": qid, "verdict": risk.get("verdict"), "message": "moved to the vault"}

    def abort(self, taken):
        """The scan could not run: put the file back."""
        return self.put_back(taken)


def recover(store):
    """At start-up: put back every file that was waiting when the app closed. Returns (put_back, failed)."""
    done = failed = 0
    guard = ArrivalGuard(store)
    for row in store.arrivals_list():
        taken = {"id": row["id"], "original": row["original_path"], "stored": row["stored_path"],
                 "folder": os.path.dirname(row["stored_path"])}
        if not os.path.isfile(taken["stored"]):
            store.remove_arrival(row["id"])           # nothing left to put back (the move never happened)
            continue
        if guard.put_back(taken):
            done += 1
        else:
            failed += 1
    return done, failed


def shutdown(store):
    """The app is closing: stop taking files and put back every file still waiting, so nothing is left behind."""
    SHUTTING_DOWN.set()
    return recover(store)
