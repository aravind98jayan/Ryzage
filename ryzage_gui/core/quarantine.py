"""Quarantine vault: move a flagged file out of harm's way, with restore and delete.

The file is moved (not copied) into a private per-user folder under a neutral
name, made read-only, and recorded in the database. It is NOT encrypted: the
goal is to stop accidental execution, not to hide the file from a determined user.
"""

import datetime
import hashlib
import os
import shutil
import uuid

from ryzage_gui.core import paths


class QuarantineError(Exception):
    """A quarantine action could not be completed; the message is user-readable."""


def _sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


DEFAULT_RETENTION_DAYS = 5      # a file left in the vault this long is deleted for good
REMINDER_DAYS = 2               # the user is reminded when this many days (or fewer) are left

_PROTECTED_WINDOWS_ENV = ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")
_PROTECTED_POSIX = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/boot", "/etc", "/proc", "/sys", "/dev", "/snap")


def _inside(path, folder):
    try:
        path, folder = os.path.normcase(os.path.abspath(path)), os.path.normcase(os.path.abspath(folder))
        return path == folder or path.startswith(folder.rstrip("\\/") + os.sep)
    except (TypeError, ValueError):
        return False


def is_protected_location(path):
    """Operating-system and program folders. A false alarm there must never move a file the system needs, so
    real-time protection alerts for these files instead of holding them."""
    if os.name == "nt":
        roots = [os.environ.get(name) for name in _PROTECTED_WINDOWS_ENV]
    else:
        roots = list(_PROTECTED_POSIX)
    roots.append(paths.data_dir())          # the app's own folders (the vault is in here)
    return any(root and _inside(path, root) for root in roots)


def quarantine_file(store, report, held=False, source=None):
    """Quarantine the file a report describes. Returns the quarantine id. `held` marks a file that real-time
    protection moved on its own: it also stays visible under Needs attention until the user decides."""
    original = report.get("file", "")
    current = source or original            # `source`: the file is already waiting inside the app (hold-on-arrival)
    sha = (report.get("hashes") or {}).get("sha256")
    if not sha:
        raise QuarantineError("This scan has no file hash, so the file cannot be verified.")
    if not os.path.isfile(current):
        raise QuarantineError("The file no longer exists at its original location.")
    try:
        if _sha256_of(current) != sha:
            raise QuarantineError("The file changed since it was scanned. Scan it again before quarantining.")
        stored = os.path.join(paths.quarantine_dir(), "{}_{}.quar".format(sha[:16], uuid.uuid4().hex[:8]))
        shutil.move(current, stored)
    except QuarantineError:
        raise
    except OSError as exc:
        raise QuarantineError("Could not move the file (is it in use?): {}".format(exc))
    try:
        os.chmod(stored, 0o400)
    except OSError:
        pass
    risk = report["risk_assessment"]
    return store.add_quarantine(sha, os.path.basename(original), original, stored, risk["verdict"], int(risk["score"]),
                                held=held)


def _unique_target(target):
    if not os.path.exists(target):
        return target
    base, ext = os.path.splitext(target)
    for n in range(1, 1000):
        candidate = "{} (restored{}){}".format(base, "" if n == 1 else " {}".format(n), ext)
        if not os.path.exists(candidate):
            return candidate
    raise QuarantineError("Could not find a free file name to restore into.")


def restore(store, qid):
    """Move a quarantined file back. Never overwrites an existing file. Returns the final path."""
    row = store.get_quarantine(qid)
    if not row:
        raise QuarantineError("That quarantine record no longer exists.")
    stored = row["stored_path"]
    if not os.path.isfile(stored):
        raise QuarantineError("The quarantined file is missing from the vault.")
    folder = os.path.dirname(row["original_path"])
    if not os.path.isdir(folder):
        raise QuarantineError("The original folder no longer exists: {}".format(folder))
    target = _unique_target(row["original_path"])
    try:
        os.chmod(stored, 0o600)
        shutil.move(stored, target)
    except OSError as exc:
        raise QuarantineError("Could not restore the file: {}".format(exc))
    store.remove_quarantine(qid)
    store.mark_restored(row["sha256"])        # it stays under Needs attention until the user decides
    return target


def delete_permanently(store, qid):
    row = store.get_quarantine(qid)
    if not row:
        raise QuarantineError("That quarantine record no longer exists.")
    try:
        if os.path.isfile(row["stored_path"]):
            os.chmod(row["stored_path"], 0o600)
            os.remove(row["stored_path"])
    except OSError as exc:
        raise QuarantineError("Could not delete the file: {}".format(exc))
    store.remove_quarantine(qid)


# ---- time limit: the vault is not a permanent store ---------------------------------------------------------------

def _parse(iso):
    return datetime.datetime.fromisoformat(iso)


def days_left(row, retention_days=DEFAULT_RETENTION_DAYS, now=None):
    """Whole days (rounded up) before this vault entry is deleted, or None when deleting is switched off."""
    if not retention_days:
        return None
    now = now or datetime.datetime.now(datetime.timezone.utc)
    age = now - _parse(row["quarantined_at"])
    remaining = datetime.timedelta(days=retention_days) - age
    return max(0, -(-int(remaining.total_seconds()) // 86400))


def expiring_soon(store, retention_days=DEFAULT_RETENTION_DAYS, within=REMINDER_DAYS, now=None):
    """Vault entries with `within` days or fewer left (for the reminder)."""
    if not retention_days:
        return []
    return [r for r in store.quarantine_list() if days_left(r, retention_days, now) <= within]


def _default_send():
    from ryzage_gui.core import trash          # imported here: trash needs ctypes and the optional send2trash
    return trash._send2trash


def retire_expired(store, retention_days=DEFAULT_RETENTION_DAYS, now=None, send=None):
    """Move vault entries older than the retention period out of the vault. They go to the Recycle Bin / Trash (still
    named *.quar, so they cannot run by accident); if that is not possible they are deleted for good. Returns
    {"binned": [names], "deleted": [names]}. Never raises: an entry that cannot be handled now is tried again later."""
    result = {"binned": [], "deleted": []}
    if not retention_days:
        return result
    now = now or datetime.datetime.now(datetime.timezone.utc)
    send = send or _default_send()
    for row in store.quarantine_list():
        try:
            if now - _parse(row["quarantined_at"]) < datetime.timedelta(days=retention_days):
                continue
            stored = row["stored_path"]
            if send is not None and os.path.isfile(stored):
                try:
                    os.chmod(stored, 0o600)
                    send(stored)
                    store.remove_quarantine(row["id"])
                    result["binned"].append(row["filename"])
                    continue
                except Exception:  # noqa: BLE001 - no bin here (or it failed): fall back to deleting
                    pass
            delete_permanently(store, row["id"])
            result["deleted"].append(row["filename"])
        except (QuarantineError, ValueError, TypeError):
            continue
    return result


def purge_expired(store, retention_days=DEFAULT_RETENTION_DAYS, now=None, send=None):
    """Names of the entries retired by `retire_expired` (to the Recycle Bin or deleted)."""
    result = retire_expired(store, retention_days, now, send)
    return result["binned"] + result["deleted"]
