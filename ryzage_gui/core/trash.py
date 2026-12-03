"""Move a flagged file to the Recycle Bin (Windows) or Trash (Linux), after checking it is the file that was scanned.

Only the standard library plus the optional `send2trash` package. A location with no Recycle Bin (a network share,
a USB stick on Windows) is refused instead of deleting for good: the file then stays under Needs attention and the
user can quarantine it, which works everywhere.
"""

import ctypes
import hashlib
import os


try:                                    # optional dependency; the app still runs without it
    from send2trash import send2trash as _send2trash
except ImportError:                     # pragma: no cover - depends on the environment
    _send2trash = None

_DRIVE_REMOVABLE, _DRIVE_REMOTE = 2, 4


class TrashError(Exception):
    """The file could not be moved to the Recycle Bin; the message is user-readable."""


def bin_unavailable_reason(path):
    """Why this location has no Recycle Bin, or None when it can have one. Windows keeps a bin per local fixed disk;
    network shares and (by default) removable drives have none, and a delete there is permanent."""
    if os.name != "nt":
        return None                      # Linux: the Trash spec handles other mounts; a failure is reported by trash()
    path = os.path.abspath(path)
    if path.startswith("\\\\"):
        return "it is on a network location"
    try:
        kind = ctypes.windll.kernel32.GetDriveTypeW(os.path.splitdrive(path)[0] + "\\")
    except Exception:  # noqa: BLE001
        return None
    if kind == _DRIVE_REMOTE:
        return "it is on a network drive"
    if kind == _DRIVE_REMOVABLE:
        return "it is on a removable drive"
    return None


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def move_to_bin(store, report, send=None, unavailable=None):
    """Send the scanned file to the Recycle Bin and record it so it leaves Needs attention.
    `send` and `unavailable` exist so tests can run without a real bin."""
    send = send or _send2trash
    original = report.get("file", "")
    sha = (report.get("hashes") or {}).get("sha256")
    if not sha:
        raise TrashError("This scan has no file hash, so the file cannot be verified.")
    if send is None:
        raise TrashError("Recycle Bin support is not installed (pip install send2trash). Use Quarantine instead.")
    reason = (unavailable or bin_unavailable_reason)(original)
    if reason:
        raise TrashError("This file cannot go to the Recycle Bin because {}; Windows would delete it permanently. "
                         "Use Quarantine instead.".format(reason))
    if not os.path.isfile(original):
        raise TrashError("The file no longer exists at its original location.")
    try:
        if _sha256(original) != sha:
            raise TrashError("The file changed since it was scanned. Scan it again before deleting it.")
        send(original)
    except TrashError:
        raise
    except OSError as exc:
        raise TrashError("Could not delete the file (is it in use?): {}".format(exc))
    except Exception as exc:  # noqa: BLE001 - send2trash raises its own error types
        raise TrashError("Could not move the file to the Recycle Bin: {}".format(exc))
    store.mark_removed(sha, os.path.basename(original), "recycle bin")
