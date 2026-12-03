"""Hand files to a Ryzage that is already running (right-click scan, a second start with a file).

Only the current user can talk to the local socket. Messages are one line of JSON: {"paths": [...], "show": true}.
Anything that does not decode is ignored, and every path is checked again by the receiver before a scan starts.
"""

import hashlib
import json
import os

MAX_PATHS = 200
MAX_PATH_LENGTH = 1000
MAX_MESSAGE_BYTES = 1_000_000


def server_name(data_dir):
    """One name per user and data folder, so two profiles (or tests) never talk to each other."""
    digest = hashlib.sha256(os.path.normcase(os.path.abspath(data_dir)).encode("utf-8", "replace")).hexdigest()[:16]
    return "ryzage-" + digest


def paths_from_argv(argv, cwd=None):
    """Existing files and folders named on the command line (options that start with '-' are skipped)."""
    found = []
    for arg in argv:
        if not isinstance(arg, str) or arg.startswith("-") or not arg.strip() or len(arg) > MAX_PATH_LENGTH:
            continue
        path = os.path.abspath(os.path.join(cwd, arg) if cwd else arg)
        if os.path.exists(path) and path not in found:
            found.append(path)
        if len(found) >= MAX_PATHS:
            break
    return found


def encode(paths, show=True):
    return (json.dumps({"paths": list(paths)[:MAX_PATHS], "show": bool(show)}) + "\n").encode("utf-8")


def decode(raw):
    """Returns {"paths": [existing paths], "show": bool}; unreadable data gives an empty request."""
    empty = {"paths": [], "show": False}
    try:
        data = json.loads(bytes(raw)[:MAX_MESSAGE_BYTES].decode("utf-8", "replace").strip().splitlines()[0])
    except (ValueError, IndexError, TypeError):
        return empty
    if not isinstance(data, dict):
        return empty
    paths = []
    for item in data.get("paths") if isinstance(data.get("paths"), list) else []:
        if isinstance(item, str) and 0 < len(item) <= MAX_PATH_LENGTH and os.path.isabs(item) and os.path.exists(item) and item not in paths:
            paths.append(item)
        if len(paths) >= MAX_PATHS:
            break
    return {"paths": paths, "show": data.get("show") is True}
