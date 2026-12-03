"""Per-user config and data locations for Windows and Linux.

Set RYZAGE_HOME to redirect everything (used by tests and portable installs).
"""

import os

APP_NAME = "Ryzage"


def _ensure(path):
    os.makedirs(path, exist_ok=True)
    return path


def _override():
    return os.environ.get("RYZAGE_HOME") or None


def config_dir():
    root = _override()
    if root:
        return _ensure(os.path.join(root, "config"))
    home = os.path.expanduser("~")
    if os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    return _ensure(os.path.join(base, APP_NAME))


def data_dir():
    root = _override()
    if root:
        return _ensure(os.path.join(root, "data"))
    home = os.path.expanduser("~")
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local", "share")
    return _ensure(os.path.join(base, APP_NAME))


def settings_file():
    return os.path.join(config_dir(), "settings.json")


def history_db():
    return os.path.join(data_dir(), "history.sqlite3")


def arrival_dir():
    """Where a new file waits while it is being scanned (hold-on-arrival). Files in here are always put back or vaulted."""
    return _ensure(os.path.join(data_dir(), "arrival"))


def quarantine_dir():
    path = os.path.join(data_dir(), "quarantine")
    created = not os.path.isdir(path)
    _ensure(path)
    if created and os.name != "nt":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    return path
