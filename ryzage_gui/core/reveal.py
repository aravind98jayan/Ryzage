"""Show a file in the system file manager, selecting it where the platform allows.

Qt-free so it can be tested: the process launcher is injectable. Windows Explorer's exit code is not
meaningful (it returns 1 on success), so success means "the process started", never its return value.
"""

import os
import subprocess
import sys


def plan(path, platform=None):
    """(argv, message) describing what would be run for `path`, or (None, reason) when nothing can be shown."""
    platform = platform or sys.platform
    if not path:
        return None, "This scan has no file path."
    full = os.path.abspath(path)
    folder = os.path.dirname(full)
    if os.path.isfile(full):
        if platform.startswith("win"):
            return ["explorer", "/select," + os.path.normpath(full)], "Showing the file in Explorer."
        if platform == "darwin":
            return ["open", "-R", full], "Showing the file in Finder."
        return ["xdg-open", folder], "Opened the folder."          # most Linux file managers cannot select a file
    if os.path.isdir(full):
        folder = full
    if os.path.isdir(folder):
        opener = ["explorer", os.path.normpath(folder)] if platform.startswith("win") else (
            ["open", folder] if platform == "darwin" else ["xdg-open", folder])
        return opener, "The file is no longer there (moved, deleted or quarantined); opened its folder instead."
    return None, "The file and its folder no longer exist (the drive may be disconnected)."


def reveal(path, launcher=None, platform=None):
    """Returns (ok, message). Never raises."""
    argv, message = plan(path, platform)
    if argv is None:
        return False, message
    try:
        (launcher or subprocess.Popen)(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL)
    except (OSError, ValueError) as exc:
        return False, "Could not open the file manager ({}).".format(exc)
    return True, message
