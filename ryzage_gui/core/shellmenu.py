"""Windows Explorer right-click entry: "Scan with Ryzage" for files and folders.

It is written under HKEY_CURRENT_USER (no administrator rights, only this user) and removed again by switching the option
off or uninstalling. Windows 11 shows it under "Show more options" (the classic right-click menu). Explorer starts the
program with the chosen file or folder as its argument; a copy that is already running receives it (see ipc.py).

The registry module is injectable so the logic is tested without Windows.
"""

import os
import sys

LABEL = "Scan with Ryzage"
BASES = (r"Software\Classes\*\shell\Ryzage", r"Software\Classes\Directory\shell\Ryzage")


def launch_command(frozen=None, executable=None, script=None):
    """The program and arguments that open Ryzage (the path is added by Explorer)."""
    frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    executable = executable or sys.executable
    if frozen:
        return [executable]
    if os.name == "nt":
        windowless = os.path.join(os.path.dirname(executable), "pythonw.exe")
        if os.path.isfile(windowless):
            executable = windowless
    script = script or os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "gui.py")
    return [executable, script]


def command_line(command):
    return " ".join('"{}"'.format(part) for part in command) + ' "%1"'


def entries(command, icon=None):
    """[(registry path, value name, value)] for both entries."""
    line = command_line(command)
    out = []
    for base in BASES:
        out.append((base, "", LABEL))
        if icon:
            out.append((base, "Icon", icon))
        out.append((base + r"\command", "", line))
    return out


def _module(winreg):
    if winreg is not None:
        return winreg
    if os.name != "nt":
        return None
    import winreg as real
    return real


def register(winreg=None, command=None):
    """Add the menu entries. Returns (ok, message); never raises."""
    reg = _module(winreg)
    if reg is None:
        return False, "The right-click menu is available on Windows only for now."
    command = command or launch_command()
    icon = command[0] if len(command) == 1 else None            # the packaged program carries the icon
    try:
        for path, name, value in entries(command, icon):
            key = reg.CreateKeyEx(reg.HKEY_CURRENT_USER, path, 0, reg.KEY_WRITE)
            try:
                reg.SetValueEx(key, name, 0, reg.REG_SZ, value)
            finally:
                reg.CloseKey(key)
    except OSError as exc:
        return False, "Windows would not let Ryzage add the menu entry: {}".format(exc)
    return True, "Added \u201c{}\u201d to the right-click menu (Windows 11: Show more options).".format(LABEL)


def unregister(winreg=None):
    reg = _module(winreg)
    if reg is None:
        return False, "The right-click menu is available on Windows only for now."
    try:
        for base in BASES:
            for path in (base + r"\command", base):
                try:
                    reg.DeleteKey(reg.HKEY_CURRENT_USER, path)
                except FileNotFoundError:
                    pass
    except OSError as exc:
        return False, "Could not remove the menu entry: {}".format(exc)
    return True, "Removed \u201c{}\u201d from the right-click menu.".format(LABEL)


def is_registered(winreg=None):
    reg = _module(winreg)
    if reg is None:
        return False
    try:
        key = reg.OpenKey(reg.HKEY_CURRENT_USER, BASES[0] + r"\command", 0, reg.KEY_READ)
    except OSError:
        return False
    try:
        value, _ = reg.QueryValueEx(key, "")
    except OSError:
        return False
    finally:
        reg.CloseKey(key)
    return "%1" in str(value)
