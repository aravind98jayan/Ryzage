"""Clean the quarantine vault on time even when the app is closed.

A closed app cannot run code, so the operating system's scheduler starts a small headless command once a day
(`gui.py --vault-cleanup`, no window). On Windows that is a Task Scheduler task for the current user, set to run
as soon as possible if the computer was off at the scheduled time; on Linux it is a systemd user timer with
Persistent=true. No administrator rights are needed on either. It can be switched off in Settings, which removes it.

The functions that build commands are plain and unit-tested; the calls that really talk to the OS take an injectable
`run`, so a failure is reported as a message and never raises.
"""

import os
import subprocess
import sys

TASK_NAME = "Ryzage vault cleanup"
UNIT = "ryzage-vault"
RUN_AT = "12:00"


def cleanup_command(frozen=None, executable=None, script=None):
    """The command that runs the headless clean-up, as a list. A packaged app runs itself with a flag; from source
    it runs gui.py with pythonw.exe (no console window) on Windows."""
    frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    executable = executable or sys.executable
    if frozen:
        return [executable, "--vault-cleanup"]
    if os.name == "nt":
        windowless = os.path.join(os.path.dirname(executable), "pythonw.exe")
        if os.path.isfile(windowless):
            executable = windowless
    script = script or os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "gui.py")
    return [executable, script, "--vault-cleanup"]


def _ps_quote(text):
    return "'" + str(text).replace("'", "''") + "'"


def windows_register_script(command, task=TASK_NAME, at=RUN_AT):
    """PowerShell that creates (or replaces) the daily task for the current user."""
    exe, args = command[0], " ".join('"{}"'.format(a) if " " in a else a for a in command[1:])
    return ("Register-ScheduledTask -TaskName {task} -Force "
            "-Action (New-ScheduledTaskAction -Execute {exe} -Argument {args}) "
            "-Trigger (New-ScheduledTaskTrigger -Daily -At {at}) "
            "-Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries "
            "-DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)) | Out-Null").format(
        task=_ps_quote(task), exe=_ps_quote(exe), args=_ps_quote(args), at=_ps_quote(at))


def windows_unregister_script(task=TASK_NAME):
    return "Unregister-ScheduledTask -TaskName {} -Confirm:$false -ErrorAction Stop".format(_ps_quote(task))


def windows_exists_script(task=TASK_NAME):
    return "Get-ScheduledTask -TaskName {} -ErrorAction Stop | Out-Null".format(_ps_quote(task))


def _ps(script):
    return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]


def systemd_units(command):
    quoted = " ".join('"{}"'.format(a) if " " in a else a for a in command)
    service = "[Unit]\nDescription=Ryzage quarantine vault clean-up\n\n[Service]\nType=oneshot\nExecStart={}\n".format(quoted)
    timer = ("[Unit]\nDescription=Daily Ryzage quarantine vault clean-up\n\n[Timer]\nOnCalendar=daily\n"
             "Persistent=true\n\n[Install]\nWantedBy=timers.target\n")
    return service, timer


def _unit_dir(home=None):
    return os.path.join(home or os.path.expanduser("~"), ".config", "systemd", "user")


def _hidden():
    """Keyword arguments that keep a console window from flashing up when a helper program is started (the app itself
    has no console, so Windows would otherwise open a new one for PowerShell)."""
    if os.name != "nt":
        return {}
    kwargs = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    try:
        info = subprocess.STARTUPINFO()
        info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        info.wShowWindow = 0                                  # SW_HIDE
        kwargs["startupinfo"] = info
    except AttributeError:
        pass
    return kwargs


def _run(run, args):
    try:
        done = run(args, capture_output=True, text=True, timeout=60, **_hidden())
        return done.returncode == 0, (done.stderr or done.stdout or "").strip()
    except Exception as exc:  # noqa: BLE001 - the OS tool may be missing, blocked or slow
        return False, str(exc)


def enable(command=None, run=subprocess.run, system=None, home=None):
    """Create the scheduled job. Returns (ok, message)."""
    system, command = system or os.name, command or cleanup_command()
    if system == "nt":
        ok, err = _run(run, _ps(windows_register_script(command)))
        return ok, "Daily vault clean-up scheduled." if ok else "Could not schedule the vault clean-up: {}".format(err or "unknown error")
    if system == "posix":
        try:
            folder = _unit_dir(home)
            os.makedirs(folder, exist_ok=True)
            service, timer = systemd_units(command)
            with open(os.path.join(folder, UNIT + ".service"), "w", encoding="utf-8") as fh:
                fh.write(service)
            with open(os.path.join(folder, UNIT + ".timer"), "w", encoding="utf-8") as fh:
                fh.write(timer)
        except OSError as exc:
            return False, "Could not write the systemd timer: {}".format(exc)
        _run(run, ["systemctl", "--user", "daemon-reload"])
        ok, err = _run(run, ["systemctl", "--user", "enable", "--now", UNIT + ".timer"])
        return ok, "Daily vault clean-up scheduled." if ok else "Could not start the systemd timer: {}".format(err or "unknown error")
    return False, "Background clean-up is not supported on this system."


def disable(run=subprocess.run, system=None, home=None):
    system = system or os.name
    if system == "nt":
        ok, err = _run(run, _ps(windows_unregister_script()))
        return ok, "Background vault clean-up removed." if ok else "Nothing to remove ({}).".format(err or "no such task")
    if system == "posix":
        _run(run, ["systemctl", "--user", "disable", "--now", UNIT + ".timer"])
        for ext in (".service", ".timer"):
            try:
                os.remove(os.path.join(_unit_dir(home), UNIT + ext))
            except OSError:
                pass
        return True, "Background vault clean-up removed."
    return False, "Background clean-up is not supported on this system."


def is_enabled(run=subprocess.run, system=None, home=None):
    system = system or os.name
    if system == "nt":
        return _run(run, _ps(windows_exists_script()))[0]
    if system == "posix":
        return os.path.isfile(os.path.join(_unit_dir(home), UNIT + ".timer"))
    return False


def sync(enabled, run=subprocess.run, system=None, home=None):
    """Make the OS match the setting: schedule the clean-up when it is on and missing, remove it when it is off and
    present. Returns (ok, message). Never raises."""
    present = is_enabled(run, system, home)
    if enabled:
        return (True, "Daily vault clean-up is already scheduled.") if present else enable(run=run, system=system, home=home)
    return disable(run=run, system=system, home=home) if present else (True, "Background vault clean-up is off.")
