"""Scheduling the vault clean-up with the operating system, without touching the real OS."""

import os
import tempfile
import unittest

from ryzage_gui.core import background


class FakeRun:
    def __init__(self, code=0, err=""):
        self.calls, self.code, self.err = [], code, err

    def __call__(self, args, **kw):
        self.calls.append(list(args))

        class Done:
            returncode, stdout = self.code, ""
            stderr = self.err
        return Done()


class Commands(unittest.TestCase):
    def test_packaged_app_runs_itself_with_a_flag(self):
        self.assertEqual(background.cleanup_command(frozen=True, executable="C:\\App\\Ryzage.exe"),
                         ["C:\\App\\Ryzage.exe", "--vault-cleanup"])

    def test_from_source_runs_gui_py(self):
        cmd = background.cleanup_command(frozen=False, executable="/usr/bin/python3", script="/x/gui.py")
        self.assertEqual(cmd[-2:], ["/x/gui.py", "--vault-cleanup"])

    def test_windows_script_is_a_daily_task_that_catches_up_after_the_pc_was_off(self):
        script = background.windows_register_script(["C:\\Program Files\\SG\\sg.exe", "--vault-cleanup"])
        self.assertIn("-Daily", script)
        self.assertIn("-StartWhenAvailable", script)                 # runs as soon as possible if the PC was off at 12:00
        self.assertIn("'C:\\Program Files\\SG\\sg.exe'", script)       # paths with spaces are quoted
        self.assertNotIn("RunLevel Highest", script)                  # no administrator rights

    def test_quotes_in_paths_cannot_break_the_script(self):
        script = background.windows_register_script(["C:\\o'brien\\sg.exe", "--vault-cleanup"])
        self.assertIn("o''brien", script)

    def test_systemd_units(self):
        service, timer = background.systemd_units(["/opt/sg dir/sg", "--vault-cleanup"])
        self.assertIn('ExecStart="/opt/sg dir/sg" --vault-cleanup', service)
        self.assertIn("Persistent=true", timer)


class Linux(unittest.TestCase):
    def test_enable_writes_units_and_starts_the_timer(self):
        with tempfile.TemporaryDirectory() as home:
            run = FakeRun()
            ok, msg = background.enable(command=["/x/sg", "--vault-cleanup"], run=run, system="posix", home=home)
            self.assertTrue(ok, msg)
            self.assertTrue(os.path.isfile(os.path.join(home, ".config", "systemd", "user", "ryzage-vault.timer")))
            self.assertIn(["systemctl", "--user", "enable", "--now", "ryzage-vault.timer"], run.calls)
            self.assertTrue(background.is_enabled(run=run, system="posix", home=home))
            ok, _ = background.disable(run=run, system="posix", home=home)
            self.assertTrue(ok)
            self.assertFalse(background.is_enabled(run=run, system="posix", home=home))

    def test_sync_is_idempotent(self):
        with tempfile.TemporaryDirectory() as home:
            run = FakeRun()
            background.sync(True, run=run, system="posix", home=home)
            n = len(run.calls)
            ok, msg = background.sync(True, run=run, system="posix", home=home)
            self.assertTrue(ok)
            self.assertIn("already", msg)
            self.assertEqual(len(run.calls), n, "a second sync must not touch the OS again")
            self.assertTrue(background.sync(False, run=run, system="posix", home=home)[0])
            self.assertTrue(background.sync(False, run=run, system="posix", home=home)[0])


class Failures(unittest.TestCase):
    def test_windows_failure_is_a_message_not_an_exception(self):
        ok, msg = background.enable(command=["x.exe"], run=FakeRun(1, "Access denied"), system="nt")
        self.assertFalse(ok)
        self.assertIn("Access denied", msg)

    def test_missing_powershell_is_a_message(self):
        def boom(*a, **k):
            raise FileNotFoundError("powershell")
        ok, msg = background.enable(command=["x.exe"], run=boom, system="nt")
        self.assertFalse(ok)
        self.assertIn("powershell", msg)

    def test_unsupported_system(self):
        self.assertFalse(background.enable(command=["x"], run=FakeRun(), system="java")[0])


if __name__ == "__main__":
    unittest.main()
