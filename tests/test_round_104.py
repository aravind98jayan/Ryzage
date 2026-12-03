"""Round 2.38.104: right-click scan and handing files to a running copy. Logic runs for real; Qt parts are source checks."""

import ast
import os
import shutil
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("RYZAGE_HOME", tempfile.mkdtemp(prefix="sg_test_"))

from ryzage_gui.core import ipc, shellmenu   # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def source(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


class FakeWinreg:
    """Just enough of winreg: a dict of keys."""
    HKEY_CURRENT_USER = "HKCU"
    KEY_WRITE = KEY_READ = 1
    REG_SZ = 1

    def __init__(self, fail=False):
        self.keys, self.fail = {}, fail

    def CreateKeyEx(self, root, path, res, access):
        if self.fail:
            raise PermissionError("denied")
        self.keys.setdefault(path, {})
        return path

    def SetValueEx(self, key, name, res, kind, value):
        self.keys[key][name] = value

    def CloseKey(self, key):
        pass

    def OpenKey(self, root, path, res, access):
        if path not in self.keys:
            raise FileNotFoundError(path)
        return path

    def QueryValueEx(self, key, name):
        return self.keys[key][name], 1

    def DeleteKey(self, root, path):
        if path not in self.keys:
            raise FileNotFoundError(path)
        if any(k.startswith(path + "\\") for k in self.keys):
            raise OSError("has subkeys")
        del self.keys[path]


class ShellMenuTests(unittest.TestCase):
    def test_command_quotes_every_part_and_ends_with_the_chosen_file(self):
        self.assertEqual(shellmenu.command_line([r"C:\Program Files\Ryzage\Ryzage.exe"]),
                         r'"C:\Program Files\Ryzage\Ryzage.exe" "%1"')
        self.assertEqual(shellmenu.command_line(["pythonw.exe", r"C:\a b\gui.py"]), r'"pythonw.exe" "C:\a b\gui.py" "%1"')

    def test_packaged_and_source_launch_commands(self):
        self.assertEqual(shellmenu.launch_command(frozen=True, executable="X.exe"), ["X.exe"])
        self.assertEqual(len(shellmenu.launch_command(frozen=False, executable="python", script="gui.py")), 2)

    def test_register_adds_files_and_folders_then_unregister_removes_them(self):
        reg = FakeWinreg()
        ok, _ = shellmenu.register(reg, command=["C:\\SG\\Ryzage.exe"])
        self.assertTrue(ok)
        for base in shellmenu.BASES:
            self.assertEqual(reg.keys[base][""], "Scan with Ryzage")
            self.assertEqual(reg.keys[base]["Icon"], "C:\\SG\\Ryzage.exe")
            self.assertTrue(reg.keys[base + "\\command"][""].endswith('"%1"'))
        self.assertTrue(shellmenu.is_registered(reg))
        ok, _ = shellmenu.unregister(reg)
        self.assertTrue(ok)
        self.assertEqual(reg.keys, {})
        self.assertFalse(shellmenu.is_registered(reg))

    def test_unregister_twice_is_fine(self):
        reg = FakeWinreg()
        self.assertTrue(shellmenu.unregister(reg)[0])

    def test_a_refused_write_is_a_readable_message_not_a_crash(self):
        ok, message = shellmenu.register(FakeWinreg(fail=True), command=["x.exe"])
        self.assertFalse(ok)
        self.assertIn("would not let", message)

    def test_other_systems_say_windows_only(self):
        with mock.patch.object(os, "name", "posix"):
            ok, message = shellmenu.register()
            self.assertFalse(ok)
            self.assertIn("Windows", message)
            self.assertFalse(shellmenu.is_registered())


class IpcTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.file = os.path.join(self.tmp, "a b.exe")
        open(self.file, "wb").write(b"MZ")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_round_trip(self):
        out = ipc.decode(ipc.encode([self.file, self.tmp], show=True))
        self.assertEqual(out["paths"], [self.file, self.tmp])
        self.assertTrue(out["show"])

    def test_junk_and_hostile_messages_give_an_empty_request(self):
        for raw in (b"", b"not json", b"[]", b'{"paths": "x"}', b'{"paths": [1, null, {}]}', b"\xff\xfe\x00", b'{"paths": ["relative.exe"]}',
                    b'{"paths": ["' + os.path.join(self.tmp, "missing.exe").replace("\\", "\\\\").encode() + b'"]}'):
            self.assertEqual(ipc.decode(raw)["paths"], [], raw)

    def test_show_must_be_exactly_true(self):
        self.assertFalse(ipc.decode(b'{"paths": [], "show": "yes"}')["show"])

    def test_the_number_of_paths_is_limited(self):
        files = []
        for i in range(ipc.MAX_PATHS + 20):
            f = os.path.join(self.tmp, "f%d.txt" % i)
            open(f, "w").close()
            files.append(f)
        self.assertEqual(len(ipc.decode(ipc.encode(files))["paths"]), ipc.MAX_PATHS)

    def test_command_line_paths_skip_options_and_missing_files(self):
        self.assertEqual(ipc.paths_from_argv(["--unknown-option", self.file, "nope.exe", self.file]), [self.file])

    def test_server_name_differs_per_data_folder_and_is_plain(self):
        a, b = ipc.server_name(self.tmp), ipc.server_name(self.tmp + "x")
        self.assertNotEqual(a, b)
        self.assertRegex(a, r"^ryzage-[0-9a-f]{16}$")


class QtSources(unittest.TestCase):
    def test_files_parse(self):
        for rel in ("ryzage_gui/app.py", "ryzage_gui/ui/main_window.py", "ryzage_gui/ui/pages.py"):
            ast.parse(source(rel))

    def test_app_forwards_files_to_the_running_copy_and_listens(self):
        a = source("ryzage_gui/app.py")
        for needle in ("_send_to_running", "_start_ipc_server", "UserAccessOption", "paths_from_argv", "external_request"):
            self.assertIn(needle, a, needle)

    def test_window_gathers_right_click_files_and_queues_while_scanning(self):
        w = source("ryzage_gui/ui/main_window.py")
        for needle in ("def external_request", "_external_timer", "def _run_external", "_queued_paths", "def _run_queued",
                       "shellmenu.register"):
            self.assertIn(needle, w, needle)
        for gone in ("_run_demo", "_remove_demo", "_demo_finished", "_demo_running", "import arrival, demo"):
            self.assertNotIn(gone, w, gone)

    def test_settings_page_has_the_menu_switch_and_no_demo_buttons(self):
        p = source("ryzage_gui/ui/pages.py")
        for needle in ("Scan with Ryzage", "context_menu_requested"):
            self.assertIn(needle, p, needle)
        for gone in ("Run the demo", "Remove demo files and results", "demo_requested", "demo_remove_requested"):
            self.assertNotIn(gone, p, gone)

    def test_the_demo_module_is_gone(self):
        self.assertFalse(os.path.exists(os.path.join(ROOT, "ryzage_gui", "core", "demo.py")))

    def test_installer_offers_the_menu_entry_and_removes_it(self):
        i = source("packaging/installer.iss")
        self.assertIn('Name: "contextmenu"', i)
        self.assertIn("uninsdeletekey", i)
        self.assertIn('"%1"', i)
        spec = source("packaging/ryzage.spec")
        self.assertIn("ryzage-logo.png", spec)
        self.assertIn("ryzage-logo.ico", spec)


if __name__ == "__main__":
    unittest.main()
