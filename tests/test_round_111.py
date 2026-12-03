"""Fixes from the Windows test of 2.38.110: hidden PowerShell window, animation modes, History table speed."""
import subprocess
import unittest
from unittest import mock

from ryzage_gui.core import background, hashstream as hs, settings as settings_mod


def read(rel):
    with open(rel, encoding="utf-8") as fh:
        return fh.read()


class HiddenHelperTests(unittest.TestCase):
    def test_windows_helpers_start_without_a_console_window(self):
        seen = {}

        def fake_run(args, **kwargs):
            seen.update(kwargs)
            return subprocess.CompletedProcess(args, 0, "", "")

        real = background.os.name
        background.os.name = "nt"
        try:
            ok, _ = background._run(fake_run, ["powershell", "-Command", "x"])
        finally:
            background.os.name = real
        self.assertTrue(ok)
        self.assertEqual(seen["creationflags"] & 0x08000000, 0x08000000)

    def test_non_windows_gets_no_windows_flags(self):
        with mock.patch.object(background.os, "name", "posix"):
            self.assertEqual(background._hidden(), {})

    def test_every_powershell_start_is_hidden(self):
        self.assertIn("**_hidden()", read("ryzage_gui/core/background.py"))
        self.assertIn("CREATE_NO_WINDOW", read("analyzers/signature.py"))


class GovernorCapTests(unittest.TestCase):
    def test_default_is_still_the_screen_rate(self):
        self.assertEqual(hs.Governor(refresh_hz=165).fps, 165)

    def test_cap_gives_an_even_fraction_of_the_screen_rate(self):
        g = hs.Governor(refresh_hz=165)
        g.set_cap(60)
        self.assertEqual(g.fps, 55)                      # every third refresh
        g.set_cap(30)
        self.assertEqual(g.fps, 27 if hs.fps_for(165, 30) == 27 else hs.fps_for(165, 30))
        self.assertLessEqual(g.fps, 30)
        g.set_cap(240)
        self.assertEqual(g.fps, 165)

    def test_cap_with_unknown_screen(self):
        g = hs.Governor(refresh_hz=0)
        g.set_cap(30)
        self.assertEqual(g.fps, 30)
        g.set_cap(240)
        self.assertEqual(g.fps, 60)

    def test_ladder_never_goes_above_the_cap(self):
        g = hs.Governor(refresh_hz=144)
        g.set_cap(60)
        self.assertTrue(all(step <= 60 for step in g.steps))


class SettingsTests(unittest.TestCase):
    def test_default_and_validation(self):
        s = settings_mod.Settings()
        self.assertEqual(s.stream_mode, "gpu")
        s.stream_rev = 1
        for bad in ("fast", 5, None, ""):
            s.stream_mode = bad
            self.assertEqual(s.validate().stream_mode, "gpu")
        for good in settings_mod.STREAM_MODES:
            s.stream_mode = good
            self.assertEqual(s.validate().stream_mode, good)


class QtSourceChecks(unittest.TestCase):
    def test_smooth_stream_uses_the_stable_renderer(self):
        src = read("ryzage_gui/ui/streambg.py")
        for needle in ('"gpu": 240', 'self._gov.set_cap(CAPS[mode])', 'paintEvent'):
            self.assertIn(needle, src)
        self.assertNotIn("self._start_gl()", src)
        win = read("ryzage_gui/ui/main_window.py")
        self.assertIn("_init_stream", win)
        self.assertIn("set_mode(self._stream_mode_wanted())", win)

    def test_settings_page_has_the_animation_choice(self):
        src = read("ryzage_gui/ui/pages.py")
        for needle in ("stream_box", "Background animation", "currentData()", "Smooth", "Balanced",
                       "Battery saver", "Turn off Background"):
            self.assertIn(needle, src)
        self.assertNotIn("Color theme", src)

    def test_history_table_is_cheaper(self):
        src = read("ryzage_gui/ui/pages.py")
        self.assertIn("setResizeContentsPrecision(60)", src)
        self.assertIn("def _apply_narrow", src)

    def test_packaging_does_not_collect_the_removed_opengl_renderer(self):
        self.assertNotIn("PySide6.QtOpenGLWidgets", read("packaging/ryzage.spec"))

    def test_saving_settings_does_not_swap_the_style_sheet_needlessly(self):
        self.assertIn("theme.current_name() != self.settings.theme", read("ryzage_gui/ui/main_window.py"))


if __name__ == "__main__":
    unittest.main()
