"""Round 2.38.84: changes made from the 2.38.73 Windows report and recordings.
Qt cannot run in CI, so the Qt files are checked from their source; the pure parts are tested for real."""

import ast
import glob
import os
import re
import unittest

from ryzage_gui.core import hashstream as hs, settings as settings_mod

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def source(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


class SettingsRatio(unittest.TestCase):
    def test_default_middle_panel_is_640_px(self):
        self.assertEqual(settings_mod.Settings().middle_width, 640)

    def test_bad_values_fall_back(self):
        for bad in (0, 2, "x", None, True, float("nan"), -1, 99999):
            s = settings_mod.Settings()
            s.middle_width = bad
            s.validate()
            self.assertIn(s.middle_width, (640, 340, 1600), msg=repr(bad))
            self.assertTrue(340 <= s.middle_width <= 1600)

    def test_a_dragged_width_is_kept_and_old_pixel_sizes_are_not_used(self):
        s = settings_mod.Settings()
        s.middle_width = 700
        s.validate()
        self.assertEqual(s.middle_width, 700)
        win = source("ryzage_gui/ui/main_window.py")
        self.assertNotIn("setSizes(settings.splitter_sizes)", win)
        self.assertIn("_apply_split_ratio", win)


class QtSources(unittest.TestCase):
    def test_all_changed_qt_files_parse(self):
        for rel in ("ui/streambg.py", "ui/overlay.py", "ui/main_window.py", "ui/widgets.py", "ui/pages.py",
                    "ui/detail.py", "ui/onboarding.py", "ui/workers.py", "ui/dashboard.py", "ui/theme.py",
                    "ui/intro.py", "ui/wave.py", "ui/indicators.py"):
            ast.parse(source("ryzage_gui/" + rel))

    def test_info_button_uses_the_in_window_popup(self):
        win = source("ryzage_gui/ui/main_window.py")
        body = win[win.index("def _show_view_info"):]
        body = body[:body.index("\n    def ", 10)] if "\n    def " in body[10:] else body
        self.assertIn("self.overlay.show_message", body)
        self.assertNotIn("QMessageBox", body)
        self.assertIn("MessageOverlay(root)", win)

    def test_overlay_is_a_child_of_the_window_and_styled(self):
        src = source("ryzage_gui/ui/overlay.py")
        self.assertIn("super().__init__(host)", src)
        self.assertIn("PlainText", src)                       # file names inside a message are never rendered as HTML
        from ryzage_gui.ui import theme
        for name in theme.PALETTES:
            sheet = theme.stylesheet(name)
            self.assertIn("QWidget#overlay", sheet)
            self.assertIn("QFrame#popup", sheet)
            self.assertNotIn("@", sheet)

    def test_stream_frame_loop_has_no_region_arithmetic(self):
        src = source("ryzage_gui/ui/streambg.py")
        advance = src[src.index("def _advance"):src.index("def _is_cover")]
        self.assertNotIn("QRegion", advance)
        self.assertNotIn(".united(", advance)
        self.assertIn("hs.clip_spans", advance)

    def test_stream_is_never_stopped_by_the_governor(self):
        src = source("ryzage_gui/ui/streambg.py")
        self.assertNotIn("_stopped", src)
        self.assertNotIn('"stopped"', src)

    def test_stream_waits_while_scrolling_and_during_a_theme_switch(self):
        win = source("ryzage_gui/ui/main_window.py")
        self.assertIn("valueChanged.connect(lambda _=0: self.stream.soften", win)
        theme_body = win[win.index("def apply_theme"):win.index("def _toggle_theme")]
        self.assertIn("motion.set_enabled(False)", theme_body)
        self.assertIn("motion.set_enabled(animations_enabled)", theme_body)
        self.assertLess(theme_body.index("finally"), theme_body.index("motion.set_enabled(animations_enabled)"))

    def test_late_scan_results_after_close_are_ignored(self):
        win = source("ryzage_gui/ui/main_window.py")
        for name in ("_on_result", "_on_batch_done", "_on_watch_report"):
            body = win[win.index("def " + name):]
            self.assertIn("if self._closing:", body[:300], name)
        close = win[win.index("def closeEvent"):]
        self.assertLess(close.index("self._closing = True"), close.index("self.store.close()"))

    def test_finished_wizard_dialog_is_released(self):
        win = source("ryzage_gui/ui/main_window.py")
        body = win[win.index("def run_setup"):win.index("def _refresh_profile")]
        self.assertEqual(body.count("dialog.deleteLater()"), 2)

    def test_tab_names_keep_their_ampersand(self):
        w = source("ryzage_gui/ui/widgets.py")
        self.assertIn('.replace("&", "&&")', w)
        self.assertEqual(w.count("TabButton(self._label(name))"), 2)
        self.assertIn('QPushButton("Export ATT&&CK Navigator layer")', source("ryzage_gui/ui/detail.py"))

    def test_vault_tabs_wrap(self):
        pages = source("ryzage_gui/ui/pages.py")
        self.assertIn("self.tabs = WrapTabs()", pages)
        self.assertNotIn("self.tabs = QTabWidget()", pages)

    def test_every_table_and_list_refuses_a_sideways_scrollbar(self):
        """Each QTableWidget / QListWidget is built in a function that switches the sideways scroll bar off (directly or
        through the _fit_table / _table helpers)."""
        for f in glob.glob(os.path.join(ROOT, "ryzage_gui", "ui", "*.py")):
            tree = ast.parse(open(f, encoding="utf-8").read())
            for fn in ast.walk(tree):
                if not isinstance(fn, ast.FunctionDef):
                    continue
                text = ast.get_source_segment(open(f, encoding="utf-8").read(), fn) or ""
                makes = len(re.findall(r"\b(QTableWidget|QListWidget)\(", text))
                if makes:
                    ok = ("ScrollBarAlwaysOff" in text or "_fit_table(" in text or "self._table(" in text
                          or "ResultsTable" in fn.name)
                    self.assertTrue(ok, "{}:{} builds a table/list without switching the sideways scroll bar off".format(os.path.basename(f), fn.name))


class HonestStream(unittest.TestCase):
    def test_the_stream_is_thin_vertical_single_characters_rising(self):
        self.assertEqual(set("".join(t for c in hs.plan(800, 600) for t in c.texts)) - set(hs.HEX), set())
        col = hs.plan(300, 600)[0]
        col.phase = 0
        self.assertLess(hs.y_at(col, 0.1, 600), hs.y_at(col, 0.0, 600))      # later is higher up the window

    def test_brightest_character_is_the_leading_one_at_the_top(self):
        src = source("ryzage_gui/ui/streambg.py")
        render = src[src.index("def _render"):src.index("def _rebuild_one")]
        self.assertIn("head if i == 0 else base", render)


if __name__ == "__main__":
    unittest.main()
