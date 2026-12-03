import ast, os, sys, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from ryzage_gui.core import hashstream as hs


class Layout(unittest.TestCase):
    def test_columns_cover_the_width_and_are_repeatable(self):
        a, b = hs.plan(1380, 860), hs.plan(1380, 860)
        self.assertGreaterEqual(len(a), 1380 // hs.COL_WIDTH)
        self.assertEqual([c.x for c in a], [c.x for c in b])
        self.assertEqual(a[3].texts, b[3].texts)
        for c in a:
            self.assertTrue(hs.MIN_SPEED <= c.speed <= hs.MAX_SPEED)
            self.assertTrue(hs.MIN_ROWS <= c.rows <= hs.MAX_ROWS)
            self.assertEqual(len(c.texts), c.rows)

    def test_every_row_is_one_hex_character(self):
        """The owner's design: a thin vertical line of single characters, not 4-character words."""
        for c in hs.plan(1380, 860):
            self.assertTrue(all(len(t) == 1 and t in hs.HEX for t in c.texts))
        self.assertEqual(len(hs.hex_rows(__import__("random").Random(1), 5)), 5)

    def test_a_column_is_one_character_wide(self):
        self.assertLessEqual(hs.COL_WIDTH, 30)
        self.assertGreaterEqual(hs.COL_WIDTH, 14)

    def test_zero_size_does_not_crash(self):
        self.assertEqual(hs.plan(0, 0)[0].x, 7)
        hs.y_at(hs.plan(0, 0)[0], 5, 0)

    def test_columns_rise_from_the_bottom_and_wrap_off_the_top(self):
        col = hs.plan(300, 600)[0]
        h = 600
        for t in (0, 1, 7.5, 1000):
            y = hs.y_at(col, t, h)
            self.assertTrue(-col.strip_height < y <= h)
        # later in time means higher up (a smaller y), by speed x time
        d = (hs.y_at(col, 0.0, h) - hs.y_at(col, 0.5, h)) % (h + col.strip_height)
        self.assertAlmostEqual(d, col.speed * 0.5, places=4)

    def test_a_strip_enters_below_the_window(self):
        col = hs.plan(300, 600)[0]
        h = 600
        col.phase = 0
        self.assertEqual(hs.y_at(col, 0.0, h), h)          # just out of sight at the bottom
        self.assertLess(hs.y_at(col, 1.0, h), h)


class RefreshAlignment(unittest.TestCase):
    def test_the_stream_runs_at_the_screens_refresh_rate(self):
        for hz in (60, 75, 120, 144, 165, 240):
            self.assertEqual(hs.Governor(refresh_hz=hz).fps, hz)

    def test_above_the_idle_cap_uses_a_whole_fraction(self):
        self.assertEqual(hs.fps_for(360, 240), 180)

    def test_unknown_refresh_rate_uses_the_cap(self):
        self.assertEqual(hs.fps_for(0, 48), 48)
        self.assertEqual(hs.fps_for(None, 48), 48)
        self.assertEqual(hs.fps_for("x", 48), 48)
        self.assertEqual(hs.Governor().fps, 60)
        self.assertEqual(hs.Governor(refresh_hz=0).fps, 60)


class StreamWidgetLifecycle(unittest.TestCase):
    def test_smooth_mode_keeps_the_stable_renderer(self):
        from unittest import mock
        from PySide6.QtWidgets import QApplication
        from ryzage_gui.ui import streambg

        app = QApplication.instance() or QApplication([])
        root = streambg.StreamRoot()
        root.resize(100, 100)
        root.show()
        with mock.patch.object(root, "update") as update:
            root.set_mode("off")
            root.set_mode("gpu")
            self.assertEqual(root.mode, "gpu")
            self.assertEqual(root._gov.idle_cap, 240)
            self.assertTrue(root._timer.isActive())
            update.assert_called()
            root.set_mode("off")
            self.assertFalse(root._timer.isActive())
        root.deleteLater()
        app.processEvents()

    def test_a_screen_change_rebuilds_the_ladder(self):
        g = hs.Governor(refresh_hz=60)
        self.assertEqual(g.steps, (60, 48, 40, 30, 20, 12))
        g.set_refresh(165)
        self.assertEqual(g.steps, (165, 120, 90, 60, 48, 40, 30, 20, 12))


class GovernorTests(unittest.TestCase):
    def feed(self, g, ms, n):
        return [g.record(ms) for _ in range(n)]

    def test_fast_painting_changes_nothing(self):
        g = hs.Governor(refresh_hz=165)
        self.assertEqual(set(self.feed(g, 1.0, 200)), {None})
        self.assertEqual(g.fps, 165)

    def test_a_paint_longer_than_the_frame_steps_down(self):
        g = hs.Governor(refresh_hz=165)                  # one frame is 6 ms: a 5.5 ms paint cannot keep up
        self.assertEqual(self.feed(g, 5.5, 30)[-1], "slower")
        self.assertEqual(g.fps, 120)

    def test_slow_painting_steps_down_and_stays_on_at_the_floor(self):
        g = hs.Governor(refresh_hz=60)
        for expected in (48, 40, 30, 20, 12):
            self.assertEqual(self.feed(g, 40.0, 30)[-1], "slower")
            self.assertEqual(g.fps, expected)
        # the stream is always on: at the floor it just stays there
        self.assertEqual(set(self.feed(g, 40.0, 300)), {None})
        self.assertFalse(g.stopped)
        self.assertEqual(g.fps, 12)

    def test_a_laggy_window_slows_the_stream_and_a_calm_one_restores_it(self):
        g = hs.Governor(refresh_hz=144)
        self.assertEqual([g.record_lag(120.0) for _ in range(30)][-1], "slower")
        self.assertEqual(g.fps, 120)
        out = []
        for _ in range(g.CALM_WINDOWS * 30):
            out.append(g.record_lag(2.0))
        self.assertEqual(out[-1], "faster")
        self.assertEqual(g.fps, 144)
        self.assertFalse(g.stopped)

    def test_lag_never_switches_the_effect_off(self):
        g = hs.Governor()
        for _ in range(30 * 10):
            g.record_lag(500.0)
        self.assertFalse(g.stopped)
        self.assertEqual(g.fps, 12)

    def test_busy_scan_keeps_display_rate_when_hardware_allows_it(self):
        for refresh in (120, 144, 165, 240):
            g = hs.Governor(refresh_hz=refresh)
            g.busy = True
            self.assertGreaterEqual(g.fps, 100)
            self.assertEqual(g.fps, refresh)
            g.busy = False
            self.assertEqual(g.fps, refresh)

    def test_busy_never_speeds_up_a_governor_that_already_slowed_down(self):
        g = hs.Governor(refresh_hz=144)
        for _ in range(12 * 30):
            g.record_lag(500.0)
        g.busy = True
        self.assertEqual(g.fps, 12)

    def test_interval_matches_the_rate(self):
        self.assertEqual(hs.Governor(refresh_hz=144).interval_ms, 7)
        self.assertEqual(hs.Governor(refresh_hz=165).interval_ms, 6)

    def test_one_hiccup_is_tolerated(self):
        g = hs.Governor()
        self.feed(g, 1.0, 29)
        self.assertIsNone(g.record(100.0))

    def test_notice_when_below_40_fps_once_and_rearms(self):
        g = hs.Governor(refresh_hz=60)
        self.assertFalse(g.smooth_warning())             # 60 fps: fine
        for _ in range(3 * 30):
            g.record_lag(500.0)                          # 48, 40, 30
        self.assertEqual(g.fps, 30)
        self.assertTrue(g.smooth_warning())
        self.assertFalse(g.smooth_warning())             # only once
        for _ in range(4 * 30 * 4):
            g.record_lag(1.0)
        self.assertGreaterEqual(g.fps, 40)
        self.assertFalse(g.smooth_warning())
        for _ in range(3 * 30):
            g.record_lag(500.0)
        self.assertTrue(g.smooth_warning())              # re-armed


class ClipSpanTests(unittest.TestCase):
    def test_spans_are_cut_to_the_visible_gaps(self):
        self.assertEqual(hs.clip_spans([(0, 100), (150, 300)], [(10, 50), (60, 160), (290, 400)]),
                         [(10, 50), (60, 100), (150, 160), (290, 300)])

    def test_nothing_visible_means_nothing_to_repaint(self):
        self.assertEqual(hs.clip_spans([(0, 100)], []), [])
        self.assertEqual(hs.clip_spans([(50, 50)], [(0, 100)]), [])

    def test_fully_visible_is_unchanged(self):
        self.assertEqual(hs.clip_spans([(5, 90)], [(0, 100)]), [(5, 90)])

    def test_intervals_merge_when_they_touch(self):
        self.assertEqual(hs.merge_intervals([(5, 10), (0, 3), (3, 6), (20, 30), (7, 7)]), [(0, 10), (20, 30)])


class DirtySpanTests(unittest.TestCase):
    def test_a_small_move_repaints_only_the_strip_it_covered_and_now_covers(self):
        self.assertEqual(hs.dirty_spans(100, 101, 200), [(100, 301)])

    def test_the_first_frame_repaints_the_strip(self):
        self.assertEqual(hs.dirty_spans(None, 50, 200), [(50, 250)])

    def test_a_wrap_round_is_two_separate_stretches(self):
        spans = hs.dirty_spans(900, -150, 160)
        self.assertEqual(sorted(spans), [(-150, 10), (900, 1060)])

    def test_a_frame_repaints_far_less_than_the_window(self):
        plan = hs.plan(1920, 1080)
        t = 3.0
        h = 1080
        painted = 0
        for col in plan:
            old, new = int(hs.y_at(col, t, h)), int(hs.y_at(col, t + 1 / 48, h))
            for top, bottom in hs.dirty_spans(old, new, col.strip_height):
                painted += max(0, min(bottom, h) - max(top, 0)) * hs.COL_WIDTH
        self.assertLess(painted, 0.35 * 1920 * 1080)


class Wiring(unittest.TestCase):
    def test_qt_files_parse_and_root_is_used(self):
        for rel in ("ryzage_gui/ui/streambg.py", "ryzage_gui/ui/main_window.py", "ryzage_gui/ui/theme.py"):
            ast.parse(open(os.path.join(ROOT, rel), encoding="utf-8").read())
        self.assertIn("StreamRoot()", open(os.path.join(ROOT, "ryzage_gui/ui/main_window.py"), encoding="utf-8").read())

    def test_stylesheet_has_no_unreplaced_tokens(self):
        from ryzage_gui.ui import theme
        for name in theme.PALETTES:
            self.assertNotIn("@", theme.stylesheet(name))
        self.assertIn("rgba(", theme.stylesheet("violet_eclipse"))


class SignalTypes(unittest.TestCase):
    def test_no_object_signal_connects_straight_to_a_typed_signal(self):
        """PySide6 refuses Signal(object) -> Signal(int); it crashed the first Windows launch. Qt cannot run in CI, so check the source."""
        import re
        src = open(os.path.join(ROOT, "ryzage_gui/ui/pages.py"), encoding="utf-8").read()
        self.assertNotIn("key_activated.connect(self.scan_activated)", src)
        for m in re.finditer(r"(\w+(?:\.\w+)*)\.(key_activated|key_selected)\.connect\((self\.\w+)\)", src):
            target = m.group(3).split(".")[1]
            self.assertNotRegex(src, r"%s\s*=\s*Signal\((int|str)" % target, m.group(0))


class ThreadSafety(unittest.TestCase):
    def test_ui_never_calls_isRunning_directly(self):
        """A thread that deleted itself raises RuntimeError on any call (crashed the setup wizard on Windows)."""
        import glob
        for f in glob.glob(os.path.join(ROOT, "ryzage_gui", "ui", "*.py")):
            if f.endswith("workers.py"):
                continue
            self.assertNotIn(".isRunning()", open(f, encoding="utf-8").read(), f)

    def test_is_running_treats_a_deleted_thread_as_not_running(self):
        src = open(os.path.join(ROOT, "ryzage_gui/ui/workers.py"), encoding="utf-8").read()
        ns = {}
        exec(src[src.index("def is_running"):], ns)
        class Dead:
            def isRunning(self): raise RuntimeError("Internal C++ object already deleted")
        class Live:
            def isRunning(self): return True
        self.assertFalse(ns["is_running"](Dead()))
        self.assertFalse(ns["is_running"](None))
        self.assertTrue(ns["is_running"](Live()))


class RealRunFixes(unittest.TestCase):
    def test_pe_files_are_parsed_from_bytes_not_a_memory_map(self):
        src = open(os.path.join(ROOT, "analyzers/pe_analyzer.py"), encoding="utf-8").read()
        self.assertIn("PE(data=data, fast_load=True)", src)
        self.assertNotIn("pefile.PE(filepath", src)
        self.assertNotIn("pefile.PE(path", open(os.path.join(ROOT, "analyzers/pe_indicators.py"), encoding="utf-8").read())

    def test_load_pe_refuses_huge_files_without_reading_them(self):
        from analyzers import pe_analyzer
        if pe_analyzer.pefile is None:
            self.skipTest("pefile is not installed here")
        import tempfile
        path = os.path.join(tempfile.mkdtemp(), "x.exe")
        open(path, "wb").write(b"MZ")
        old = pe_analyzer.MAX_PARSE_BYTES
        pe_analyzer.MAX_PARSE_BYTES = 1
        try:
            with self.assertRaises(ValueError):
                pe_analyzer.load_pe(path)
        finally:
            pe_analyzer.MAX_PARSE_BYTES = old

    def test_attention_rows_spread_and_wrap_their_buttons(self):
        src = open(os.path.join(ROOT, "ryzage_gui/ui/dashboard.py"), encoding="utf-8").read()
        # A justified flow spreads the buttons to both edges when they fit (no void after Delete) and
        # wraps them onto another line instead of forcing the card wider than a 960 px window.
        self.assertEqual(src.count("buttons_row = FlowLayout(spacing=8, justify=True)"), 2)
        self.assertNotIn("buttons_row.addStretch", src)
        layout = open(os.path.join(ROOT, "ryzage_gui/ui/widgets.py"), encoding="utf-8").read()
        self.assertIn("justify=False", layout)
        self.assertIn("if self._justify and len(line) > 1:", layout)

    def test_stylesheet_styles_checkboxes(self):
        from ryzage_gui.ui import theme
        # Check boxes and radio buttons are painted by ryzage_gui.ui.indicators (a box plus an accent tick, or a
        # circle with an accent dot). A sheet rule for ::indicator would take that drawing away from the proxy and
        # bring back the solid filled block.
        sheet = theme.stylesheet("violet_eclipse")
        self.assertNotIn("QCheckBox::indicator", sheet)
        self.assertNotIn("QRadioButton::indicator", sheet)
        self.assertIn("QCheckBox, QRadioButton { spacing: 8px; }", sheet)
        self.assertIn("QScrollArea", theme.stylesheet("arctic_light"))


if __name__ == "__main__":
    unittest.main()
