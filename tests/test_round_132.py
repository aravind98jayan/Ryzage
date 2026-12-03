import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def src(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


class Round132(unittest.TestCase):
    def test_page_switch_cancels_stale_transition_snapshots(self):
        m = src("ryzage_gui/ui/motion.py")
        for needle in ("def snapshot_current", "veil.old, veil.new", "fade_out", "fade_in", "PAGE_MS, PAGE_SLIDE_PX = 300, 32"):
            self.assertIn(needle, m)
        w = src("ryzage_gui/ui/main_window.py")
        self.assertLess(w.index("motion.cancel_page_transition(self.pages)"), w.index("self.pages.setCurrentIndex(index)"))
        self.assertNotIn("motion.page_transition(self.pages", w)
        self.assertIn("motion.page_in(self.pages.widget(index)", w)

    def test_smooth_wheel_everywhere_it_matters(self):
        for rel in ("ryzage_gui/ui/pages.py", "ryzage_gui/ui/detail.py"):
            self.assertIn("motion.SmoothWheel(", src(rel))
        self.assertIn("ScrollPerPixel", src("ryzage_gui/ui/pages.py"))
        self.assertIn("class SmoothWheel", src("ryzage_gui/ui/motion.py"))

    def test_detail_panel_scrolls_and_scan_page_hides_actions(self):
        d = src("ryzage_gui/ui/detail.py")
        for needle in ("QScrollArea", "QFrame", "from ryzage_gui.ui import motion", "tabs.setMinimumHeight(360)", "def set_actions_visible"):
            self.assertIn(needle, d)
        self.assertIn("self.detail.set_actions_visible(False)", src("ryzage_gui/ui/main_window.py"))

    def test_hover_is_painted(self):
        s = src("ryzage_gui/ui/dashboard.py")
        self.assertIn("def paintEvent", s)
        self.assertNotIn('self.setStyleSheet("background: rgba(', s)
        self.assertIn("wash.setAlpha(80)", src("ryzage_gui/ui/widgets.py"))

    def test_popup_text_uses_wrap_label(self):
        self.assertIn("WrapLabel(\"\")", src("ryzage_gui/ui/overlay.py"))

    def test_gauge_label_has_its_own_strip(self):
        w = src("ryzage_gui/ui/widgets.py")
        self.assertIn("LABEL_STRIP", w)
        self.assertIn("area_h", w)

    def test_spin_boxes_and_watch_cells(self):
        p = src("ryzage_gui/ui/pages.py")
        self.assertIn("padding: 0px 0px 0px 11px", p)
        self.assertIn("self._padded(combo)", p)

    def test_default_background_is_high_refresh_hash_stream_with_safe_fallback(self):
        s = src("ryzage_gui/ui/streambg.py")
        self.assertIn('"gpu": 240', s)
        self.assertNotIn("self._start_gl()", s)
        settings_src = src("ryzage_gui/core/settings.py")
        self.assertIn('stream_mode: str = "gpu"', settings_src)
        self.assertNotIn("QVideoSink", s)
        self.assertNotIn("QVideoWidget", s)

    def test_no_undefined_names_in_ui(self):
        # a cheap guard for what Qt-free tests cannot import: names used in detail.py must be imported
        d = src("ryzage_gui/ui/detail.py")
        head = d[:d.index("class DetailPanel")]
        for name in ("QScrollArea", "QFrame", "motion"):
            self.assertIn(name, head)


if __name__ == "__main__":
    unittest.main()
