import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def src(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


class Round121(unittest.TestCase):
    def test_overlay_animates_in_and_out_and_resets_closing_flag(self):
        s = src("ryzage_gui/ui/overlay.py")
        for needle in ("def _animate", "_fade_out_and_wait", "self._closing = False", "QVariantAnimation", "motion.ENABLED"):
            self.assertIn(needle, s)
        self.assertGreaterEqual(s.count("self._animate(False)"), 2)     # message and choose

    def test_overlay_resets_its_layout_after_animation(self):
        s = src("ryzage_gui/ui/overlay.py")
        self.assertIn("self._outer.setContentsMargins(24, 24, 24, 24)", s)
        self.assertNotIn("QGraphicsOpacityEffect", s)

    def test_page_transition_always_restores_the_page(self):
        s = src("ryzage_gui/ui/motion.py")
        self.assertIn("def page_transition", s)
        self.assertIn("_end_page_transition(stack)", s)
        self.assertIn("except Exception", s)                         # any failure restores the page
        self.assertIn("PAGE_MS + 600", s)                            # timeout safety
        self.assertIn("page.show()", s)

    def test_window_uses_the_light_transition(self):
        s = src("ryzage_gui/ui/main_window.py")
        self.assertIn("motion.cancel_page_transition(self.pages)", s)
        self.assertNotIn("motion.page_transition(self.pages", s)
        self.assertNotIn("old_picture = motion.snapshot_current", s)
        self.assertNotIn("motion.stagger(", s)
        self.assertIn("motion.page_in(", s)
        page_in = src("ryzage_gui/ui/motion.py").split("def page_in(", 1)[1].split("# ---- the page change", 1)[0]
        self.assertNotIn("_fade_animation", page_in)

    def test_wrap_label_used_for_category_text(self):
        s = src("ryzage_gui/ui/widgets.py")
        self.assertIn("class WrapLabel", s)
        self.assertIn("body = WrapLabel(", s)
        self.assertIn("setMinimumHeight(need)", s)

    def test_gauge_shrinks_label(self):
        self.assertIn("shrink to fit", src("ryzage_gui/ui/widgets.py"))

    def test_table_hides_columns_earlier(self):
        self.assertIn("NARROW_RULES = ((4, 1100), (3, 900), (5, 560))", src("ryzage_gui/ui/pages.py"))


if __name__ == "__main__":
    unittest.main()


class Round121b(unittest.TestCase):
    def test_legacy_animation_settings_migrate_to_high_refresh_hash_stream(self):
        from ryzage_gui.core import settings as st
        old = st.Settings()
        old.stream_mode, old.stream_rev = "balanced", 0
        self.assertEqual(old.validate().stream_mode, "gpu")
        self.assertEqual(old.stream_rev, 3)
        old.stream_mode, old.stream_rev = "gpu", 1
        self.assertEqual(old.validate().stream_mode, "gpu")
        old.stream_mode, old.stream_rev = "balanced", 1
        self.assertEqual(old.validate().stream_mode, "balanced")
        for bad in (None, "x", -3, True):
            s = st.Settings()
            s.stream_rev = bad
            s.stream_mode = "off"
            s.validate()
            self.assertEqual((s.stream_mode, s.stream_rev), ("gpu", 3))
        for old_mode in ("video", "gpu", "balanced", "saver", "off"):
            s = st.Settings(stream_rev=2, stream_mode=old_mode).validate()
            self.assertEqual(s.stream_mode, "gpu" if old_mode == "video" else old_mode)
            self.assertEqual(s.stream_rev, 3)
        for good in st.STREAM_MODES:
            s = st.Settings(stream_rev=3, stream_mode=good).validate()
            self.assertEqual(s.stream_mode, good)

    def test_veil_picture_skips_window_background_and_children_added_before_shown(self):
        m = src("ryzage_gui/ui/motion.py")
        self.assertIn("RenderFlag.DrawChildren", m)
        self.assertNotIn("page.grab()", m)
        w = src("ryzage_gui/ui/widgets.py")
        self.assertNotIn("body.setVisible(opened)\n        layout.addWidget(body)", w)
        self.assertEqual(w.count("only after it has a parent"), 2)
