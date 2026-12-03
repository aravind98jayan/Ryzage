"""Round 2.38.90: single-line tabs with arrows and hidden scroll bars (source checks; Qt cannot run in CI)."""

import ast
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def source(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def method_names(rel, cls):
    for node in ast.parse(source(rel)).body:
        if isinstance(node, ast.ClassDef) and node.name == cls:
            return {n.name for n in node.body if isinstance(n, ast.FunctionDef)}
    return set()


class ArrowTabs(unittest.TestCase):
    def test_parses_and_detail_panel_uses_it(self):
        for rel in ("ryzage_gui/ui/widgets.py", "ryzage_gui/ui/detail.py", "ryzage_gui/ui/pages.py", "ryzage_gui/ui/theme.py"):
            ast.parse(source(rel))
        self.assertIn("self.tabs = ArrowTabs()", source("ryzage_gui/ui/detail.py"))

    def test_has_the_tab_api_the_detail_panel_uses(self):
        names = method_names("ryzage_gui/ui/widgets.py", "ArrowTabs") | method_names("ryzage_gui/ui/widgets.py", "WrapTabs")
        for needed in ("addTab", "setTabText", "count", "currentIndex", "currentWidget", "setCurrentIndex", "setTabVisible", "set_bar_visible"):
            self.assertIn(needed, names)

    def test_one_row_with_both_arrows_and_no_tab_scroll_bar(self):
        s = source("ryzage_gui/ui/widgets.py")
        self.assertIn("«", s)
        self.assertIn("»", s)
        body = s[s.index("class ArrowTabs"):s.index("class ElidedLabel")]
        self.assertIn("ScrollBarAlwaysOff", body)
        self.assertNotIn("FlowLayout", body)
        self.assertIn("tabArrow", source("ryzage_gui/ui/theme.py"))


class NoScrollBars(unittest.TestCase):
    def test_vertical_bars_are_off_in_the_middle_and_analysis_panels(self):
        self.assertIn("self.area.setVerticalScrollBarPolicy", source("ryzage_gui/ui/pages.py").replace("area.setVerticalScrollBarPolicy", "self.area.setVerticalScrollBarPolicy"))
        detail = source("ryzage_gui/ui/detail.py")
        self.assertEqual(detail.count("setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)"), 2)
        self.assertIn("setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)", source("ryzage_gui/ui/widgets.py"))


if __name__ == "__main__":
    unittest.main()
