"""Round 2.38.87: the stream is toned down very slightly behind the analysis panel (source checks; Qt cannot run in CI)."""

import ast
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def source(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


class DimBehindAnalysisPanel(unittest.TestCase):
    def test_sources_parse(self):
        for rel in ("ryzage_gui/ui/streambg.py", "ryzage_gui/ui/main_window.py"):
            ast.parse(source(rel))

    def test_dim_is_very_slight(self):
        tree = ast.parse(source("ryzage_gui/ui/streambg.py"))
        value = None
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "DIM_ALPHA" for t in node.targets):
                value = node.value.value
        self.assertIsNotNone(value)
        self.assertTrue(0 < value <= 0.25)

    def test_window_hands_the_detail_panel_to_the_stream(self):
        self.assertIn("self.stream.set_dim_widget(self.detail)", source("ryzage_gui/ui/main_window.py"))

    def test_dim_is_drawn_after_the_characters_and_inside_the_clip(self):
        s = source("ryzage_gui/ui/streambg.py")
        s = s[s.index("def paintEvent"):]                      # the CPU stream; the GPU stream draws its dim after its characters too
        self.assertLess(s.index("p.drawPixmap(col.x, y, pm)"), s.index("p.fillRect(dim, tone)"))
        self.assertIn("intersected(area)", s)


if __name__ == "__main__":
    unittest.main()
