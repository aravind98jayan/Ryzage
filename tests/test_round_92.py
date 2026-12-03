"""Round 2.38.92: in-window yes/no questions and the fixed equal split (source checks; Qt cannot run in CI)."""
import ast
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def source(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


class InWindowQuestions(unittest.TestCase):
    def test_changed_files_parse(self):
        for rel in ("ryzage_gui/ui/overlay.py", "ryzage_gui/ui/dialogs.py",
                    "ryzage_gui/ui/main_window.py", "ryzage_gui/ui/pages.py"):
            ast.parse(source(rel))

    def test_overlay_can_ask_and_defaults_to_no(self):
        s = source("ryzage_gui/ui/overlay.py")
        self.assertIn("def ask(", s)
        self.assertIn("QEventLoop", s)
        self.assertIn("self.no.setDefault(True)", s)
        self.assertIn("self._answer(False)", s)          # Esc, Enter and an outside click mean No

    def test_confirm_uses_overlay_when_set(self):
        d = source("ryzage_gui/ui/dialogs.py")
        self.assertIn("overlay = _for_parent(parent)", d)
        self.assertIn("answer = overlay.ask(", d)
        self.assertIn("def set_overlay", d)
        self.assertIn("dialogs.set_overlay(self.overlay)", source("ryzage_gui/ui/main_window.py"))

    def test_no_separate_window_questions_left(self):
        for rel in ("ryzage_gui/ui/main_window.py", "ryzage_gui/ui/pages.py"):
            self.assertNotIn("QMessageBox.question", source(rel), rel)


class FixedSplit(unittest.TestCase):
    def test_equal_stretch_and_no_dragging(self):
        w = source("ryzage_gui/ui/main_window.py")
        self.assertIn("setStretchFactor(0, 1)", w)
        self.assertIn("handle(1).setEnabled(False)", w)
        self.assertIn("total // 2", w)
        self.assertNotIn("splitterMoved", w)
        self.assertNotIn("_save_splitter", w)
        self.assertIn("def resizeEvent", w)


if __name__ == "__main__":
    unittest.main()
