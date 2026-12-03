"""The background clean-up task is opt-in: off by default, asked once on first run, changeable in Settings."""

import json
import os
import tempfile
import unittest

from ryzage_gui.core import messages, settings as settings_mod


class Defaults(unittest.TestCase):
    def test_off_and_not_asked_by_default(self):
        s = settings_mod.Settings().validate()
        self.assertFalse(s.background_cleanup)
        self.assertFalse(s.background_asked)

    def test_saved_on_without_being_asked_is_ignored(self):
        """An old settings file (from when the default was on) must not silently keep the task."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "settings.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"background_cleanup": True}, fh)
            self.assertFalse(settings_mod.load(path).background_cleanup)

    def test_yes_after_being_asked_is_kept(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "settings.json")
            s = settings_mod.Settings()
            s.background_cleanup, s.background_asked = True, True
            settings_mod.save(s, path)
            loaded = settings_mod.load(path)
            self.assertTrue(loaded.background_cleanup)
            self.assertTrue(loaded.background_asked)

    def test_no_after_being_asked_stays_off(self):
        s = settings_mod.Settings()
        s.background_cleanup, s.background_asked = False, True
        self.assertFalse(s.validate().background_cleanup)
        self.assertTrue(s.background_asked)

    def test_garbage_values_fall_back_to_off(self):
        s = settings_mod.Settings()
        s.background_cleanup, s.background_asked = "yes", "yes"
        s.validate()
        self.assertFalse(s.background_cleanup)
        self.assertFalse(s.background_asked)

    def test_user_can_change_their_mind_in_settings(self):
        s = settings_mod.Settings()
        s.background_cleanup, s.background_asked = True, True
        s.background_cleanup = False                      # untick in Settings
        self.assertFalse(s.validate().background_cleanup)


class Wording(unittest.TestCase):
    def test_windows_text(self):
        ask = messages.cleanup_consent(True)
        self.assertIn("Task Scheduler", ask["text"])
        self.assertIn("Recycle Bin", ask["text"])
        self.assertIn("administrator", ask["text"])
        self.assertTrue(ask["text"].endswith("Allow it?"))
        self.assertEqual((ask["yes"], ask["no"]), ("Yes, allow it", "No, don't create it"))
        self.assertIn("Settings", ask["later"])

    def test_linux_text(self):
        ask = messages.cleanup_consent(False)
        self.assertIn("systemd", ask["text"])
        self.assertIn("Trash", ask["text"])


if __name__ == "__main__":
    unittest.main()
