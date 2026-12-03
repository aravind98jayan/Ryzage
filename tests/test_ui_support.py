import datetime
import os
import unittest

from ryzage_gui.core import reveal, settings, viewmodel
from ryzage_gui.core.history import HistoryStore, day_bounds
from tests.test_analyzers import TempFileCase
from tests.test_gui_dashboard import report


class RevealTests(TempFileCase):
    def test_windows_selects_the_file(self):
        path = self.write("a.exe", b"MZ")
        argv, _ = reveal.plan(path, platform="win32")
        self.assertEqual(argv[0], "explorer")
        self.assertTrue(argv[1].startswith("/select,"))

    def test_mac_and_linux(self):
        path = self.write("a.exe", b"MZ")
        self.assertEqual(reveal.plan(path, platform="darwin")[0][:2], ["open", "-R"])
        self.assertEqual(reveal.plan(path, platform="linux")[0][0], "xdg-open")

    def test_missing_file_opens_folder_and_says_so(self):
        argv, message = reveal.plan(os.path.join(self._dir.name, "gone.exe"), platform="linux")
        self.assertEqual(argv, ["xdg-open", self._dir.name])
        self.assertIn("no longer there", message)

    def test_nothing_exists(self):
        argv, message = reveal.plan(os.path.join(self._dir.name, "no", "gone.exe"), platform="linux")
        self.assertIsNone(argv)
        self.assertIn("no longer exist", message)
        self.assertEqual(reveal.plan("")[0], None)

    def test_reveal_uses_launcher_and_never_raises(self):
        calls = []
        path = self.write("a.exe", b"MZ")
        ok, _ = reveal.reveal(path, launcher=lambda argv, **kw: calls.append(argv), platform="linux")
        self.assertTrue(ok)
        self.assertEqual(len(calls), 1)

        def boom(*a, **k):
            raise FileNotFoundError("xdg-open")
        ok, message = reveal.reveal(path, launcher=boom, platform="linux")
        self.assertFalse(ok)
        self.assertIn("Could not open", message)


class HistoryDayAndTechniqueTests(unittest.TestCase):
    def setUp(self):
        self.store = HistoryStore(":memory:")
        self.addCleanup(self.store.close)

    def test_day_filter_uses_local_calendar_days(self):
        local = datetime.datetime.now().astimezone().tzinfo
        noon = lambda d: datetime.datetime.combine(d, datetime.time(12, 0), tzinfo=local)
        today = datetime.date.today()
        for i, day in enumerate((today, today, today - datetime.timedelta(days=1))):
            self.store.add(report("f%d.exe" % i, "LOW", 8, sha="%064x" % i), when=noon(day))
        self.assertEqual(len(self.store.list(day=today)), 2)
        self.assertEqual(len(self.store.list(day=today - datetime.timedelta(days=1))), 1)
        self.assertEqual(len(self.store.list(day=today - datetime.timedelta(days=5))), 0)
        self.assertEqual(len(self.store.list(day=today, verdict="HIGH")), 0)

    def test_day_bounds_are_a_day_apart_or_dst_adjacent(self):
        start, end = day_bounds(datetime.date(2026, 3, 29))
        delta = datetime.datetime.fromisoformat(end) - datetime.datetime.fromisoformat(start)
        self.assertIn(delta, (datetime.timedelta(hours=23), datetime.timedelta(hours=24), datetime.timedelta(hours=25)))

    def test_scans_for_technique(self):
        a, b = report("a.exe", "HIGH", 60, sha="%064x" % 1), report("b.exe", "HIGH", 60, sha="%064x" % 2)
        a["attack"], b["attack"] = [{"id": "T1055"}], [{"id": "T1486"}]
        self.store.add(a)
        self.store.add(b)
        rows = self.store.scans_for_technique("T1055")
        self.assertEqual([r["filename"] for r in rows], ["a.exe"])
        self.assertEqual(self.store.scans_for_technique("T9999"), [])


class NextStepsTests(unittest.TestCase):
    def test_by_verdict(self):
        rep = report("a.exe", "HIGH", 60)
        self.assertTrue(any("Quarantine" in s for s in viewmodel.next_steps(rep)))
        rep = report("a.exe", "NO INDICATORS FOUND (not a guarantee)", 0)
        self.assertEqual(len(viewmodel.next_steps(rep)), 1)
        rep = report("a.exe", "TEST FILE (EICAR)", 0)
        self.assertIn("EICAR", viewmodel.next_steps(rep)[0])

    def test_signature_and_vt_hints_and_findings_text(self):
        rep = report("a.exe", "MEDIUM", 30)
        rep["signature"] = {"status": "modified"}
        text = viewmodel.format_findings(rep)
        self.assertIn("Suggested next steps", text)
        self.assertIn("Re-download", text)
        self.assertIn("VirusTotal", text)
        rep["virustotal"] = {"checked": True}
        self.assertNotIn("Enable the VirusTotal", " ".join(viewmodel.next_steps(rep)))

    def test_robust_to_empty(self):
        viewmodel.next_steps({})
        viewmodel.next_steps({"risk_assessment": None})


class ThemeTests(unittest.TestCase):
    def test_every_theme_has_a_complete_palette_and_label(self):
        from ryzage_gui.ui import theme
        keys = set(theme.PALETTES["violet_eclipse"])
        for name in settings.THEMES:
            self.assertEqual(set(theme.PALETTES[name]), keys, name)
            self.assertIn(name, theme.THEME_LABELS)
            self.assertNotIn("@", theme.stylesheet(name))        # every placeholder was replaced
        self.assertEqual(set(theme.PALETTES), {"violet_eclipse", "arctic_light"})

    def test_old_animations_key_in_a_settings_file_is_ignored(self):
        import json, tempfile, os
        p = os.path.join(tempfile.mkdtemp(), "s.json")
        json.dump({"animations": False, "user_name": "A"}, open(p, "w"))
        loaded = settings.load(p)
        self.assertEqual(loaded.user_name, "A")
        self.assertFalse(hasattr(loaded, "animations"))


if __name__ == "__main__":
    unittest.main()
