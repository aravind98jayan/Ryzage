"""Regression tests for bugs found in the hard-testing audit."""

import os
import shutil
import tempfile
import time
import unittest

import main
from ryzage_gui.core.monitor import MonitorManager


class Quiet:
    def __enter__(self):
        self.old = main.QUIET
        main.QUIET = True

    def __exit__(self, *exc):
        main.QUIET = self.old


class PathQueueTests(unittest.TestCase):
    def test_waiting_path_is_not_queued_twice(self):
        q = main.PathQueue()
        q.put("/a/x")
        q.put("/a/x")
        q.put("/a/y")
        first, second = q.get(), q.get()
        self.assertEqual({os.path.basename(first), os.path.basename(second)}, {"x", "y"})
        self.assertTrue(q._queue.empty())

    def test_event_during_analysis_requeues_once(self):
        q = main.PathQueue()
        q.put("/a/x")
        item = q.get()
        q.put("/a/x")
        q.put("/a/x")                       # many events while it is being analysed
        self.assertTrue(q._queue.empty())
        q.done(item)
        self.assertEqual(q.get(), item)     # exactly one more pass
        q.done(item)
        self.assertTrue(q._queue.empty())

    def test_clear_and_stop(self):
        q = main.PathQueue()
        q.put("/a/x")
        q.clear()
        q.stop(2)
        self.assertIsNone(q.get())
        self.assertIsNone(q.get())


class OverwriteTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_file_overwritten_in_place_is_scanned_again(self):
        proc = main.WatchProcessor(settle=0, stable_timeout=3, console_alerts=False, alert_log=os.devnull)
        path = os.path.join(self.dir, "a.exe")
        with Quiet():
            with open(path, "wb") as fh:
                fh.write(b"clean")
            first = proc.handle(path)
            self.assertIsNone(proc.handle(path))            # unchanged: not scanned twice
            with open(path, "wb") as fh:
                fh.write(b"different content")
            os.utime(path, ns=(time.time_ns(), time.time_ns() + 5_000_000))
            second = proc.handle(path)                       # changed straight away: scanned again
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        self.assertNotEqual(first["hashes"]["sha256"], second["hashes"]["sha256"])

    def test_seen_table_is_bounded(self):
        proc = main.WatchProcessor(settle=0, stable_timeout=1, console_alerts=False, alert_log=os.devnull)
        proc.SEEN_LIMIT = 10
        for i in range(40):
            path = os.path.join(self.dir, "f%d" % i)
            with open(path, "wb") as fh:
                fh.write(b"x" * i)
            proc._is_duplicate(path)
        self.assertLessEqual(len(proc._recent), 10)


class WatchHealthTests(unittest.TestCase):
    def test_deleted_and_recreated_folder_is_watched_again(self):
        try:
            import watchdog  # noqa: F401
        except ImportError:
            self.skipTest("watchdog not installed")
        seen = []

        class Proc:
            def handle(self, path):
                seen.append(path)

        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        folder = os.path.join(base, "w")
        os.mkdir(folder)
        locations = [{"path": folder, "mode": "realtime"}]
        manager = MonitorManager(lambda loc: Proc())
        self.addCleanup(manager.stop_all)
        self.assertEqual(manager.apply(locations)[folder][0], "watching")
        shutil.rmtree(folder)
        self.assertEqual(manager.apply(locations)[folder][0], "missing")      # no longer claims to be watching
        os.mkdir(folder)
        self.assertEqual(manager.apply(locations)[folder][0], "watching")
        time.sleep(0.4)
        with open(os.path.join(folder, "new.bin"), "wb") as fh:
            fh.write(b"x")
        deadline = time.time() + 5
        while not seen and time.time() < deadline:
            time.sleep(0.1)
        self.assertTrue(seen)


if __name__ == "__main__":
    unittest.main()


class CsvInjectionTests(unittest.TestCase):
    def report(self):
        return {"file": "=HYPERLINK(\"http://evil\",\"x\").exe", "file_info": {"kind": "PE"}, "hashes": {"sha256": "a" * 64},
                "risk_assessment": {"score": 5, "verdict": "LOW", "reasons": ["@SUM(1)", "plain"]}}

    def test_cells_cannot_start_a_formula(self):
        import csv
        from ryzage_gui.core import exporters
        for writer in (lambda p, r: exporters.export_csv([r], p), lambda p, r: main.write_csv(p, [r])):
            path = tempfile.mktemp(suffix=".csv")
            self.addCleanup(lambda p=path: os.path.exists(p) and os.remove(p))
            writer(path, self.report())
            with open(path, newline="", encoding="utf-8") as fh:
                row = list(csv.reader(fh))[1]
            self.assertTrue(row[0].startswith("'="), row[0])
            self.assertTrue(row[5].startswith("'@"), row[5])


class DisplayTextTests(unittest.TestCase):
    def test_direction_override_is_made_visible(self):
        from ryzage_gui.core import viewmodel
        shown = viewmodel.display_text("invoice_\u202egpj.exe")
        self.assertNotIn("\u202e", shown)
        self.assertIn("<U+202E>", shown)
        self.assertEqual(viewmodel.display_text("normal name.exe"), "normal name.exe")
        self.assertEqual(viewmodel.display_text("a\x00b\nc"), "a b c")
        self.assertEqual(viewmodel.display_text(None), "")
        row = viewmodel.row_info({"file": "C:\\x\\a\u202eexe.jpg", "risk_assessment": {"verdict": "LOW", "score": 1}})
        self.assertNotIn("\u202e", row["filename"] + row["path"])


class VtPacingTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        for name in ("a", "b", "c"):
            with open(os.path.join(self.dir, name), "wb") as fh:
                fh.write(name.encode())

    def test_batch_scan_spaces_virustotal_lookups(self):
        from unittest import mock
        from ryzage_gui.core import service
        calls = []
        fake = lambda path, **kw: (calls.append(time.monotonic()), {"risk_assessment": {"score": 0, "verdict": "x"}})[1]
        with mock.patch.object(service.engine, "VT_PACER", main.VtPacer(0.15)), \
                mock.patch.object(service.engine, "analyze_file", side_effect=fake):
            summary = service.scan_files([self.dir], use_vt=True)
        self.assertEqual(summary["ok"], 3)
        self.assertGreaterEqual(calls[2] - calls[0], 0.28)

    def test_no_pacing_without_virustotal(self):
        from unittest import mock
        from ryzage_gui.core import service
        start = time.monotonic()
        with mock.patch.object(service.engine, "VT_PACER", main.VtPacer(5)), \
                mock.patch.object(service.engine, "analyze_file", return_value={"risk_assessment": {"score": 0, "verdict": "x"}}):
            service.scan_files([self.dir], use_vt=False)
        self.assertLess(time.monotonic() - start, 2)

    def test_cancel_during_the_wait(self):
        from unittest import mock
        from ryzage_gui.core import service
        pacer = main.VtPacer(30)
        pacer.wait()
        with mock.patch.object(service.engine, "VT_PACER", pacer), \
                mock.patch.object(service.engine, "analyze_file", return_value={"risk_assessment": {"score": 0, "verdict": "x"}}):
            start = time.monotonic()
            summary = service.scan_files([self.dir], use_vt=True, is_cancelled=lambda: True)
        self.assertTrue(summary["cancelled"])
        self.assertLess(time.monotonic() - start, 2)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_damaged_history_database_is_set_aside_not_fatal(self):
        from ryzage_gui.core.history import HistoryStore
        path = os.path.join(self.dir, "h.db")
        with open(path, "wb") as fh:
            fh.write(os.urandom(4000))
        store = HistoryStore(path)
        self.addCleanup(store.close)
        self.assertEqual(store.count(), 0)
        self.assertIn("damaged", store.recovered_note)
        self.assertTrue(any(n.startswith("h.db.damaged-") for n in os.listdir(self.dir)))     # nothing is deleted

    def test_healthy_database_reports_nothing(self):
        from ryzage_gui.core.history import HistoryStore
        store = HistoryStore(os.path.join(self.dir, "ok.db"))
        self.addCleanup(store.close)
        self.assertEqual(store.recovered_note, "")

    def test_crash_log_records_and_rotates(self):
        from unittest import mock
        from ryzage_gui.core import crashlog
        with mock.patch.object(crashlog.paths, "data_dir", return_value=self.dir):
            try:
                raise ValueError("boom")
            except ValueError:
                import sys
                self.assertTrue(crashlog.record("test", *sys.exc_info()))
            text = open(crashlog.log_path(), encoding="utf-8").read()
            self.assertIn("ValueError: boom", text)
            with mock.patch.object(crashlog, "MAX_BYTES", 10):
                crashlog.record("test", ValueError, ValueError("again"), None)
            self.assertTrue(os.path.exists(crashlog.log_path() + ".1"))


class ThemeTests(unittest.TestCase):
    def test_available_themes_and_readable_status_colours(self):
        from ryzage_gui.ui import theme
        from ryzage_gui.core import settings
        self.assertEqual(set(theme.PALETTES), {"violet_eclipse", "arctic_light"})
        self.assertEqual(set(settings.THEMES), set(theme.PALETTES))
        self.assertEqual(theme.PALETTES["arctic_light"]["bg"], "#f4f7fb")
        self.assertEqual(theme.PALETTES["violet_eclipse"]["bg"], "#070610")
        self.assertEqual(theme.PALETTES["violet_eclipse"]["accent"], "#b7a0ff")
        theme.set_theme("violet_eclipse")
        self.assertEqual(theme.ink("#22c55e"), "#22c55e")                                 # dark mode keeps the bright colour
        theme.set_theme("arctic_light")
        self.addCleanup(theme.set_theme, "violet_eclipse")
        self.assertNotEqual(theme.ink("#eab308"), "#eab308")                              # light mode uses a deeper shade
        self.assertEqual(theme.ink("#123456"), "#123456")
