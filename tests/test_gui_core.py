import csv
import json
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from ryzage_gui.core import exporters, paths, secrets, service, settings, watcher
from ryzage_gui.core.history import HistoryStore
from tests.test_analyzers import EICAR, TempFileCase


def fake_report(name="a.exe", score=50, verdict="HIGH", sha="ab" * 32):
    return {
        "file": "/tmp/" + name, "file_info": {"kind": "pe", "description": "PE", "size_bytes": 10},
        "hashes": {"md5": "1", "sha1": "2", "sha256": sha},
        "meta": {"analyzed_at_utc": "2026-10-01T00:00:00+00:00", "version": "2.0.0"},
        "pe_analysis": {"sections": [{"name": ".text", "entropy": 6.1, "raw_size": 512, "flagged": False},
                                     {"name": "<b>x</b>", "entropy": 7.9, "raw_size": 512, "flagged": True}]},
        "yara_analysis": {"matches": [{"rule": "R<script>", "severity": "high", "attack": "T1055",
                                       "description": "d & <i>"}]},
        "iocs_defanged": {"urls": ["hxxp://evil[.]top/a"], "ips": []},
        "risk_assessment": {"score": score, "max_score": 100, "verdict": verdict,
                            "reasons": ["[Injection] <img src=x onerror=alert(1)>"], "notes": ["n"],
                            "breakdown": {"packing": 5, "capabilities": 10}, "caps": {"packing": 25, "capabilities": 45}},
    }


class IsolatedHome(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        patcher = mock.patch.dict(os.environ, {"RYZAGE_HOME": self._tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)


class PathsAndSettingsTests(IsolatedHome):
    def test_override_dir_used(self):
        self.assertTrue(paths.config_dir().startswith(self._tmp.name))
        self.assertTrue(paths.history_db().startswith(self._tmp.name))

    def test_defaults_roundtrip_and_atomic_save(self):
        s = settings.load()
        self.assertEqual((s.theme, s.alert_threshold), ("violet_eclipse", 45))
        s.theme, s.alert_threshold, s.use_vt = "arctic_light", 60, True
        settings.save(s)
        loaded = settings.load()
        self.assertEqual((loaded.theme, loaded.alert_threshold, loaded.use_vt), ("arctic_light", 60, True))
        self.assertFalse(os.path.exists(paths.settings_file() + ".tmp"))

    def test_every_theme_roundtrips_through_saved_settings(self):
        for selected in settings.THEMES:
            s = settings.load()
            s.theme = selected
            settings.save(s)
            self.assertEqual(settings.load().theme, selected)

    def test_invalid_values_fall_back_and_unknown_keys_ignored(self):
        with open(paths.settings_file(), "w", encoding="utf-8") as fh:
            json.dump({"theme": "neon", "alert_threshold": 9999, "max_size_mb": "big", "use_vt": "yes",
                       "unknown": 1}, fh)
        s = settings.load()
        self.assertEqual(s.theme, "violet_eclipse")
        self.assertEqual(s.alert_threshold, 100)      # clamped
        self.assertEqual(s.max_size_mb, 100)           # wrong type -> default
        self.assertFalse(s.use_vt)

    def test_corrupt_file_gives_defaults(self):
        with open(paths.settings_file(), "w", encoding="utf-8") as fh:
            fh.write("{not json")
        self.assertEqual(settings.load().theme, "violet_eclipse")

    def test_theme_names_from_older_versions_migrate(self):
        for old, expected in (("dark", "violet_eclipse"), ("light", "arctic_light"), ("graphite", "violet_eclipse"),
                              ("indigo", "violet_eclipse"), ("daylight", "arctic_light"), ("teal", "violet_eclipse"),
                              ("midnight_signal", "violet_eclipse"), ("obsidian_ember", "violet_eclipse"),
                              ("crimson_noir", "violet_eclipse")):
            with open(paths.settings_file(), "w", encoding="utf-8") as fh:
                json.dump({"theme": old}, fh)
            self.assertEqual(settings.load().theme, expected, old)

    def test_schedule_interval_migrates_and_supports_minutes_hours_and_days(self):
        old = settings.Settings(schedule_hours=12)
        old.validate()
        self.assertEqual((old.schedule_value, old.schedule_unit, old.schedule_interval_seconds), (12, "hours", 43200))
        for value, unit, expected in ((6, "minutes", 360), (18, "hours", 64800), (24, "days", 2073600),
                                      (2000, "minutes", 1440 * 60), (40, "days", 30 * 86400)):
            current = settings.Settings(schedule_value=value, schedule_unit=unit, schedule_rev=1).validate()
            self.assertEqual(current.schedule_interval_seconds, expected)
            low, high = settings.SCHEDULE_UNITS[unit]
            self.assertTrue(low <= current.schedule_value <= high)
        legacy_long = settings.Settings(schedule_hours=168).validate()
        self.assertEqual(legacy_long.schedule_interval_seconds, 168 * 3600)


class SecretsTests(unittest.TestCase):
    def test_without_keyring_key_is_session_only(self):
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(secrets, "_keyring", return_value=None):
            persisted, message = secrets.save_key("abc123")
            self.assertFalse(persisted)
            self.assertIn("session", message)
            self.assertEqual(os.environ["VT_API_KEY"], "abc123")
            self.assertEqual(secrets.load_key(), "abc123")

    def test_keyring_roundtrip(self):
        store = {}
        fake = mock.Mock()
        fake.set_password.side_effect = lambda s, a, k: store.__setitem__((s, a), k)
        fake.get_password.side_effect = lambda s, a: store.get((s, a))
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(secrets, "_keyring", return_value=fake):
            self.assertTrue(secrets.save_key("k1")[0])
            self.assertEqual(secrets.load_key(), "k1")

    def test_keyring_failure_degrades(self):
        fake = mock.Mock()
        fake.set_password.side_effect = RuntimeError("no backend")
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(secrets, "_keyring", return_value=fake):
            persisted, message = secrets.save_key("k2")
        self.assertFalse(persisted)
        self.assertIn("session only", message)

    def test_key_never_written_to_settings(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"RYZAGE_HOME": tmp}):
            with mock.patch.object(secrets, "_keyring", return_value=None):
                secrets.save_key("TOPSECRET")
            settings.save(settings.Settings())
            with open(paths.settings_file(), encoding="utf-8") as fh:
                self.assertNotIn("TOPSECRET", fh.read())


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.store = HistoryStore(":memory:")
        self.addCleanup(self.store.close)

    def test_add_get_list_newest_first(self):
        a = self.store.add(fake_report("one.exe", 10, "LOW"))
        b = self.store.add(fake_report("two.exe", 80, "CRITICAL", sha="cd" * 32))
        rows = self.store.list()
        self.assertEqual([r["id"] for r in rows], [b, a])
        self.assertEqual(self.store.get(b)["risk_assessment"]["verdict"], "CRITICAL")
        self.assertIsNone(self.store.get(9999))

    def test_search_filter_and_like_escaping(self):
        self.store.add(fake_report("invoice.exe", 10, "LOW"))
        self.store.add(fake_report("100%_real.exe", 50, "HIGH", sha="cd" * 32))
        self.assertEqual(len(self.store.list(search="invoice")), 1)
        self.assertEqual(len(self.store.list(search="cdcd")), 1)
        self.assertEqual(len(self.store.list(search="%")), 1)       # literal %, not a wildcard
        self.assertEqual(len(self.store.list(verdict="HIGH")), 1)
        self.assertEqual(len(self.store.list(search="'; DROP TABLE scans;--")), 0)
        self.assertEqual(self.store.count(), 2)

    def test_delete_clear_prune(self):
        ids = [self.store.add(fake_report("f{}.exe".format(i))) for i in range(5)]
        self.assertEqual(self.store.delete(ids[:2]), 2)
        self.assertEqual(self.store.delete([]), 0)
        self.store.prune(2)
        self.assertEqual(self.store.count(), 2)
        self.store.clear()
        self.assertEqual(self.store.count(), 0)

    def test_limit_on_add_keeps_count_bounded_and_newest_rows(self):
        for i in range(80):
            self.store.add(fake_report("f{}.exe".format(i)), limit=20)
        self.assertTrue(20 <= self.store.count() <= 21, self.store.count())      # pruned in amortised batches
        names = [r["filename"] for r in self.store.list(limit=5)]
        self.assertEqual(names, ["f79.exe", "f78.exe", "f77.exe", "f76.exe", "f75.exe"])

    def test_threaded_writes(self):
        def work():
            for i in range(20):
                self.store.add(fake_report("t.exe"))
        threads = [threading.Thread(target=work) for _ in range(4)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(self.store.count(), 80)


class ExporterTests(TempFileCase):
    def test_html_is_escaped_and_self_contained(self):
        out = os.path.join(self._dir.name, "r.html")
        exporters.export_html(fake_report(), out)
        with open(out, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("<script>", text)
        self.assertNotIn("<img src=x", text)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", text)
        self.assertIn("hxxp://evil[.]top/a", text)
        self.assertNotIn("http://", text.replace("http://www", ""))   # no clickable/external URLs
        self.assertNotIn("<link", text)

    def test_csv_and_json(self):
        csv_path, json_path = os.path.join(self._dir.name, "r.csv"), os.path.join(self._dir.name, "r.json")
        exporters.export_csv([fake_report("a.exe"), fake_report("b.exe")], csv_path)
        exporters.export_json(fake_report(), json_path)
        with open(csv_path, newline="", encoding="utf-8") as fh:
            self.assertEqual(len(list(csv.DictReader(fh))), 2)
        with open(json_path, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["risk_assessment"]["score"], 50)

    def test_verdict_colors(self):
        self.assertEqual(exporters.verdict_color("CRITICAL"), exporters.VERDICT_COLORS["CRITICAL"])
        self.assertEqual(exporters.verdict_color("TEST FILE (EICAR)"), exporters.VERDICT_COLORS["TEST"])
        self.assertEqual(exporters.verdict_color("NO INDICATORS FOUND (not a guarantee)"),
                         exporters.VERDICT_COLORS["NO INDICATORS"])
        self.assertEqual(exporters.verdict_color("???"), "#94a3b8")


class ServiceTests(TempFileCase):
    def test_expand_paths_dedupes_and_recurses(self):
        a = self.write("a.txt", b"1")
        os.makedirs(os.path.join(self._dir.name, "sub"))
        self.write("sub/b.txt", b"2")
        files = service.expand_paths([self._dir.name, a, "/does/not/exist"], recursive=True)
        self.assertEqual(len(files), 2)
        self.assertEqual(len(service.expand_paths([self._dir.name], recursive=False)), 1)

    def test_scan_files_reports_progress_results_and_errors(self):
        self.write("eicar.com", EICAR)
        self.write("a.txt", b"hello")
        events = {"start": [], "result": [], "error": []}
        summary = service.scan_files(
            [self._dir.name], on_start=lambda p, i, n: events["start"].append((i, n)),
            on_result=lambda r: events["result"].append(r["risk_assessment"]["verdict"]),
            on_error=lambda p, e: events["error"].append(e))
        self.assertEqual(summary["ok"], 2)
        self.assertEqual(events["start"], [(1, 2), (2, 2)])
        self.assertIn("TEST FILE (EICAR)", events["result"])

    def test_one_bad_file_does_not_abort_batch(self):
        self.write("a.txt", b"hello")
        self.write("b.txt", b"world")
        real = service.engine.analyze_file
        calls = []

        def flaky(path, **kw):
            calls.append(path)
            if len(calls) == 1:
                raise ValueError("too big")
            return real(path, **kw)
        errors = []
        with mock.patch.object(service.engine, "analyze_file", side_effect=flaky):
            summary = service.scan_files([self._dir.name], on_error=lambda p, e: errors.append(e))
        self.assertEqual((summary["ok"], summary["failed"]), (1, 1))
        self.assertEqual(errors, ["too big"])

    def test_cancellation_stops_between_files(self):
        for i in range(4):
            self.write("f{}.txt".format(i), b"x")
        seen = []
        summary = service.scan_files([self._dir.name], on_result=lambda r: seen.append(1),
                                     is_cancelled=lambda: len(seen) >= 2)
        self.assertTrue(summary["cancelled"])
        self.assertEqual(summary["ok"], 2)

    def test_engine_is_quiet(self):
        self.assertTrue(service.engine.QUIET)


@unittest.skipUnless(__import__("importlib").util.find_spec("watchdog"), "watchdog not installed")
class FolderWatcherTests(TempFileCase):
    def run_watcher(self, action, expect_names):
        got, done = [], threading.Event()

        class Proc:
            def handle(self, path):
                got.append(os.path.basename(path))
                if len(got) >= len(expect_names):
                    done.set()
        w = watcher.FolderWatcher(self._dir.name, Proc())
        w.start()
        self.assertTrue(w.running)
        try:
            time.sleep(0.3)
            action()
            done.wait(8)
        finally:
            w.stop()
        self.assertFalse(w.running)
        return got

    def test_new_file_is_handed_to_processor(self):
        got = self.run_watcher(lambda: self.write("new.exe", b"x"), ["new.exe"])
        self.assertIn("new.exe", got)

    def test_renamed_download_is_detected(self):
        partial = self.write("dl.exe.crdownload", b"x")

        def rename():
            os.replace(partial, os.path.join(self._dir.name, "dl.exe"))
        got = self.run_watcher(rename, ["dl.exe"])
        self.assertIn("dl.exe", got)

    def test_invalid_folder_and_double_stop(self):
        with self.assertRaises(RuntimeError):
            watcher.FolderWatcher("/no/such/folder", mock.Mock()).start()
        w = watcher.FolderWatcher(self._dir.name, mock.Mock())
        w.stop()  # stopping a never-started watcher is harmless

    def test_async_stop_does_not_wait_for_os_observer(self):
        stopped, joined = threading.Event(), threading.Event()

        class SlowObserver:
            def stop(self):
                stopped.set()

            def join(self, timeout=None):
                time.sleep(0.15)
                joined.set()

        w = watcher.FolderWatcher(self._dir.name, mock.Mock())
        w._observer = SlowObserver()
        start = time.monotonic()
        w.stop(wait=False)
        self.assertLess(time.monotonic() - start, 0.05)
        self.assertTrue(stopped.is_set())
        self.assertFalse(joined.is_set())

    def test_processor_exception_does_not_kill_worker(self):
        calls, done = [], threading.Event()

        class Proc:
            def handle(self, path):
                calls.append(path)
                if len(calls) == 1:
                    raise RuntimeError("boom")
                done.set()
        w = watcher.FolderWatcher(self._dir.name, Proc())
        w.start()
        try:
            time.sleep(0.3)
            self.write("one.bin", b"1")
            time.sleep(0.5)
            self.write("two.bin", b"2")
            self.assertTrue(done.wait(8))
        finally:
            w.stop()


if __name__ == "__main__":
    unittest.main()


class ViewModelTests(unittest.TestCase):
    def test_row_info_and_short_verdict(self):
        from ryzage_gui.core import viewmodel as vm
        self.assertEqual(vm.short_verdict("NO INDICATORS FOUND (not a guarantee)"), "NO INDICATORS FOUND")
        info = vm.row_info(fake_report("C:\\Users\\me\\bad.exe"))
        self.assertEqual((info["filename"], info["score"], info["verdict"]), ("bad.exe", 50, "HIGH"))
        self.assertRegex(info["when"], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")

    def test_texts_render_for_pe_and_non_pe(self):
        from ryzage_gui.core import viewmodel as vm
        pe_report = fake_report()
        pe_report["pe_analysis"].update({"valid_pe": True, "signature_present": False, "num_sections": 2,
                                         "suspicious_imports": [{"function": "VirtualAllocEx", "family": "injection",
                                                                 "reason": "r"}], "packers": ["UPX"]})
        text = vm.format_pe_text(pe_report)
        self.assertIn("VirtualAllocEx", text)
        self.assertIn("UPX", text)
        self.assertIn("Not a PE", vm.format_pe_text({"pe_analysis": {"valid_pe": False}}))
        self.assertIn("not a verdict", vm.format_findings(fake_report()))
        self.assertIn("hxxp://evil[.]top/a", vm.format_ioc_text(fake_report()))
        self.assertIn("SHA-256", vm.format_file_details(fake_report()))

    def test_yara_rows_and_error_row(self):
        from ryzage_gui.core import viewmodel as vm
        self.assertEqual(vm.yara_rows(fake_report())[0][1], "HIGH")
        rows = vm.yara_rows({"yara_analysis": {"error": "yara-python is not installed"}})
        self.assertIn("not installed", rows[0][3])

    def test_history_row_info(self):
        from ryzage_gui.core import viewmodel as vm
        info = vm.history_row_info({"verdict": "HIGH", "score": 55, "filename": "a.exe", "path": "/x/a.exe",
                                    "kind": "pe", "sha256": "ab", "scanned_at": "2026-10-01T10:00:00+00:00"})
        self.assertEqual(info["score"], 55)


class ProfileAndLocationSettingsTests(IsolatedHome):
    def test_profile_and_locations_roundtrip(self):
        s = settings.load()
        s.user_name, s.onboarded, s.schedule_value, s.schedule_unit = "  Aravind  ", True, 12, "hours"
        s.locations = [{"path": "/home/a/Downloads", "mode": "both"}, {"path": "/media/usb", "mode": "scheduled"}]
        s.splitter_sizes = [520, 700]
        settings.save(s)
        loaded = settings.load()
        self.assertEqual((loaded.user_name, loaded.onboarded, loaded.schedule_hours), ("Aravind", True, 12))
        self.assertEqual([l["mode"] for l in loaded.locations], ["both", "scheduled"])
        self.assertEqual(loaded.splitter_sizes, [520, 700])

    def test_bad_locations_are_cleaned(self):
        cleaned = settings.clean_locations([
            {"path": "/a", "mode": "realtime"}, {"path": "/a", "mode": "both"}, {"path": "", "mode": "both"},
            {"path": "/b", "mode": "nonsense"}, "junk", {"mode": "both"}, {"path": 5}])
        self.assertEqual(cleaned, [{"path": "/a", "mode": "realtime", "paused": False, "hold_new": False}, {"path": "/b", "mode": "realtime", "paused": False, "hold_new": False}])
        self.assertEqual(settings.clean_locations("nope"), [])

    def test_invalid_splitter_and_schedule_fall_back(self):
        with open(paths.settings_file(), "w", encoding="utf-8") as fh:
            json.dump({"splitter_sizes": [5, "x"], "schedule_hours": 100000, "last_runs": {"a": "x", "b": 3}}, fh)
        s = settings.load()
        self.assertEqual(s.splitter_sizes, [])
        self.assertEqual(s.schedule_hours, 168)
        self.assertEqual(s.last_runs, {"b": 3.0})


class DrivesTests(unittest.TestCase):
    MOUNTS = ("/dev/sda2 / ext4 rw 0 0\nproc /proc proc rw 0 0\ntmpfs /run tmpfs rw 0 0\n"
              "/dev/sdb1 /media/user/MY\\040USB vfat rw 0 0\n/dev/sdc1 /mnt/data ntfs rw 0 0\n"
              "/dev/loop3 /snap/core/1 squashfs ro 0 0\nsysfs /sys sysfs rw 0 0\n")

    def test_linux_mounts_are_filtered(self):
        from ryzage_gui.core import drives
        found = drives._linux_drives(self.MOUNTS)
        self.assertEqual([(d["path"], d["kind"]) for d in found],
                         [("/", "system"), ("/media/user/MY USB", "removable"), ("/mnt/data", "fixed")])

    def test_list_drives_never_raises_and_quick_folders_exist(self):
        from ryzage_gui.core import drives
        self.assertIsInstance(drives.list_drives(), list)
        for folder in drives.quick_folders():
            self.assertTrue(os.path.isdir(folder["path"]))
        self.assertTrue(drives.is_drive_root("/") or os.name == "nt")
        self.assertFalse(drives.is_drive_root(os.path.expanduser("~")))


class IncrementalScanTests(TempFileCase):
    def test_seen_cache(self):
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        self.assertFalse(store.is_unchanged("/a", 10, 5.0))
        store.remember("/a", 10, 5.0)
        self.assertTrue(store.is_unchanged("/a", 10, 5.0))
        self.assertFalse(store.is_unchanged("/a", 11, 5.0))    # size changed
        self.assertFalse(store.is_unchanged("/a", 10, 6.0))    # modified
        store.clear()
        self.assertFalse(store.is_unchanged("/a", 10, 5.0))

    def test_scan_skips_unchanged_files(self):
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        self.write("a.txt", b"hello")
        self.write("b.txt", b"world")

        def skip(path):
            st = os.stat(path)
            return store.is_unchanged(path, st.st_size, st.st_mtime)

        def remember(report):
            st = os.stat(report["file"])
            store.remember(report["file"], st.st_size, st.st_mtime)
        first = service.scan_files([self._dir.name], skip=skip, on_result=remember)
        self.assertEqual((first["ok"], first["skipped"]), (2, 0))
        second = service.scan_files([self._dir.name], skip=skip)
        self.assertEqual((second["ok"], second["skipped"]), (0, 2))
        self.write("a.txt", b"hello changed")
        third = service.scan_files([self._dir.name], skip=skip)
        self.assertEqual((third["ok"], third["skipped"]), (1, 1))


class MonitorTests(TempFileCase):
    def test_due_locations(self):
        from ryzage_gui.core.monitor import due_locations
        locs = [{"path": "a", "mode": "scheduled"}, {"path": "b", "mode": "realtime"},
                {"path": "c", "mode": "both"}, {"path": "d", "mode": "both"}]
        due = due_locations(locs, {"c": 1000.0, "d": 1000.0 - 3 * 3600}, now=1000.0 + 3600,
                            interval_seconds=2 * 3600)
        self.assertEqual([l["path"] for l in due], ["a", "d"])   # never ran, and overdue; realtime-only never

    @unittest.skipUnless(__import__("importlib").util.find_spec("watchdog"), "watchdog not installed")
    def test_manager_watches_reports_status_and_stops(self):
        from ryzage_gui.core.monitor import MonitorManager
        got, done = [], threading.Event()

        class Proc:
            def handle(self, path):
                got.append(os.path.basename(path)); done.set()
        mgr = MonitorManager(lambda loc: Proc())
        self.addCleanup(mgr.stop_all)
        missing = os.path.join(self._dir.name, "gone")
        locs = [{"path": self._dir.name, "mode": "realtime"}, {"path": missing, "mode": "both"},
                {"path": tempfile.gettempdir(), "mode": "scheduled"}]
        status = mgr.apply(locs)
        self.assertEqual(status[self._dir.name][0], "watching")
        self.assertEqual(status[missing][0], "missing")
        self.assertEqual(status[tempfile.gettempdir()][0], "scheduled")
        time.sleep(0.3)
        self.write("new.exe", b"x")
        self.assertTrue(done.wait(8))
        self.assertEqual(mgr.statuses(locs, enabled=False)[self._dir.name][0], "paused")
        mgr.apply(locs, enabled=False)
        self.assertEqual(mgr.statuses(locs)[self._dir.name][0], "paused")   # watcher stopped
        mgr.apply([])
        self.assertFalse(mgr._watchers)
