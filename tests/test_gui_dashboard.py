import datetime
import os
import stat
import tempfile
import unittest
from unittest import mock

from ryzage_gui.core import attack, dashboard, drives, quarantine, settings, viewmodel
from ryzage_gui.core.history import HistoryStore
from ryzage_gui.core.monitor import MonitorManager, due_locations
from tests.test_analyzers import TempFileCase
from tests.test_gui_core import IsolatedHome

NOW = datetime.datetime.now().astimezone().replace(hour=12, minute=0, second=0, microsecond=0)


def report(name="a.exe", verdict="HIGH", score=50, sha=None, path=None, attacks=(), evidence=None, vt=None):
    return {
        "file": path or "/tmp/" + name, "file_info": {"kind": "pe"},
        "hashes": {"sha256": sha if sha is not None else (name.encode().hex() * 8)[:64]},
        "yara_analysis": {"matches": [{"rule": "R" + a, "severity": "high", "attack": a, "description": "d"} for a in attacks]},
        "virustotal": vt or {"checked": False, "note": "VT lookup skipped (use --vt)"},
        "risk_assessment": {"score": score, "max_score": 100, "verdict": verdict, "reasons": [], "notes": [],
                            "breakdown": {"packing": 5, "capabilities": 10, "network": 0, "provenance": 3, "virustotal": 0},
                            "caps": {"packing": 25, "capabilities": 45, "network": 5, "provenance": 10, "virustotal": 15},
                            "evidence": evidence if evidence is not None else []},
    }


class VerdictBucketTests(unittest.TestCase):
    def test_buckets(self):
        for text, bucket in (("CRITICAL", "CRITICAL"), ("HIGH", "HIGH"), ("MEDIUM", "MEDIUM"), ("LOW", "LOW"),
                             ("NO INDICATORS FOUND (not a guarantee)", "CLEAN"), ("TEST FILE (EICAR)", "TEST")):
            self.assertEqual(dashboard.verdict_bucket(text), bucket)


class HistoryFilterTests(unittest.TestCase):
    """The History page verdict filter, end to end against the store."""

    def setUp(self):
        self.store = HistoryStore(":memory:")
        self.addCleanup(self.store.close)
        for i, v in enumerate(["CRITICAL", "HIGH", "HIGH", "MEDIUM", "LOW", "LOW", "LOW",
                               "NO INDICATORS FOUND (not a guarantee)", "TEST FILE (EICAR)"]):
            self.store.add(report("f{}.exe".format(i), v, 10, sha="%064x" % i))

    def test_every_filter_returns_exactly_its_verdicts(self):
        expected = {"All verdicts": 9, "Critical": 1, "High": 2, "Medium": 1, "Low": 3, "No indicators": 1, "Test file": 1}
        for label, prefix in dashboard.VERDICT_FILTERS:
            rows = self.store.list(verdict=prefix)
            self.assertEqual(len(rows), expected[label], label)
            if prefix:
                self.assertTrue(all(r["verdict"].startswith(prefix) for r in rows), label)

    def test_filter_combines_with_search(self):
        self.assertEqual([r["filename"] for r in self.store.list(search="f1", verdict="HIGH")], ["f1.exe"])
        self.assertEqual(self.store.list(search="f0", verdict="HIGH"), [])

    def test_filter_labels_match_dropdown_order(self):
        self.assertEqual([l for l, _ in dashboard.VERDICT_FILTERS][:3], ["All verdicts", "Critical", "High"])


class StatsTests(unittest.TestCase):
    def setUp(self):
        self.store = HistoryStore(":memory:")
        self.addCleanup(self.store.close)

    def test_verdict_counts_with_window(self):
        self.store.add(report("a.exe", "HIGH"), when=NOW)
        self.store.add(report("b.exe", "HIGH"), when=NOW - datetime.timedelta(days=2))
        self.store.add(report("c.exe", "LOW"), when=NOW - datetime.timedelta(days=40))
        self.store.add(report("d.exe", "NO INDICATORS FOUND (not a guarantee)"), when=NOW)
        self.assertEqual(self.store.verdict_counts(), {"HIGH": 2, "LOW": 1, "CLEAN": 1})
        self.assertEqual(self.store.verdict_counts(since=NOW - datetime.timedelta(days=30)), {"HIGH": 2, "CLEAN": 1})

    def test_daily_counts_exact(self):
        plan = {0: ["HIGH", "LOW", "CRITICAL"], 1: [], 2: ["MEDIUM"], 6: ["HIGH"], 7: ["HIGH"]}  # day 7 is outside the window
        for days_ago, verdicts in plan.items():
            for i, v in enumerate(verdicts):
                self.store.add(report("x{}{}.exe".format(days_ago, i), v), when=NOW - datetime.timedelta(days=days_ago))
        trend = self.store.daily_counts(days=7, today=NOW.date())
        self.assertEqual(len(trend), 7)
        self.assertEqual(trend[-1], {"date": NOW.date(), "total": 3, "high": 2})       # today: HIGH+CRITICAL
        self.assertEqual(trend[-2]["total"], 0)
        self.assertEqual((trend[-3]["total"], trend[-3]["high"]), (1, 0))
        self.assertEqual((trend[0]["total"], trend[0]["high"]), (1, 1))                 # 6 days ago
        self.assertEqual(sum(d["total"] for d in trend), 5)                              # the 7-days-ago scan is excluded
        self.assertEqual([d["date"] for d in trend], sorted(d["date"] for d in trend))

    def test_top_techniques_counts_names_and_cleanup(self):
        a = self.store.add(report("a.exe", attacks=["T1055", "T1027.002"]), when=NOW)
        self.store.add(report("b.exe", attacks=["T1055"]), when=NOW)
        self.store.add(report("c.exe", attacks=["T1486", "T1486"]), when=NOW)              # duplicates counted once per scan
        self.store.add(report("old.exe", attacks=["T1486"]), when=NOW - datetime.timedelta(days=90))
        top = dict(self.store.top_techniques())
        self.assertEqual(top, {"T1055": 2, "T1027.002": 1, "T1486": 2})
        recent = dict(self.store.top_techniques(since=NOW - datetime.timedelta(days=30)))
        self.assertEqual(recent["T1486"], 1)
        self.assertEqual(self.store.top_techniques(limit=1)[0][1], 2)
        self.assertEqual(attack.technique_name("T1055"), "Process injection")
        self.assertEqual(attack.technique_name("T9999"), "Unlisted technique")
        self.store.delete([a])
        self.assertNotIn("T1027.002", dict(self.store.top_techniques()))

    def test_vt_usage_counts_per_day(self):
        _, yesterday = datetime.date.today(), datetime.date.today() - datetime.timedelta(days=1)
        self.assertEqual(self.store.vt_today(), 0)
        self.store.record_vt_lookup()
        self.store.record_vt_lookup()
        self.store.record_vt_lookup(day=yesterday, n=7)
        self.assertEqual(self.store.vt_today(), 2)
        self.assertEqual(self.store.vt_today(yesterday), 7)


class AttentionAndTrustTests(IsolatedHome, TempFileCase):
    def setUp(self):
        IsolatedHome.setUp(self)
        TempFileCase.setUp(self)
        self.store = HistoryStore(":memory:")
        self.addCleanup(self.store.close)

    def test_attention_dedupes_filters_and_checks_files(self):
        real = self.write("bad.exe", b"x")
        gone = os.path.join(self._dir.name, "deleted.exe")
        self.store.add(report("old", "HIGH", 50, sha="a" * 64, path=real), when=NOW - datetime.timedelta(hours=2))
        self.store.add(report("new", "CRITICAL", 80, sha="a" * 64, path=real), when=NOW)       # same file again
        self.store.add(report("low", "LOW", 10, sha="b" * 64, path=real))
        self.store.add(report("trust", "HIGH", 55, sha="c" * 64, path=real))
        self.store.add(report("gone", "HIGH", 55, sha="d" * 64, path=gone))
        self.store.trust("c" * 64, "trust")
        rows = self.store.attention_candidates()
        self.assertEqual([(r["sha256"][0], r["verdict"]) for r in rows], [("d", "HIGH"), ("a", "CRITICAL")])   # newest first, deduped
        shown = dashboard.build(self.store, settings.Settings(), {})["attention"]
        self.assertEqual([r["sha256"][0] for r in shown], ["a"])                                           # missing file dropped

    def test_attention_limit_is_six(self):
        real = self.write("bad.exe", b"x")
        for i in range(9):
            self.store.add(report("f%d" % i, "HIGH", 50, sha="%064x" % i, path=real))
        self.assertEqual(len(dashboard.build(self.store, settings.Settings(), {})["attention"]), 6)

    def test_trusted_crud(self):
        self.assertFalse(self.store.is_trusted(None))
        self.store.trust("e" * 64, "tool.exe")
        self.store.trust("e" * 64, "tool.exe")                    # idempotent
        self.assertTrue(self.store.is_trusted("e" * 64))
        self.assertEqual(len(self.store.trusted_list()), 1)
        self.store.untrust("e" * 64)
        self.assertFalse(self.store.is_trusted("e" * 64))


class QuarantineTests(IsolatedHome, TempFileCase):
    def setUp(self):
        IsolatedHome.setUp(self)
        TempFileCase.setUp(self)
        self.store = HistoryStore(":memory:")
        self.addCleanup(self.store.close)

    def scanned(self, name="evil.exe", data=b"MZ evil"):
        import hashlib
        path = self.write(name, data)
        return report(name, "HIGH", 60, sha=hashlib.sha256(data).hexdigest(), path=path)

    def test_quarantine_moves_file_records_it_and_hides_it_from_attention(self):
        rep = self.scanned()
        self.store.add(rep)
        qid = quarantine.quarantine_file(self.store, rep)
        self.assertFalse(os.path.exists(rep["file"]))
        row = self.store.get_quarantine(qid)
        self.assertTrue(os.path.isfile(row["stored_path"]))
        self.assertTrue(row["stored_path"].endswith(".quar"))
        self.assertEqual(os.path.getsize(row["stored_path"]), 7)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(row["stored_path"]).st_mode), 0o400)
        self.assertEqual(self.store.attention_candidates(), [])
        self.assertEqual(dashboard.build(self.store, settings.Settings(), {})["quarantine_count"], 1)

    def test_refuses_changed_missing_and_unhashed_files(self):
        rep = self.scanned()
        with open(rep["file"], "ab") as fh:
            fh.write(b"tampered")
        with self.assertRaisesRegex(quarantine.QuarantineError, "changed"):
            quarantine.quarantine_file(self.store, rep)
        self.assertTrue(os.path.exists(rep["file"]))                                 # untouched
        os.remove(rep["file"])
        with self.assertRaisesRegex(quarantine.QuarantineError, "no longer exists"):
            quarantine.quarantine_file(self.store, rep)
        rep["hashes"]["sha256"] = None
        with self.assertRaisesRegex(quarantine.QuarantineError, "hash"):
            quarantine.quarantine_file(self.store, rep)
        self.assertEqual(self.store.quarantine_list(), [])

    def test_restore_returns_file_and_never_overwrites(self):
        rep = self.scanned()
        qid = quarantine.quarantine_file(self.store, rep)
        self.write("evil.exe", b"a different file now lives here")
        target = quarantine.restore(self.store, qid)
        self.assertTrue(target.endswith("evil (restored).exe"))
        with open(rep["file"], "rb") as fh:
            self.assertEqual(fh.read(), b"a different file now lives here")           # not overwritten
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(), b"MZ evil")
        self.assertEqual(self.store.quarantine_list(), [])
        with self.assertRaises(quarantine.QuarantineError):
            quarantine.restore(self.store, qid)                                        # record is gone

    def test_restore_fails_cleanly_if_original_folder_is_gone(self):
        sub = os.path.join(self._dir.name, "sub")
        os.makedirs(sub)
        rep = self.scanned("sub/evil.exe")
        qid = quarantine.quarantine_file(self.store, rep)
        os.rmdir(sub)
        with self.assertRaisesRegex(quarantine.QuarantineError, "folder no longer exists"):
            quarantine.restore(self.store, qid)
        self.assertEqual(len(self.store.quarantine_list()), 1)                         # still safely in the vault

    def test_delete_permanently(self):
        rep = self.scanned()
        qid = quarantine.quarantine_file(self.store, rep)
        stored = self.store.get_quarantine(qid)["stored_path"]
        quarantine.delete_permanently(self.store, qid)
        self.assertFalse(os.path.exists(stored))
        self.assertEqual(self.store.quarantine_list(), [])


class BuildTests(unittest.TestCase):
    def test_build_shapes_and_numbers(self):
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        store.add(report("a.exe", "HIGH", attacks=["T1055"]), when=NOW)
        store.add(report("b.exe", "LOW"), when=NOW)
        store.record_vt_lookup()
        store.trust("f" * 64, "x")
        data = dashboard.build(store, settings.Settings(), {}, now=NOW.timestamp(), check_files=False)
        self.assertEqual(data["counts"], {"HIGH": 1, "LOW": 1})
        self.assertEqual(data["trend"][-1]["total"], 2)
        self.assertEqual(data["techniques"], [{"id": "T1055", "name": "Process injection", "count": 1}])
        self.assertEqual((data["vt"]["used"], data["vt"]["limit"]), (1, 500))
        self.assertEqual((data["trusted_count"], data["quarantine_count"]), (1, 0))
        self.assertEqual(len(data["recent"]), 2)
        self.assertEqual(data["recent"][0]["filename"], "b.exe")                       # newest id first


class ProtectionTests(IsolatedHome, TempFileCase):
    def setUp(self):
        IsolatedHome.setUp(self)
        TempFileCase.setUp(self)

    def cfg(self, locations, **kw):
        s = settings.Settings(locations=settings.clean_locations(locations), **kw)
        return s

    def test_summary_states_and_next_scan(self):
        now = 1_000_000.0
        d = self.write("x", b"1") and self._dir.name
        self.assertEqual(dashboard.protection_summary(self.cfg([]), {}, None, now)["state"], "none")
        s = self.cfg([{"path": d, "mode": "realtime"}, {"path": "/s", "mode": "scheduled"}], schedule_hours=2)
        st = {d: ("watching", ""), "/s": ("scheduled", "")}
        summary = dashboard.protection_summary(s, st, "2026-10-01T00:00:00+00:00", now)
        self.assertEqual((summary["state"], summary["watching"], summary["realtime"], summary["scheduled"]), ("on", 1, 1, 1))
        self.assertTrue(summary["next_is_due"])                                        # scheduled location never ran
        s.last_runs["/s"] = now - 3600
        summary = dashboard.protection_summary(s, st, None, now)
        self.assertEqual(summary["next_scheduled"], now - 3600 + 7200)
        self.assertFalse(summary["next_is_due"])
        s.protection_enabled = False
        self.assertEqual(dashboard.protection_summary(s, st, None, now)["state"], "paused")
        self.assertIsNone(dashboard.protection_summary(s, st, None, now)["next_scheduled"])

    def test_partial_when_one_location_missing_or_paused(self):
        s = self.cfg([{"path": "/a", "mode": "realtime"}, {"path": "/b", "mode": "realtime", "paused": True}])
        st = {"/a": ("watching", ""), "/b": ("paused", "")}
        summary = dashboard.protection_summary(s, st, None, 0)
        self.assertEqual((summary["state"], summary["paused"]), ("partial", 1))
        st = {"/a": ("watching", ""), "/b": ("missing", "gone")}
        self.assertEqual(dashboard.protection_summary(s, st, None, 0)["problems"], ["/b"])


class PerLocationPauseTests(IsolatedHome, TempFileCase):
    def setUp(self):
        IsolatedHome.setUp(self)
        TempFileCase.setUp(self)

    def test_clean_locations_keeps_pause_flag(self):
        cleaned = settings.clean_locations([{"path": "/a", "mode": "both", "paused": True}, {"path": "/b", "paused": "yes"}])
        self.assertEqual([(c["path"], c["paused"]) for c in cleaned], [("/a", True), ("/b", False)])

    def test_paused_locations_are_not_scheduled(self):
        locs = [{"path": "a", "mode": "scheduled", "paused": True}, {"path": "b", "mode": "both"}]
        self.assertEqual([l["path"] for l in due_locations(locs, {}, 0, 3600)], ["b"])

    @unittest.skipUnless(__import__("importlib").util.find_spec("watchdog"), "watchdog not installed")
    def test_pausing_one_location_stops_only_that_watcher(self):
        import threading
        a, b = self._dir.name, tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(b, ignore_errors=True))
        got, event = [], threading.Event()

        class Proc:
            def handle(self, path):
                got.append(path); event.set()
        mgr = MonitorManager(lambda loc: Proc())
        self.addCleanup(mgr.stop_all)
        locs = [{"path": a, "mode": "realtime", "paused": False}, {"path": b, "mode": "realtime", "paused": False}]
        self.assertEqual({p: s[0] for p, s in mgr.apply(locs).items()}, {a: "watching", b: "watching"})
        locs[0]["paused"] = True
        status = mgr.apply(locs)
        self.assertEqual((status[a][0], status[b][0]), ("paused", "watching"))
        self.assertEqual(set(mgr._watchers), {b})
        import time
        time.sleep(0.3)
        self.write("ignored.exe", b"x")                                                # in paused folder
        with open(os.path.join(b, "seen.exe"), "wb") as fh:
            fh.write(b"x")
        self.assertTrue(event.wait(8))
        time.sleep(0.5)
        self.assertEqual(sorted(set(os.path.basename(p) for p in got)), ["seen.exe"])   # Windows may report create + modify; the real processor drops duplicates
        locs[0]["paused"] = False
        self.assertEqual(mgr.apply(locs)[a][0], "watching")                           # resume works
        self.assertEqual(mgr.statuses(locs, enabled=False)[b][1], "All protection is paused")


class DrivesAndBreakdownTests(unittest.TestCase):
    def test_removable_filter(self):
        fake = [{"path": "/", "kind": "system", "label": ""}, {"path": tempfile.gettempdir(), "kind": "removable", "label": ""},
                {"path": "/definitely/not/mounted", "kind": "removable", "label": ""}]
        with mock.patch.object(drives, "list_drives", return_value=fake):
            self.assertEqual([d["path"] for d in drives.removable_drives()], [tempfile.gettempdir()])

    def test_breakdown_details_lists_the_evidence_behind_each_score(self):
        ev = [{"family": "injection", "bucket": "capabilities", "points": 15, "sources": ["imports", "yara"],
               "labels": ["Injection API chain: VirtualAllocEx, WriteProcessMemory"]},
              {"family": "packer_signature", "bucket": "packing", "points": 8, "sources": ["pe_sections"], "labels": ["upx0 (UPX)"]}]
        details = {d["key"]: d for d in viewmodel.breakdown_details(report(evidence=ev))}
        self.assertEqual(list(details), ["packing", "capabilities", "network", "provenance", "virustotal"])
        self.assertIn("VirtualAllocEx", details["capabilities"]["lines"][0])
        self.assertIn("imports, yara", details["capabilities"]["lines"][0])
        self.assertIn("upx0", details["packing"]["lines"][0])
        self.assertEqual(details["network"]["lines"], ["Nothing detected in this category."])
        self.assertEqual((details["capabilities"]["points"], details["capabilities"]["cap"]), (10, 45))
        self.assertIn("skipped", details["virustotal"]["lines"][0])
        vt = {"checked": True, "malicious": 40, "total_engines": 70, "threat_label": "trojan.x", "permalink": "https://vt/x"}
        lines = [d for d in viewmodel.breakdown_details(report(vt=vt)) if d["key"] == "virustotal"][0]["lines"]
        self.assertEqual(lines[0], "40/70 engines flag this hash as malicious.")
        self.assertEqual(len(lines), 3)

    def test_old_reports_without_evidence_do_not_crash(self):
        rep = report()
        del rep["risk_assessment"]["evidence"]
        self.assertIn("older version", viewmodel.breakdown_details(rep)[0]["lines"][0])


if __name__ == "__main__":
    unittest.main()


class TimeAndQuickTests(unittest.TestCase):
    def test_relative_time(self):
        now = datetime.datetime(2026, 10, 2, 15, 0, tzinfo=datetime.timezone.utc).astimezone()
        iso = lambda delta: (now - delta).astimezone(datetime.timezone.utc).isoformat()
        self.assertEqual(viewmodel.relative_time(iso(datetime.timedelta(seconds=10)), now), "just now")
        self.assertEqual(viewmodel.relative_time(iso(datetime.timedelta(minutes=5)), now), "5 min ago")
        self.assertEqual(viewmodel.relative_time(iso(datetime.timedelta(minutes=125)), now), "2 h ago")
        self.assertEqual(viewmodel.relative_time(iso(datetime.timedelta(days=1)), now), "yesterday")
        self.assertRegex(viewmodel.relative_time(iso(datetime.timedelta(days=10)), now), r"^\d\d \w{3}$")
        self.assertEqual(viewmodel.relative_time(None, now), "")
        self.assertEqual(viewmodel.relative_time(iso(datetime.timedelta(seconds=-30)), now), "just now")

    def test_relative_future(self):
        self.assertEqual(viewmodel.relative_future(100, 200), "due now")
        self.assertEqual(viewmodel.relative_future(1000 + 1500, 1000), "in 25 min")
        self.assertEqual(viewmodel.relative_future(1000 + 3 * 3600, 1000), "in 3 h")
        self.assertEqual(viewmodel.relative_future(1000 + 2 * 86400 + 5, 1000), "in 2 days")

    def test_quick_actions_only_offer_real_paused_aware_targets(self):
        real, other = tempfile.mkdtemp(), tempfile.mkdtemp()
        self.addCleanup(lambda: [__import__("shutil").rmtree(d, ignore_errors=True) for d in (real, other)])
        s = settings.Settings(locations=settings.clean_locations([
            {"path": real, "mode": "realtime"}, {"path": other, "mode": "both", "paused": True},
            {"path": "/not/there", "mode": "scheduled"}]))
        with mock.patch.object(drives, "removable_drives", return_value=[{"path": "/media/usb"}]):
            quick = dashboard.quick_actions(s)
        self.assertEqual(quick["protected"], [real])
        self.assertEqual(quick["removable"], ["/media/usb"])


class SafeFsTests(unittest.TestCase):
    def setUp(self):
        from ryzage_gui.core import safefs
        self.safefs = safefs
        safefs.reset()
        self.addCleanup(safefs.reset)

    def test_normal_paths_work(self):
        self.assertTrue(self.safefs.isdir(tempfile.gettempdir()))
        self.assertFalse(self.safefs.isdir("/definitely/not/here"))
        self.assertTrue(self.safefs.exists(tempfile.gettempdir()))

    def test_a_hanging_share_cannot_freeze_the_caller(self):
        import time
        real = os.path.isdir

        def hang(path):
            if path == "//dead/share":
                time.sleep(3)
            return real(path)
        with mock.patch.object(os.path, "isdir", hang):
            start = time.monotonic()
            self.assertFalse(self.safefs.isdir("//dead/share", timeout=0.2))
            self.assertLess(time.monotonic() - start, 1.0)
            self.assertTrue(self.safefs.is_unresponsive("//dead/share"))
            start = time.monotonic()                                         # remembered: instant, no new thread
            threads = threading.active_count()
            for _ in range(50):
                self.assertFalse(self.safefs.isdir("//dead/share", timeout=0.2))
            self.assertLess(time.monotonic() - start, 0.2)
            self.assertLessEqual(threading.active_count(), threads)
            self.assertTrue(self.safefs.isdir(tempfile.gettempdir()))          # other paths unaffected

    def test_monitor_reports_unresponsive_location_as_missing_without_blocking(self):
        import time
        from ryzage_gui.core import monitor
        real = os.path.isdir
        with mock.patch.object(os.path, "isdir", lambda p: time.sleep(3) if p == "//dead/share" else real(p)), \
                mock.patch.object(self.safefs, "TIMEOUT", 0.2):
            mgr = monitor.MonitorManager(lambda loc: mock.Mock())
            start = time.monotonic()
            status = mgr.apply([{"path": "//dead/share", "mode": "realtime", "paused": False}])
            self.assertLess(time.monotonic() - start, 1.5)
        self.assertEqual(status["//dead/share"][0], "missing")
        self.assertIn("not responding", status["//dead/share"][1])


import threading  # noqa: E402  (used by SafeFsTests)


class FilterChipAndAttackTests(unittest.TestCase):
    def test_chip_counts_match_what_each_filter_actually_lists(self):
        """The number printed on a History chip must equal the rows that chip shows."""
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        rnd = __import__("random").Random(9)
        verdicts = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NO INDICATORS FOUND (not a guarantee)", "TEST FILE (EICAR)"]
        for i in range(300):
            store.add(report("f%d.exe" % i, rnd.choice(verdicts), 10, sha="%064x" % i))
        counts = store.verdict_counts()
        for label, prefix in dashboard.VERDICT_FILTERS:
            bucket = dashboard.FILTER_BUCKET[prefix]
            expected = store.count() if bucket is None else counts.get(bucket, 0)
            self.assertEqual(len(store.list(verdict=prefix, limit=10_000)), expected, label)
        self.assertEqual(sum(counts.values()), 300)

    def test_every_filter_prefix_maps_to_a_bucket(self):
        for _, prefix in dashboard.VERDICT_FILTERS:
            self.assertIn(prefix, dashboard.FILTER_BUCKET)

    def test_attack_tab_text(self):
        rep = report(attacks=["T1055", "T1486"])
        text = viewmodel.format_attack_text(rep)
        self.assertIn("T1055", text)
        self.assertIn("Process injection", text)
        self.assertIn("Data encrypted for impact", text)
        self.assertIn("RT1055", text)                                  # the rule that implied it
        empty = viewmodel.format_attack_text(report())
        self.assertIn("No MITRE ATT&CK techniques", empty)

    def test_attention_total_counts_beyond_the_six_shown(self):
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        for i in range(9):
            store.add(report("f%d.exe" % i, "HIGH", 50, sha="%064x" % i))
        data = dashboard.build(store, settings.Settings(), {}, check_files=False)
        self.assertEqual((len(data["attention"]), data["attention_total"]), (6, 9))
