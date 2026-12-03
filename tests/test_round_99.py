"""Round 2.38.99: hold-on-arrival, update check, notifications. The logic runs for real here; Qt parts are source checks."""

import ast
import io
import json
import os
import shutil
import tempfile
import unittest

os.environ.setdefault("RYZAGE_HOME", tempfile.mkdtemp(prefix="sg_test_"))

from ryzage_gui.core import arrival, history, settings as settings_mod, updates   # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def source(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def make_report(path, sha, verdict, score=0):
    return {"file": path, "hashes": {"sha256": sha}, "risk_assessment": {"verdict": verdict, "score": score, "max_score": 100}}


class ArrivalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sg_arr_")
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(self.home)
        self._old = os.environ.get("RYZAGE_HOME")
        os.environ["RYZAGE_HOME"] = self.home
        self.watched = os.path.join(self.tmp, "Downloads")
        os.makedirs(self.watched)
        self.store = history.HistoryStore(":memory:")
        self.guard = arrival.ArrivalGuard(self.store)

    def tearDown(self):
        self.store.close()
        if self._old is None:
            os.environ.pop("RYZAGE_HOME", None)
        else:
            os.environ["RYZAGE_HOME"] = self._old
        shutil.rmtree(self.tmp, ignore_errors=True)

    def new_file(self, name="setup.exe", data=b"MZ" + b"0" * 50):
        path = os.path.join(self.watched, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def sha(self, path):
        import hashlib
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()

    def test_only_runnable_types_are_held(self):
        for name in ("a.exe", "b.MSI", "c.ps1", "d.lnk", "e.zip", "f.docm"):
            self.assertTrue(arrival.is_runnable(name), name)
        for name in ("a.txt", "b.png", "c.pdf", "d.py", "e.docx", "f.dll"):
            self.assertFalse(arrival.is_runnable(name), name)

    def test_a_document_is_not_taken(self):
        self.assertIsNone(self.guard.take(self.new_file("notes.txt")))

    def test_take_moves_the_file_out_of_its_folder_and_journals_it(self):
        path = self.new_file()
        taken = self.guard.take(path)
        self.assertIsNotNone(taken)
        self.assertFalse(os.path.exists(path))
        self.assertTrue(os.path.isfile(taken["stored"]))
        self.assertEqual(os.path.basename(taken["stored"]), "setup.exe")      # name kept: name-based checks still work
        self.assertEqual(len(self.store.arrivals_list()), 1)

    def test_clean_file_is_put_back_where_it_was(self):
        path = self.new_file()
        sha = self.sha(path)
        taken = self.guard.take(path)
        out = self.guard.finish(taken, make_report("scan-copy", sha, "NO INDICATORS FOUND (not a guarantee)"))
        self.assertEqual(out["status"], "restored")
        self.assertTrue(os.path.isfile(path))
        self.assertEqual(self.store.arrivals_list(), [])
        self.assertFalse(os.path.exists(taken["folder"]))

    def test_low_is_put_back_too(self):
        path = self.new_file()
        taken = self.guard.take(path)
        out = self.guard.finish(taken, make_report("x", self.sha(taken["stored"]), "LOW", 8))
        self.assertEqual(out["status"], "restored")

    def test_medium_and_worse_stay_in_the_vault_as_held(self):
        for verdict in ("MEDIUM", "HIGH", "CRITICAL", "TEST FILE (EICAR)"):
            path = self.new_file("m_{}.exe".format(verdict[:4]), data=b"MZ" + verdict.encode())
            sha = self.sha(path)
            taken = self.guard.take(path)
            out = self.guard.finish(taken, make_report("x", sha, verdict, 60))
            self.assertEqual(out["status"], "held", verdict)
            self.assertFalse(os.path.exists(path), verdict)
        held = self.store.held_list()
        self.assertEqual(len(held), 4)
        self.assertTrue(all(os.path.isfile(r["stored_path"]) for r in held))
        self.assertEqual(self.store.arrivals_list(), [])

    def test_a_trusted_file_is_put_back_even_when_flagged(self):
        path = self.new_file()
        sha = self.sha(path)
        self.store.trust(sha, "setup.exe")
        taken = self.guard.take(path)
        self.assertEqual(self.guard.finish(taken, make_report("x", sha, "HIGH", 60))["status"], "restored")

    def test_report_names_the_real_place_not_the_waiting_copy(self):
        path = self.new_file()
        taken = self.guard.take(path)
        report = make_report(taken["stored"], self.sha(taken["stored"]), "HIGH", 60)
        self.guard.finish(taken, report)
        self.assertEqual(report["file"], path)

    def test_put_back_never_overwrites_a_new_file_of_the_same_name(self):
        path = self.new_file()
        taken = self.guard.take(path)
        other = self.new_file(data=b"MZ-other")
        self.assertIsNotNone(self.guard.put_back(taken))
        with open(other, "rb") as fh:
            self.assertEqual(fh.read(), b"MZ-other")
        self.assertEqual(len([n for n in os.listdir(self.watched) if n.endswith(".exe")]), 2)

    def test_abort_puts_the_file_back(self):
        path = self.new_file()
        taken = self.guard.take(path)
        self.assertTrue(self.guard.abort(taken))
        self.assertTrue(os.path.isfile(path))

    def test_files_left_waiting_are_put_back_at_next_start(self):
        path = self.new_file()
        self.guard.take(path)                                    # the app "dies" here
        self.assertFalse(os.path.exists(path))
        self.assertEqual(arrival.recover(self.store), (1, 0))
        self.assertTrue(os.path.isfile(path))
        self.assertEqual(self.store.arrivals_list(), [])

    def test_recover_forgets_a_record_whose_file_never_moved(self):
        self.store.add_arrival(os.path.join(self.watched, "gone.exe"), os.path.join(self.home, "nope.exe"))
        self.assertEqual(arrival.recover(self.store), (0, 0))
        self.assertEqual(self.store.arrivals_list(), [])

    def test_closing_the_app_puts_waiting_files_back_and_takes_no_more(self):
        path = self.new_file()
        taken = self.guard.take(path)
        try:
            self.assertEqual(arrival.shutdown(self.store), (1, 0))
            self.assertTrue(os.path.isfile(path))
            self.assertIsNone(self.guard.take(path))                 # nothing new is taken while closing
            # a scan that was still running reports back later: it must not duplicate or lose anything
            out = self.guard.finish(taken, make_report("x", self.sha(path), "LOW"))
            self.assertEqual(out["status"], "failed")
            self.assertEqual(len([n for n in os.listdir(self.watched) if n.endswith(".exe")]), 1)
        finally:
            arrival.SHUTTING_DOWN.clear()

    def test_a_burst_of_files_is_not_held(self):
        clock = [0.0]
        guard = arrival.ArrivalGuard(self.store, clock=lambda: clock[0])
        paths_ = [self.new_file("p{}.exe".format(i)) for i in range(arrival.BURST_LIMIT + 3)]
        held = [guard.take(p) for p in paths_]
        self.assertEqual(sum(1 for h in held if h), arrival.BURST_LIMIT)
        self.assertTrue(guard.burst_seen)
        clock[0] = arrival.BURST_WINDOW + 1                      # later: normal again
        self.assertIsNotNone(guard.take(self.new_file("later.exe")))

    def test_system_folders_are_never_touched(self):
        from ryzage_gui.core import quarantine
        orig = quarantine.is_protected_location
        quarantine.is_protected_location = lambda p: True
        try:
            self.assertIsNone(self.guard.take(self.new_file()))
        finally:
            quarantine.is_protected_location = orig

    def test_watch_processor_scans_the_waiting_copy_and_restores(self):
        import main as engine
        path = self.new_file("clean.exe", data=b"MZ" + b"A" * 200)
        seen = {}

        def fake_analyze(p, use_vt=False, max_size_mb=100):
            seen["scanned"] = p
            return make_report(p, self.sha(p), "NO INDICATORS FOUND (not a guarantee)")

        old = engine.analyze_file
        engine.analyze_file = fake_analyze
        try:
            proc = engine.WatchProcessor(console_alerts=False, arrival=self.guard, stable_timeout=2)
            report = proc.handle(path)
        finally:
            engine.analyze_file = old
        self.assertNotEqual(seen["scanned"], path)                # it was scanned away from its folder
        self.assertEqual(report["_arrival"]["status"], "restored")
        self.assertTrue(os.path.isfile(path))                     # and is back


class LocationSettings(unittest.TestCase):
    def test_hold_new_is_kept_and_defaults_off(self):
        out = settings_mod.clean_locations([{"path": "/a", "mode": "realtime", "hold_new": True}, {"path": "/b"}, {"path": "/c", "hold_new": "yes"}])
        self.assertEqual([l["hold_new"] for l in out], [True, False, False])

    def test_update_settings_validate(self):
        s = settings_mod.Settings()
        s.last_update_check, s.update_remind, s.update_available = "x", "no", 5
        s.validate()
        self.assertEqual((s.last_update_check, s.update_remind, s.update_available), (0.0, False, ""))


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def release(tag="v2.40.0", assets=None, body=""):
    return {"tag_name": tag, "html_url": "https://github.com/aravind98jayan/Ryzage/releases/tag/" + tag,
            "assets": assets if assets is not None else [], "body": body}


class UpdateTests(unittest.TestCase):
    def opener_for(self, payload):
        data = json.dumps(payload).encode()
        return lambda request, timeout=0: FakeResponse(data)

    def test_versions(self):
        self.assertTrue(updates.is_newer("2.40.0", "2.38.99"))
        self.assertTrue(updates.is_newer("v2.38.100", "2.38.99"))
        self.assertFalse(updates.is_newer("2.38.99", "2.38.99"))
        self.assertFalse(updates.is_newer("garbage", "2.38.99"))

    def test_newer_release_is_found_with_its_installer_and_checksum(self):
        sha = "a" * 64
        asset = {"name": "Ryzage-Setup-2.40.0.exe", "size": 10, "digest": "sha256:" + sha,
                 "browser_download_url": "https://github.com/aravind98jayan/Ryzage/releases/download/v2.40.0/Ryzage-Setup-2.40.0.exe"}
        result = updates.check("2.38.99", opener=self.opener_for(release(assets=[asset])))
        self.assertTrue(result["ok"] and result["newer"])
        self.assertEqual(result["version"], "2.40.0")
        self.assertEqual(result["installer"]["sha256"], sha)

    def test_checksum_can_come_from_the_release_notes(self):
        sha = "b" * 64
        asset = {"name": "Ryzage-Setup-2.40.0.exe", "browser_download_url": "https://github.com/x/y/releases/download/v/Ryzage-Setup-2.40.0.exe"}
        result = updates.check("2.38.99", opener=self.opener_for(release(assets=[asset], body="SHA-256\n{}  Ryzage-Setup-2.40.0.exe".format(sha))))
        self.assertEqual(result["installer"]["sha256"], sha)

    def test_same_version_is_up_to_date(self):
        result = updates.check("2.40.0", opener=self.opener_for(release()))
        self.assertTrue(result["ok"])
        self.assertFalse(result["newer"])

    def test_offline_gives_a_readable_error_and_never_raises(self):
        def boom(request, timeout=0):
            raise OSError("no network")
        result = updates.check("2.38.99", opener=boom)
        self.assertFalse(result["ok"])
        self.assertIn("internet", result["error"])

    def test_http_errors_are_explained_honestly(self):
        import urllib.error
        def raiser(code):
            def f(request, timeout=0):
                raise urllib.error.HTTPError("https://api.github.com/x", code, "msg", {}, None)
            return f
        no_release = updates.check("2.38.99", opener=raiser(404))
        self.assertTrue(no_release["ok"])
        self.assertFalse(no_release["newer"])
        self.assertTrue(no_release["no_release"])
        self.assertIn("not answering", updates.check("2.38.99", opener=raiser(403))["error"])
        self.assertIn("(500)", updates.check("2.38.99", opener=raiser(500))["error"])
        self.assertIn("internet connection", updates.check("2.38.99", opener=lambda r, timeout=0: (_ for _ in ()).throw(OSError("down")))["error"])

    def test_garbage_from_the_server_is_handled(self):
        for payload in (b"<html>nope</html>", b"[]", b'{"tag_name": "banana"}', b""):
            result = updates.check("2.38.99", opener=lambda r, timeout=0, p=payload: FakeResponse(p))
            self.assertFalse(result["ok"], payload)

    def test_assets_from_other_hosts_are_ignored(self):
        asset = {"name": "Ryzage-Setup-2.40.0.exe", "digest": "sha256:" + "a" * 64, "browser_download_url": "https://evil.example/Ryzage-Setup-2.40.0.exe"}
        self.assertIsNone(updates.pick_installer(release(assets=[asset])))

    def test_download_verifies_the_checksum(self):
        import hashlib
        payload = b"installer-bytes" * 1000
        installer = {"name": "Ryzage-Setup-2.40.0.exe", "url": "https://github.com/a/b/releases/download/v/x.exe",
                     "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
        folder = tempfile.mkdtemp()
        seen = []
        path = updates.download_installer(installer, progress=lambda a, b: seen.append(a), opener=lambda r, timeout=0: FakeResponse(payload), folder=folder)
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), payload)
        self.assertTrue(seen)
        shutil.rmtree(folder, ignore_errors=True)

    def test_a_download_that_does_not_match_is_deleted_and_refused(self):
        folder = tempfile.mkdtemp()
        installer = {"name": "Ryzage-Setup-2.40.0.exe", "url": "https://github.com/a/b/x.exe", "size": 5, "sha256": "c" * 64}
        with self.assertRaises(updates.UpdateError):
            updates.download_installer(installer, opener=lambda r, timeout=0: FakeResponse(b"tampered"), folder=folder)
        self.assertEqual(os.listdir(folder), [])
        shutil.rmtree(folder, ignore_errors=True)

    def test_no_published_checksum_means_no_one_click_install(self):
        with self.assertRaises(updates.UpdateError):
            updates.download_installer({"name": "Ryzage-Setup-2.40.0.exe", "url": "https://github.com/a/b/x.exe", "sha256": ""},
                                       opener=lambda r, timeout=0: FakeResponse(b"x"), folder=tempfile.mkdtemp())

    def test_reminder_after_thirty_days_only(self):
        s = settings_mod.Settings()
        s.update_remind = True                                   # the reminder is opt-in now
        day = 86400
        s.first_run_at = 1000.0
        self.assertFalse(updates.reminder_due(s, now=1000.0 + 29 * day))
        self.assertTrue(updates.reminder_due(s, now=1000.0 + 31 * day))
        s.last_update_check = 1000.0 + 30 * day                  # a check restarts the clock
        self.assertFalse(updates.reminder_due(s, now=1000.0 + 31 * day))
        s.update_snooze_until = 1000.0 + 90 * day
        self.assertFalse(updates.reminder_due(s, now=1000.0 + 70 * day))
        s.update_snooze_until = 0.0
        s.update_remind = False
        self.assertFalse(updates.reminder_due(s, now=1000.0 + 90 * day))


class QtSources(unittest.TestCase):
    FILES = ("ryzage_gui/ui/main_window.py", "ryzage_gui/ui/pages.py", "ryzage_gui/ui/overlay.py",
             "ryzage_gui/ui/workers.py", "ryzage_gui/ui/onboarding.py", "main.py")

    def test_files_parse(self):
        for rel in self.FILES:
            ast.parse(source(rel))

    def test_overlay_has_a_multi_button_choice(self):
        o = source("ryzage_gui/ui/overlay.py")
        self.assertIn("def choose(", o)

    def test_window_wires_arrival_updates_and_notifications(self):
        w = source("ryzage_gui/ui/main_window.py")
        for needle in ("arrival.ArrivalGuard", "arrival.recover", "_arrival_outcome", "_flush_restored", "def _notify",
                       "def _check_updates", "def _offer_update", "def _remind_about_updates", "update_button", "Update now", "arrival.shutdown"):
            self.assertIn(needle, w, needle)

    def test_watch_page_has_the_hold_switch(self):
        p = source("ryzage_gui/ui/pages.py")
        self.assertIn("Hold new files", p)
        self.assertIn('loc["hold_new"]', p)

    def test_changing_the_hold_switch_restarts_the_watchers(self):
        w = source("ryzage_gui/ui/main_window.py")
        self.assertIn("restart=hold_changed", w)

    def test_settings_has_an_updates_card_with_two_buttons(self):
        p = source("ryzage_gui/ui/pages.py")
        for needle in ("Check for updates", "Update now", "Open release page", "30 days"):
            self.assertIn(needle, p, needle)


if __name__ == "__main__":
    unittest.main()
