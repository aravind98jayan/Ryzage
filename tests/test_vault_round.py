"""Hold-first protection, vault expiry, Recycle Bin and the Basic/Pro setting."""

import datetime
import hashlib
import os
import unittest

from ryzage_gui.core import dashboard, hold, quarantine, settings, trash
from ryzage_gui.core.history import HistoryStore
from tests.test_gui_dashboard import IsolatedHome, TempFileCase, report


class Base(IsolatedHome, TempFileCase):
    def setUp(self):
        IsolatedHome.setUp(self)
        TempFileCase.setUp(self)
        self.store = HistoryStore(":memory:")
        self.addCleanup(self.store.close)
        self.cfg = settings.Settings()
        self.binned = []
        original = quarantine._default_send
        quarantine._default_send = lambda: self.fake_send          # never touch the real Recycle Bin from a test
        self.addCleanup(setattr, quarantine, "_default_send", original)

    def fake_send(self, path):
        self.binned.append(path)
        os.remove(path)

    def scanned(self, name="evil.exe", data=b"MZ evil", verdict="HIGH", score=60, folder=None):
        path = self.write(name, data)
        return report(name, verdict, score, sha=hashlib.sha256(data).hexdigest(), path=path)


class HoldTests(Base):
    def test_off_by_default_and_nothing_moves(self):
        rep = self.scanned()
        self.assertFalse(self.cfg.hold_flagged)
        self.assertEqual(hold.hold(self.store, self.cfg, rep)["status"], "skipped")
        self.assertTrue(os.path.exists(rep["file"]))

    def test_holds_at_the_alert_score_the_user_set(self):
        self.cfg.hold_flagged = True
        self.cfg.alert_threshold = 30                      # lower than HIGH: a 35-point file must be held too
        rep = self.scanned(verdict="MEDIUM", score=35)
        self.store.add(rep)
        result = hold.hold(self.store, self.cfg, rep)
        self.assertEqual(result["status"], "held")
        self.assertFalse(os.path.exists(rep["file"]))
        self.assertEqual(len(self.store.held_list()), 1)

    def test_below_threshold_is_left_alone(self):
        self.cfg.hold_flagged = True
        rep = self.scanned(verdict="MEDIUM", score=30)
        self.assertEqual(hold.hold(self.store, self.cfg, rep)["status"], "skipped")
        self.assertTrue(os.path.exists(rep["file"]))

    def test_trusted_and_just_restored_files_are_not_held(self):
        self.cfg.hold_flagged = True
        rep = self.scanned()
        sha = rep["hashes"]["sha256"]
        self.assertEqual(hold.hold(self.store, self.cfg, rep, no_hold={sha})["status"], "skipped")
        self.store.trust(sha, "evil.exe")
        self.assertEqual(hold.hold(self.store, self.cfg, rep)["message"], "trusted")

    def test_system_and_app_folders_are_never_held(self):
        self.cfg.hold_flagged = True
        mine = os.path.join(quarantine.paths.data_dir(), "x.exe")
        self.assertTrue(quarantine.is_protected_location(mine))
        if os.name != "nt":
            self.assertTrue(quarantine.is_protected_location("/usr/bin/ls"))
            self.assertFalse(quarantine.is_protected_location("/home/user/Downloads/a.exe"))
        rep = report("ls", "CRITICAL", 80, sha="a" * 64, path="/usr/bin/ls" if os.name != "nt" else mine)
        result = hold.hold(self.store, self.cfg, rep)
        self.assertEqual(result["status"], "skipped")
        self.assertTrue(result["unusual"])

    def test_a_file_that_cannot_be_moved_fails_cleanly_and_stays_put(self):
        self.cfg.hold_flagged = True
        rep = self.scanned()
        with open(rep["file"], "wb") as fh:
            fh.write(b"changed after the scan")
        result = hold.hold(self.store, self.cfg, rep)
        self.assertEqual(result["status"], "failed")
        self.assertIn("changed", result["message"])
        self.assertTrue(os.path.exists(rep["file"]))
        self.assertEqual(self.store.held_list(), [])

    def test_held_file_shows_in_attention_with_a_countdown_and_decisions(self):
        self.cfg.hold_flagged = True
        rep = self.scanned()
        self.store.add(rep)
        hold.hold(self.store, self.cfg, rep)
        data = dashboard.build(self.store, self.cfg, {}, check_files=True)
        self.assertEqual(data["attention_total"], 1)
        row = data["attention"][0]
        self.assertTrue(row["held"])
        self.assertEqual(row["days_left"], 5)
        self.assertEqual(row["filename"], "evil.exe")
        self.assertIsNotNone(row["id"])
        self.store.set_held(row["qid"], False)             # "keep quarantined": settled, so it leaves the list
        self.assertEqual(dashboard.build(self.store, self.cfg, {})["attention_total"], 0)
        self.assertEqual(len(self.store.quarantine_list()), 1)


class ExpiryTests(Base):
    def put(self, name, age_days):
        rep = self.scanned(name, name.encode())
        self.store.add(rep)
        qid = quarantine.quarantine_file(self.store, rep)
        when = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=age_days)
        self.store._db.execute("UPDATE quarantine SET quarantined_at = ? WHERE id = ?", (when.isoformat(timespec="seconds"), qid))
        return qid

    def test_days_left_counts_down_from_five(self):
        young, mid = self.put("a.exe", 0), self.put("b.exe", 3)
        self.assertEqual(quarantine.days_left(self.store.get_quarantine(young)), 5)
        self.assertEqual(quarantine.days_left(self.store.get_quarantine(mid)), 2)

    def test_reminder_window_is_two_days_or_fewer(self):
        self.put("new.exe", 1)
        old = self.put("old.exe", 3.5)
        names = {r["filename"] for r in quarantine.expiring_soon(self.store)}
        self.assertEqual(names, {"old.exe"})
        self.assertEqual(old, [r["id"] for r in quarantine.expiring_soon(self.store)][0])

    def test_purge_deletes_only_files_older_than_five_days(self):
        keep, gone = self.put("keep.exe", 4.5), self.put("gone.exe", 5.5)
        stored = self.store.get_quarantine(gone)["stored_path"]
        self.assertEqual(quarantine.purge_expired(self.store), ["gone.exe"])
        self.assertFalse(os.path.exists(stored))
        self.assertIsNone(self.store.get_quarantine(gone))
        self.assertIsNotNone(self.store.get_quarantine(keep))

    def test_zero_means_never(self):
        self.put("old.exe", 100)
        self.assertEqual(quarantine.purge_expired(self.store, 0), [])
        self.assertEqual(quarantine.expiring_soon(self.store, 0), [])
        self.assertIsNone(quarantine.days_left({"quarantined_at": "2020-01-01T00:00:00+00:00"}, 0))

    def test_a_missing_vault_file_does_not_stop_the_purge(self):
        a = self.put("a.exe", 6)
        self.put("b.exe", 6)
        stored = self.store.get_quarantine(a)["stored_path"]
        os.chmod(stored, 0o600)                 # vault files are read-only; Windows will not delete those directly
        os.remove(stored)
        quarantine.purge_expired(self.store)
        self.assertEqual(self.store.quarantine_list(), [])


class TrashTests(Base):
    def test_moves_verified_file_to_the_bin_and_removes_it_from_attention(self):
        rep = self.scanned()
        self.store.add(rep)
        sent = []
        trash.move_to_bin(self.store, rep, send=sent.append, unavailable=lambda p: None)
        self.assertEqual(sent, [rep["file"]])
        self.assertEqual(self.store.attention_candidates(), [])

    def test_changed_file_is_refused(self):
        rep = self.scanned()
        with open(rep["file"], "wb") as fh:
            fh.write(b"changed")
        with self.assertRaisesRegex(trash.TrashError, "changed"):
            trash.move_to_bin(self.store, rep, send=lambda p: None, unavailable=lambda p: None)

    def test_no_bin_on_this_drive_keeps_the_file_and_says_why(self):
        rep = self.scanned()
        self.store.add(rep)
        sent = []
        with self.assertRaisesRegex(trash.TrashError, "network"):
            trash.move_to_bin(self.store, rep, send=sent.append, unavailable=lambda p: "it is on a network drive")
        self.assertEqual(sent, [])
        self.assertTrue(os.path.exists(rep["file"]))
        self.assertEqual(len(self.store.attention_candidates()), 1)

    def test_missing_library_is_reported_not_crashed(self):
        rep = self.scanned()
        orig = trash._send2trash
        trash._send2trash = None
        try:
            with self.assertRaisesRegex(trash.TrashError, "send2trash"):
                trash.move_to_bin(self.store, rep, unavailable=lambda p: None)
        finally:
            trash._send2trash = orig

    def test_bin_failure_is_wrapped(self):
        rep = self.scanned()
        def boom(path):
            raise RuntimeError("bin is full")
        with self.assertRaisesRegex(trash.TrashError, "bin is full"):
            trash.move_to_bin(self.store, rep, send=boom, unavailable=lambda p: None)
        self.assertTrue(os.path.exists(rep["file"]))

    def test_the_same_file_coming_back_alerts_again(self):
        rep = self.scanned()
        self.store.add(rep)
        trash.move_to_bin(self.store, rep, send=lambda p: None, unavailable=lambda p: None)
        self.store.add(rep)                                    # downloaded and scanned again
        self.assertEqual(len(self.store.attention_candidates()), 1)


class SettingsTests(unittest.TestCase):
    def test_defaults_and_validation(self):
        s = settings.Settings()
        self.assertEqual((s.hold_flagged, s.vault_retention_days, s.view_mode), (False, 5, "basic"))
        s.view_mode, s.vault_retention_days, s.hold_flagged = "expert", -3, "yes"
        s.validate()
        self.assertEqual((s.hold_flagged, s.vault_retention_days, s.view_mode), (False, 5, "basic"))
        s.vault_retention_days = 0
        self.assertEqual(s.validate().vault_retention_days, 0)


if __name__ == "__main__":
    unittest.main()
