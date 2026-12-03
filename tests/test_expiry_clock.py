"""The 5-day vault expiry, checked with a simulated clock instead of waiting five days."""

import datetime
import os
import unittest

from ryzage_gui.core import quarantine
from tests.test_vault_round import Base

T0 = datetime.datetime(2026, 10, 1, 9, 0, 0, tzinfo=datetime.timezone.utc)
HOUR, DAY = datetime.timedelta(hours=1), datetime.timedelta(days=1)


class Clock(Base):
    def put(self, name="a.exe"):
        """Quarantine a real file as of T0 (the simulated 'now')."""
        rep = self.scanned(name, name.encode())
        self.store.add(rep)
        qid = quarantine.quarantine_file(self.store, rep)
        self.store._db.execute("UPDATE quarantine SET quarantined_at = ? WHERE id = ?", (T0.isoformat(timespec="seconds"), qid))
        return qid

    def alive(self, qid):
        row = self.store.get_quarantine(qid)
        return row is not None and os.path.exists(row["stored_path"])


class Countdown(Clock):
    def test_days_left_each_day(self):
        qid = self.put()
        row = self.store.get_quarantine(qid)
        got = [quarantine.days_left(row, 5, T0 + DAY * d) for d in range(0, 7)]
        self.assertEqual(got, [5, 4, 3, 2, 1, 0, 0])

    def test_reminder_starts_two_days_before_the_end(self):
        qid = self.put()
        self.assertEqual(quarantine.expiring_soon(self.store, 5, now=T0 + DAY * 2.5), [])      # 3 days left: quiet
        soon = quarantine.expiring_soon(self.store, 5, now=T0 + DAY * 3.1)                      # 2 days left: remind
        self.assertEqual([r["id"] for r in soon], [qid])
        self.assertEqual(len(quarantine.expiring_soon(self.store, 5, now=T0 + DAY * 4.5)), 1)   # 1 day left: still remind


class Retirement(Clock):
    def test_expired_files_go_to_the_recycle_bin_not_straight_to_nothing(self):
        qid = self.put()
        stored = self.store.get_quarantine(qid)["stored_path"]
        result = quarantine.retire_expired(self.store, 5, now=T0 + DAY * 6, send=self.fake_send)
        self.assertEqual(result, {"binned": ["a.exe"], "deleted": []})
        self.assertEqual(self.binned, [stored])
        self.assertIsNone(self.store.get_quarantine(qid))

    def test_falls_back_to_deleting_when_there_is_no_bin(self):
        qid = self.put()

        def broken(path):
            raise OSError("no bin")
        result = quarantine.retire_expired(self.store, 5, now=T0 + DAY * 6, send=broken)
        self.assertEqual(result, {"binned": [], "deleted": ["a.exe"]})
        self.assertFalse(self.alive(qid))

    def test_run_sets_a_banner_and_a_reminder(self):
        from ryzage_gui.core import vaultcare
        _young, old = self.put("young.exe"), self.put("old.exe")
        self.store._db.execute("UPDATE quarantine SET quarantined_at = ? WHERE id = ?", ((T0 - DAY * 4).isoformat(), old))
        vaultcare.run(self.store, 5, now=T0 + HOUR, send=self.fake_send, windows=True)
        kinds = {n["kind"]: n["text"] for n in self.store.notices()}
        self.assertIn("reminder", kinds)                       # 'old' has about a day left
        vaultcare.run(self.store, 5, now=T0 + DAY * 6, send=self.fake_send, windows=True)
        kinds = {n["kind"]: n["text"] for n in self.store.notices()}
        self.assertIn("moved to the Recycle Bin", kinds["expired"])
        self.assertIn("Empty the Recycle Bin", kinds["expired"])
        self.assertNotIn("reminder", kinds, "nothing is left to remind about")

    def test_a_dismissed_reminder_stays_dismissed_until_something_changes(self):
        from ryzage_gui.core import vaultcare
        a = self.put("a.exe")
        self.store._db.execute("UPDATE quarantine SET quarantined_at = ? WHERE id = ?", ((T0 - DAY * 4).isoformat(), a))
        vaultcare.run(self.store, 5, now=T0, send=self.fake_send, windows=True)
        notice = self.store.notices()[0]
        self.store.dismiss_notice(notice["id"])
        vaultcare.run(self.store, 5, now=T0 + HOUR, send=self.fake_send, windows=True)
        self.assertEqual(self.store.notices(), [], "dismissed once, so not shown again every minute")
        b = self.put("b.exe")
        self.store._db.execute("UPDATE quarantine SET quarantined_at = ? WHERE id = ?", ((T0 - DAY * 4).isoformat(), b))
        vaultcare.run(self.store, 5, now=T0 + HOUR, send=self.fake_send, windows=True)
        self.assertEqual(len(self.store.notices()), 1, "a new file is about to expire: remind again")

    def test_restored_file_stays_under_attention_until_the_user_decides(self):
        qid = self.put()
        sha = self.store.get_quarantine(qid)["sha256"]
        quarantine.restore(self.store, qid)
        self.assertTrue(self.store.is_restored(sha))
        self.store.trust(sha, "a.exe")
        self.assertFalse(self.store.is_restored(sha), "the decision clears it")


class Deletion(Clock):
    def test_exactly_on_the_boundary(self):
        qid = self.put()
        self.assertEqual(quarantine.purge_expired(self.store, 5, now=T0 + DAY * 5 - datetime.timedelta(seconds=1)), [])
        self.assertTrue(self.alive(qid), "one second before five days it must still be there")
        self.assertEqual(quarantine.purge_expired(self.store, 5, now=T0 + DAY * 5), ["a.exe"])
        self.assertFalse(self.alive(qid))

    def test_four_days_23_hours_survives(self):
        qid = self.put()
        quarantine.purge_expired(self.store, 5, now=T0 + DAY * 4 + HOUR * 23)
        self.assertTrue(self.alive(qid))

    def test_app_closed_for_a_month_cleans_up_on_the_next_start(self):
        ids = [self.put(n) for n in ("a.exe", "b.exe", "c.exe")]
        deleted = quarantine.purge_expired(self.store, 5, now=T0 + DAY * 30)
        self.assertEqual(sorted(deleted), ["a.exe", "b.exe", "c.exe"])
        self.assertFalse(any(self.alive(i) for i in ids))

    def test_clock_set_backwards_never_deletes(self):
        qid = self.put()
        self.assertEqual(quarantine.purge_expired(self.store, 5, now=T0 - DAY * 400), [])
        self.assertTrue(self.alive(qid))
        self.assertEqual(quarantine.days_left(self.store.get_quarantine(qid), 5, T0 - DAY * 400) >= 5, True)

    def test_restored_file_is_never_deleted(self):
        qid = self.put()
        target = quarantine.restore(self.store, qid)
        self.assertEqual(quarantine.purge_expired(self.store, 5, now=T0 + DAY * 30), [])
        self.assertTrue(os.path.exists(target))

    def test_changing_the_limit_changes_the_deadline(self):
        qid = self.put()
        self.assertEqual(quarantine.purge_expired(self.store, 10, now=T0 + DAY * 6), [])        # raised to 10 days: kept
        self.assertTrue(self.alive(qid))
        self.assertEqual(quarantine.purge_expired(self.store, 0, now=T0 + DAY * 400), [])       # 0 = never
        self.assertTrue(self.alive(qid))
        self.assertEqual(quarantine.purge_expired(self.store, 1, now=T0 + DAY * 2), ["a.exe"])  # lowered to 1 day: gone

    def test_a_locked_file_is_retried_next_time_not_forgotten(self):
        qid = self.put()
        original = quarantine.delete_permanently

        def locked(store, q):
            raise quarantine.QuarantineError("in use")
        def in_use(path):
            raise OSError("in use")
        quarantine.delete_permanently = locked
        try:
            self.assertEqual(quarantine.purge_expired(self.store, 5, now=T0 + DAY * 6, send=in_use), [])
        finally:
            quarantine.delete_permanently = original
        self.assertTrue(self.alive(qid))
        self.assertEqual(quarantine.purge_expired(self.store, 5, now=T0 + DAY * 6), ["a.exe"])

    def test_a_damaged_timestamp_is_skipped_safely(self):
        qid = self.put()
        self.store._db.execute("UPDATE quarantine SET quarantined_at = 'garbage' WHERE id = ?", (qid,))
        self.assertEqual(quarantine.purge_expired(self.store, 5, now=T0 + DAY * 30), [])
        self.assertTrue(self.alive(qid))

    def test_trusted_and_history_records_survive_the_purge(self):
        rep = self.scanned("keep.exe", b"keep")
        self.store.add(rep)
        qid = quarantine.quarantine_file(self.store, rep)
        self.store._db.execute("UPDATE quarantine SET quarantined_at = ? WHERE id = ?", (T0.isoformat(timespec="seconds"), qid))
        quarantine.purge_expired(self.store, 5, now=T0 + DAY * 6)
        self.assertEqual(len(self.store.list("keep.exe", limit=5)), 1, "the scan record stays in History")


if __name__ == "__main__":
    unittest.main()
