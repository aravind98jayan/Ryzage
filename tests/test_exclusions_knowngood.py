import os
import sqlite3
import tempfile
import unittest

from ryzage_gui.core import exclusions, hashlists, paths, service, settings, viewmodel
from ryzage_gui.core.history import HistoryStore, KNOWN_GOOD_NOTE
from tests.test_analyzers import TempFileCase
from tests.test_gui_dashboard import report

A, B = "a" * 64, "b" * 64


class ExclusionTests(unittest.TestCase):
    def test_classification(self):
        self.assertEqual(exclusions.classify("/home/me/VMs"), exclusions.FOLDER)
        self.assertEqual(exclusions.classify("C:\\Games"), exclusions.FOLDER)
        self.assertEqual(exclusions.classify("~/x"), exclusions.FOLDER)
        self.assertEqual(exclusions.classify(".iso"), exclusions.EXTENSION)
        self.assertEqual(exclusions.classify("*.tmp"), exclusions.PATTERN)
        self.assertEqual(exclusions.classify("node_modules"), exclusions.PATTERN)

    def test_cleaning(self):
        got = exclusions.clean_exclusions([" .ISO ", ".iso", 5, None, "", "x" * 600, "*.tmp", "*.TMP", "a\x00b"])
        self.assertEqual(got, [".ISO", "*.tmp"])
        self.assertEqual(exclusions.clean_exclusions("nope"), [])
        self.assertEqual(len(exclusions.clean_exclusions(["f%d" % i for i in range(500)])), exclusions.MAX_ENTRIES)

    def test_matching(self):
        m = exclusions.ExclusionMatcher(["/home/u/VMs", ".ISO", "*.tmp", "node_modules"], builtin_dirs=["/x/data"])
        for path in ("/home/u/VMs", "/home/u/VMs/a.exe", "/a/b.iso", "/a/b.TMP", "/a/node_modules/q/z.js",
                     "/x/data/quarantine/f.quar"):
            self.assertTrue(m(path), path)
        for path in ("/home/u/VMsx/a.exe", "/a/b.exe", "/x/datab/a", "/a/isolated.txt"):
            self.assertFalse(m(path), path)

    def test_data_dir_always_excluded_by_default(self):
        with tempfile.TemporaryDirectory() as home:
            old = os.environ.get("RYZAGE_HOME")
            os.environ["RYZAGE_HOME"] = home
            try:
                m = exclusions.ExclusionMatcher([])
                self.assertTrue(m(os.path.join(paths.quarantine_dir(), "x.quar")))
            finally:
                if old is None:
                    os.environ.pop("RYZAGE_HOME")
                else:
                    os.environ["RYZAGE_HOME"] = old

    def test_settings_roundtrip_and_fuzz(self):
        s = settings.Settings(exclusions=[".iso", ".iso", 3, "/a"], verify_signature_trust="yes").validate()
        self.assertEqual(s.exclusions, [".iso", "/a"])
        self.assertIs(s.verify_signature_trust, True)
        self.assertEqual(settings.Settings(exclusions=None).validate().exclusions, [])


class ServiceExclusionTests(TempFileCase):
    def setUp(self):
        super().setUp()
        self.write("keep.exe", b"MZ")
        self.write("big.iso", b"x")
        os.makedirs(os.path.join(self._dir.name, "skipme"))
        self.write(os.path.join("skipme", "a.exe"), b"MZ")

    def test_expansion_drops_excluded_and_counts(self):
        m = exclusions.ExclusionMatcher([".iso", os.path.join(self._dir.name, "skipme")], builtin_dirs=[])
        counter = {}
        files = service.expand_paths([self._dir.name], True, m, counter)
        self.assertEqual([os.path.basename(f) for f in files], ["keep.exe"])
        self.assertEqual(counter["excluded"], 2)

    def test_explicitly_chosen_file_is_always_scanned(self):
        m = exclusions.ExclusionMatcher([".iso"], builtin_dirs=[])
        iso = os.path.join(self._dir.name, "big.iso")
        self.assertEqual(service.expand_paths([iso], True, m), [iso])

    def test_scan_summary_has_excluded(self):
        m = exclusions.ExclusionMatcher([".iso"], builtin_dirs=[])
        summary = service.scan_files([self._dir.name], is_excluded=m)
        self.assertEqual(summary["excluded"], 1)
        self.assertEqual(service.scan_files([self._dir.name])["excluded"], 0)


class HashListTests(TempFileCase):
    def test_extracts_mixed_layouts(self):
        text = "sha256,name\n{}, one.exe\n{}  two.dll\n{}\nnot a hash {}\n{}\n".format(A, "C" * 40, "d" * 32, "e" * 63, A)
        got = list(hashlists.iter_hashes(self.write("l.csv", text.encode())))
        self.assertEqual({(a, h) for a, h in got}, {("sha256", A), ("sha1", "c" * 40), ("md5", "d" * 32)})

    def test_ignores_longer_hex_runs(self):
        self.assertEqual(list(hashlists.iter_hashes(self.write("l.txt", ("f" * 65).encode()))), [])

    def test_hash_split_across_read_blocks(self):
        line = (A + "\n").encode()
        data = b"x\n" * ((1 << 20) // 2 - 10) + line * 3
        got = [h for _a, h in hashlists.iter_hashes(self.write("big.txt", data))]
        self.assertEqual(got.count(A), 3)

    def test_limit_cancel_and_missing(self):
        path = self.write("m.txt", "\n".join("%064x" % i for i in range(50)).encode())
        self.assertEqual(len(list(hashlists.iter_hashes(path, limit=10))), 10)
        self.assertEqual(list(hashlists.iter_hashes(path, cancel=lambda: True)), [])
        with self.assertRaises(hashlists.HashListError):
            list(hashlists.iter_hashes(os.path.join(self._dir.name, "nope")))

    def test_binary_garbage_never_raises(self):
        list(hashlists.iter_hashes(self.write("g.bin", os.urandom(100000))))


class KnownGoodStoreTests(unittest.TestCase):
    def setUp(self):
        self.store = HistoryStore(":memory:")
        self.addCleanup(self.store.close)

    def test_import_match_remove(self):
        n = self.store.import_known_good("golden", [("sha256", A), ("md5", "1" * 32), ("sha256", A)], batch=2)
        self.assertEqual(n, 2)
        self.assertEqual(self.store.known_good_match({"sha256": A.upper()}), "golden")
        self.assertEqual(self.store.known_good_match({"md5": "1" * 32, "sha256": B}), "golden")
        self.assertIsNone(self.store.known_good_match({"sha256": B}))
        self.assertIsNone(self.store.known_good_match({"sha1": A}))          # algorithm must agree
        self.assertEqual(self.store.known_good_sources()[0]["hashes"], 2)
        self.assertEqual(self.store.remove_known_good_source("golden"), 2)
        self.assertEqual(self.store.known_good_sources(), [])

    def test_reimport_adds_nothing_new(self):
        self.store.import_known_good("g", [("sha256", A)])
        self.assertEqual(self.store.import_known_good("g", [("sha256", A)]), 0)

    def test_apply_trusts_and_annotates(self):
        self.store.import_known_good("golden", [("sha256", A)])
        rep = report("tool.exe", "HIGH", 60, sha=A)
        note = hashlists.apply_known_good(self.store, rep)
        self.assertEqual(note["source"], "golden")
        self.assertTrue(self.store.is_trusted(A))
        self.assertEqual(self.store.trusted_list()[0]["note"], KNOWN_GOOD_NOTE + "golden")
        self.assertTrue(any("known-good" in l for l in viewmodel.context_lines(rep)))

    def test_md5_or_sha1_match_alone_never_auto_trusts(self):
        self.store.import_known_good("golden", [("md5", "1" * 32), ("sha1", "2" * 40)])
        rep = report("tool.exe", "HIGH", 60, sha=A)
        rep["hashes"].update(md5="1" * 32, sha1="2" * 40)
        note = hashlists.apply_known_good(self.store, rep)
        self.assertTrue(note["weak"] and note["ignored"])
        self.assertFalse(self.store.is_trusted(A))
        self.assertIn("MD5/SHA-1", " ".join(viewmodel.context_lines(rep)))

    def test_sha256_match_wins_even_when_md5_also_listed(self):
        self.store.import_known_good("golden", [("sha256", A), ("md5", "1" * 32)])
        rep = report("tool.exe", "HIGH", 60, sha=A)
        rep["hashes"]["md5"] = "1" * 32
        self.assertFalse(hashlists.apply_known_good(self.store, rep).get("weak", False))
        self.assertTrue(self.store.is_trusted(A))

    def test_virustotal_consensus_overrides_the_list(self):
        self.store.import_known_good("golden", [("sha256", A)])
        rep = report("tool.exe", "HIGH", 60, sha=A)
        rep["virustotal"] = {"checked": True, "malicious": 9}
        note = hashlists.apply_known_good(self.store, rep)
        self.assertTrue(note["ignored"])
        self.assertFalse(self.store.is_trusted(A))
        self.assertIn("overridden", " ".join(viewmodel.context_lines(rep)))

    def test_removing_a_list_untrusts_only_its_files(self):
        self.store.import_known_good("golden", [("sha256", A)])
        hashlists.apply_known_good(self.store, report("a.exe", "HIGH", 60, sha=A))
        self.store.trust(B, "mine.exe")                                      # trusted by hand
        self.store.remove_known_good_source("golden")
        self.assertFalse(self.store.is_trusted(A))
        self.assertTrue(self.store.is_trusted(B))

    def test_manual_trust_is_not_overwritten_by_a_list(self):
        self.store.trust(A, "hand.exe")
        self.store.import_known_good("golden", [("sha256", A)])
        hashlists.apply_known_good(self.store, report("hand.exe", "HIGH", 60, sha=A))
        self.assertIsNone(self.store.trusted_list()[0]["note"])

    def test_malformed_report_is_safe(self):
        self.assertIsNone(hashlists.apply_known_good(self.store, {}))
        self.assertIsNone(hashlists.apply_known_good(self.store, {"hashes": None}))

    def test_old_database_gets_the_note_column(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "old.sqlite3")
            db = sqlite3.connect(path)
            db.execute("CREATE TABLE trusted (sha256 TEXT PRIMARY KEY, filename TEXT, added_at TEXT NOT NULL)")
            db.execute("INSERT INTO trusted VALUES ('x','f','2024-01-01')")
            db.commit()
            db.close()
            store = HistoryStore(path)
            try:
                self.assertIsNone(store.trusted_list()[0]["note"])
                store.trust("y", "g", "note")
            finally:
                store.close()               # Windows cannot delete the folder while the database is open


class WatchProcessorExclusionTests(TempFileCase):
    def test_excluded_file_is_not_analyzed(self):
        import main
        calls = []
        proc = main.WatchProcessor(is_excluded=lambda p: p.endswith(".iso"), console_alerts=False,
                                   on_report=lambda p, r: calls.append(p))
        self.assertIsNone(proc.handle(self.write("a.iso", b"MZ")))
        self.assertEqual(calls, [])
        proc2 = main.WatchProcessor(is_excluded=lambda p: 1 / 0, console_alerts=False)
        self.assertFalse(proc2._is_excluded("x"))                            # a broken filter fails open


if __name__ == "__main__":
    unittest.main()
