import csv
import os
import tempfile
import unittest

import calibrate


def row(label, score, families=(), **kw):
    base = {"label": label, "file": "f.bin", "sha256": "a" * 64, "size": 1, "is_pe": True, "signed": False,
            "score": score, "verdict": "NONE", "families": list(families), "evidence": "", "top_reason": "",
            "incomplete": False}
    base.update(kw)
    return base


class CalibrationMath(unittest.TestCase):
    def test_sweep_counts_each_side(self):
        clean = [row("clean", s) for s in (0, 10, 50)]
        mal = [row("malware", s) for s in (40, 80, 90, 95)]
        table = {x["threshold"]: x for x in calibrate.sweep(clean, mal)}
        self.assertAlmostEqual(table[45]["false_positive_pct"], 100 / 3, places=3)
        self.assertEqual(table[45]["tp"], 3)
        self.assertEqual(table[5]["fp"], 2)

    def test_best_and_low_fp_thresholds(self):
        clean = [row("clean", s) for s in range(0, 90, 1)]           # a spread of clean scores
        mal = [row("malware", 90)] * 10
        best, low_fp = calibrate.best_thresholds(calibrate.sweep(clean, mal))
        self.assertGreaterEqual(best["threshold"], 85)
        self.assertGreaterEqual(low_fp["threshold"], 85)

    def test_empty_sets_do_not_divide_by_zero(self):
        text = calibrate.summary_text([], [], [])
        self.assertIn("Clean files scanned:   0", text)

    def test_clean_only_summary_does_not_claim_detection_rate(self):
        text = calibrate.summary_text([row("clean", 10)], [], [])
        self.assertIn("Detection rates are unavailable", text)
        self.assertIn("N/A (no malware set)", text)
        self.assertIn("Malware misses: unavailable", text)
        self.assertNotIn("Best separation:", text)

    def test_family_advice_flags_noise_and_strength(self):
        clean = [row("clean", 30, ["overlay"]) for _ in range(20)] + [row("clean", 0) for _ in range(80)]
        mal = [row("malware", 80, ["injection"]) for _ in range(50)] + [row("malware", 60, ["overlay"]) for _ in range(5)]
        lines = calibrate.advice(calibrate.family_stats(clean, mal), 100, 55)
        joined = "\n".join(lines)
        self.assertIn("NOISY  overlay", joined)
        self.assertIn("STRONG injection", joined)

    def test_small_corpus_warning(self):
        lines = calibrate.advice([], 3, 2)
        self.assertIn("too small", lines[0])


class CalibrationEndToEnd(unittest.TestCase):
    def test_clean_only_run_writes_honest_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean, out = (os.path.join(tmp, d) for d in ("clean", "out"))
            os.makedirs(clean)
            with open(os.path.join(clean, "notes.txt"), "w") as fh:
                fh.write("hello world\n")
            rc = calibrate.main(["--clean", clean, "--out", out])
            self.assertEqual(rc, 0)
            with open(os.path.join(out, "calibration-results.csv"), newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual({r["label"] for r in rows}, {"clean"})
            with open(os.path.join(out, "calibration-summary.txt"), encoding="utf-8") as fh:
                summary = fh.read()
            self.assertIn("Detection rates are unavailable", summary)
            self.assertIn("N/A (no malware set)", summary)

    def test_scan_and_write_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean, mal, out = (os.path.join(tmp, d) for d in ("clean", "mal", "out"))
            os.makedirs(clean)
            os.makedirs(mal)
            with open(os.path.join(clean, "notes.txt"), "w") as fh:
                fh.write("hello world\n")
            with open(os.path.join(mal, "=evil.txt"), "w") as fh:
                fh.write("powershell -enc AAAA\n")
            rc = calibrate.main(["--clean", clean, "--malware", mal, "--out", out])
            self.assertEqual(rc, 0)
            with open(os.path.join(out, "calibration-results.csv"), newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual({r["label"] for r in rows}, {"clean", "malware"})
            self.assertTrue(any(r["file"].startswith("'=") for r in rows), "formula-looking names must be neutralised")
            self.assertTrue(os.path.isfile(os.path.join(out, "calibration-summary.txt")))

    def test_limit_is_a_reproducible_random_sample_not_the_first_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            for i in range(40):
                open(os.path.join(tmp, "f{:02d}.txt".format(i)), "w").write("x{}".format(i))
            a, _ = calibrate.scan_corpus([tmp], "clean", limit=10, seed=7)
            b, _ = calibrate.scan_corpus([tmp], "clean", limit=10, seed=7)
            c, _ = calibrate.scan_corpus([tmp], "clean", limit=10, seed=8)
            names = lambda rows: [r["file"] for r in rows]
            self.assertEqual(len(a), 10)
            self.assertEqual(names(a), names(b))
            self.assertNotEqual(names(a), names(c))
            self.assertNotEqual(names(a), ["f{:02d}.txt".format(i) for i in range(10)])

    def test_anonymous_leaves_names_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "d")
            os.makedirs(d)
            open(os.path.join(d, "secret-name.txt"), "w").write("x")
            out = os.path.join(tmp, "o")
            calibrate.main(["--clean", d, "--malware", d, "--out", out, "--anonymous"])
            body = open(os.path.join(out, "calibration-results.csv"), encoding="utf-8").read()
            self.assertNotIn("secret-name", body)


if __name__ == "__main__":
    unittest.main()
