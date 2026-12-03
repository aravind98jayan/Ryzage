import contextlib
import csv
import io
import json
import os
import time
import unittest
from unittest import mock

import main
from tests.test_analyzers import EICAR, TempFileCase


@contextlib.contextmanager
def silenced():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        yield buf


class AnalyzeFileTests(TempFileCase):
    def test_eicar_is_reported_as_test_file(self):
        with silenced():
            report = main.analyze_file(self.write("eicar.com", EICAR))
        self.assertEqual(report["risk_assessment"]["verdict"], "TEST FILE (EICAR)")
        self.assertEqual(report["file_info"]["kind"], "text")

    def test_plain_file_has_no_indicators_and_valid_report_shape(self):
        with silenced():
            report = main.analyze_file(self.write("a.txt", b"hello world " * 50))
        self.assertEqual(report["risk_assessment"]["score"], 0)
        for key in ("meta", "file_info", "hashes", "pe_analysis", "entropy_analysis",
                    "string_analysis", "yara_analysis", "virustotal", "risk_assessment", "iocs_defanged"):
            self.assertIn(key, report)
        json.dumps(report, default=str)  # must be serialisable

    def test_one_failing_stage_does_not_abort_the_scan(self):
        path = self.write("a.txt", b"hello")
        with silenced(), mock.patch.object(main, "analyze_strings", side_effect=RuntimeError("boom")):
            report = main.analyze_file(path)
        self.assertTrue(any("strings" in e and "boom" in e for e in report["meta"]["stage_errors"]))
        self.assertIn("risk_assessment", report)

    def test_missing_dependency_is_flagged_as_incomplete(self):
        with silenced(), mock.patch.object(main, "yara_scan_file",
                                           return_value={"matches": [], "error": "yara-python is not installed"}):
            report = main.analyze_file(self.write("a.txt", b"hello"))
        self.assertTrue(any("INCOMPLETE ANALYSIS" in n for n in report["risk_assessment"]["notes"]))

    def test_partial_format_scan_is_reported_in_risk_notes(self):
        path = self.write("a.zip", b"PK")
        partial = {"applicable": True, "type": "archive", "findings": [],
                   "facts": ["Inspection incomplete: entry limit reached"], "complete": False}
        with silenced(), mock.patch.object(main.formats_mod, "analyze", return_value=partial):
            report = main.analyze_file(path)
        self.assertTrue(any("INCOMPLETE FORMAT ANALYSIS" in note
                            for note in report["risk_assessment"]["notes"]))

    def test_findings_never_contain_clickable_urls(self):
        with silenced():
            report = main.analyze_file(self.write("n.txt", b"http://evil.top/a"))
        text = " ".join(report["risk_assessment"]["reasons"])
        self.assertNotIn("http://", text)
        self.assertIn("hxxp://evil[.]top/a", text)

    def test_directory_and_oversize_are_rejected_cleanly(self):
        with self.assertRaises(ValueError):
            main.analyze_file(self._dir.name)
        big = self.write("big.bin", bytes(2 * 1024 * 1024))
        with self.assertRaises(ValueError):
            main.analyze_file(big, max_size_mb=1)
        with self.assertRaises(ValueError):
            main.analyze_file(big, max_size_mb=-1)
        with self.assertRaises(ValueError):
            main.analyze_file(big, max_size_mb=1.5)

    def test_iocs_are_filtered_and_defanged(self):
        data = b"http://schemas.microsoft.com/x http://evil.top/a 192.168.0.1 8.8.8.8"
        with silenced():
            report = main.analyze_file(self.write("n.txt", data))
        self.assertEqual(report["iocs_defanged"]["urls"], ["hxxp://evil[.]top/a"])
        self.assertEqual(report["iocs_defanged"]["ips"], ["8[.]8[.]8[.]8"])
        self.assertGreaterEqual(report["string_analysis"]["iocs_filtered_out"], 2)

    def test_vt_flag_is_passed_through(self):
        vt = {"checked": True, "malicious": 40, "suspicious": 0, "total_engines": 70}
        with silenced(), mock.patch.object(main, "virustotal_lookup", return_value=vt):
            report = main.analyze_file(self.write("a.txt", b"hello"), use_vt=True)
        self.assertEqual(report["risk_assessment"]["verdict"], "CRITICAL")


class AlertTests(TempFileCase):
    def report(self, score, verdict):
        return {"risk_assessment": {"score": score, "max_score": 100, "verdict": verdict},
                "hashes": {"sha256": "ab" * 32}}

    def test_alert_threshold_matches_high_verdict(self):
        log = os.path.join(self._dir.name, "alerts.log")
        with silenced():
            self.assertFalse(main.maybe_alert("f", self.report(44, "MEDIUM"), main.DEFAULT_ALERT_THRESHOLD, log))
            self.assertTrue(main.maybe_alert("f", self.report(45, "HIGH"), main.DEFAULT_ALERT_THRESHOLD, log))
        with open(log, encoding="utf-8") as fh:
            self.assertIn("verdict=HIGH", fh.read())


class CollectAndCliTests(TempFileCase):
    def test_collect_files(self):
        self.write("a.txt", b"1")
        os.makedirs(os.path.join(self._dir.name, "sub"))
        self.write("sub/b.txt", b"2")
        self.assertEqual(len(main.collect_files(self._dir.name)), 1)
        self.assertEqual(len(main.collect_files(self._dir.name, recursive=True)), 2)
        single = os.path.join(self._dir.name, "a.txt")
        self.assertEqual(main.collect_files(single), [single])

    def test_cli_batch_json_csv_and_exit_codes(self):
        self.write("eicar.com", EICAR)
        self.write("a.txt", b"hello")
        csv_path = os.path.join(self._dir.name, "out", "s.csv")
        os.makedirs(os.path.dirname(csv_path))
        json_path = os.path.join(self._dir.name, "out", "r.json")
        with silenced():
            code = main.main([self._dir.name, "--csv", csv_path, "--json", json_path, "--fail-on", "high"])
        self.assertEqual(code, 0)
        with open(csv_path, newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), 2)
        with open(json_path, encoding="utf-8") as fh:
            self.assertIsInstance(json.load(fh), list)

    def test_cli_json_single_file_shape_and_failed_output_cleanup(self):
        path = self.write("one.txt", b"hello")
        json_path = os.path.join(self._dir.name, "one.json")
        with silenced():
            self.assertEqual(main.main([path, "--json", json_path]), 0)
        with open(json_path, encoding="utf-8") as fh:
            self.assertIsInstance(json.load(fh), dict)

        with mock.patch.object(main.json, "dump", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt), silenced():
                main.main([path, "--json", os.path.join(self._dir.name, "aborted.json")])
        self.assertFalse(any(name.endswith(".tmp") for name in os.listdir(self._dir.name)))

    def test_cli_replace_failure_cleans_temporary_output(self):
        path = self.write("one.txt", b"hello")
        with mock.patch.object(main.os, "replace", side_effect=OSError("replace failed")):
            with self.assertRaisesRegex(OSError, "replace failed"), silenced():
                main.main([path, "--json", os.path.join(self._dir.name, "failed.json")])
        self.assertFalse(any(name.endswith(".tmp") for name in os.listdir(self._dir.name)))

    def test_cli_argument_limits_are_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main.main(["some-path", "--max-size-mb", "-1"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main.main(["some-path", "--max-size-mb", "4097"])

    def test_fail_on_returns_one_when_threshold_reached(self):
        path = self.write("a.txt", b"hello")
        vt = {"checked": True, "malicious": 40, "suspicious": 0, "total_engines": 70}
        with silenced(), mock.patch.object(main, "virustotal_lookup", return_value=vt):
            self.assertEqual(main.main([path, "--vt", "--fail-on", "high"]), 1)

    def test_missing_path_and_bad_arguments(self):
        with silenced(), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main.main(["/no/such/file"]), 2)
            with self.assertRaises(SystemExit):
                main.main([])
            with self.assertRaises(SystemExit):
                main.main(["x", "--watch", "y"])


class WatchTests(TempFileCase):
    def processor(self, **kw):
        defaults = dict(settle=0.0, stable_timeout=3.0, dedupe_seconds=5.0,
                        alert_log=os.path.join(self._dir.name, "alerts.log"))
        defaults.update(kw)
        return main.WatchProcessor(**defaults)

    def test_temp_files_are_ignored(self):
        for name in ("a.crdownload", "b.part", "c.tmp", "~$doc.docx", "x.exe.abc.report.json"):
            self.assertTrue(main.is_temp_file(name), name)
        self.assertFalse(main.is_temp_file("setup.exe"))

    def test_partial_download_is_skipped_but_final_name_is_analyzed(self):
        proc = self.processor()
        partial = self.write("setup.exe.crdownload", b"x")
        final = self.write("setup.exe", b"hello world")
        with silenced():
            self.assertIsNone(proc.handle(partial))
            report = proc.handle(final)
        self.assertIsNotNone(report)

    def test_duplicate_events_analyzed_once(self):
        proc = self.processor()
        path = self.write("a.txt", b"hello")
        with silenced():
            self.assertIsNotNone(proc.handle(path))
            self.assertIsNone(proc.handle(path))

    def test_reports_written_with_unique_names(self):
        out_dir = os.path.join(self._dir.name, "reports")
        proc = self.processor(json_dir=out_dir)
        with silenced():
            proc.handle(self.write("a.txt", b"hello"))
        names = os.listdir(out_dir)
        self.assertEqual(len(names), 1)
        self.assertTrue(names[0].endswith(".report.json"))

    def test_on_report_callback_replaces_console_alert(self):
        seen = []
        proc = self.processor(on_report=lambda path, rep: seen.append((path, rep)), console_alerts=False)
        with silenced(), mock.patch.object(main, "maybe_alert") as alert:
            proc.handle(self.write("a.txt", b"hello"))
        self.assertEqual(len(seen), 1)
        self.assertFalse(alert.called)

    def test_faulty_callback_does_not_break_watcher(self):
        def boom(path, report):
            raise RuntimeError("ui exploded")
        proc = self.processor(on_report=boom, console_alerts=False)
        with silenced():
            self.assertIsNotNone(proc.handle(self.write("a.txt", b"hello")))

    def test_wait_until_stable_gives_up_on_missing_file(self):
        start = time.monotonic()
        self.assertFalse(main.wait_until_stable(os.path.join(self._dir.name, "gone"), timeout=2, settle=0))
        self.assertLess(time.monotonic() - start, 3)

    def test_wait_until_stable_has_a_timeout_for_growing_files(self):
        path = self.write("grow.bin", b"x")
        sizes = iter(range(1, 1000))
        with mock.patch.object(main.os.path, "getsize", side_effect=lambda p: next(sizes)):
            self.assertFalse(main.wait_until_stable(path, timeout=0.6, interval=0.05, settle=0))

    def test_vt_is_throttled_in_watch_mode(self):
        proc = self.processor(use_vt=True)
        proc._last_vt = time.monotonic()
        with mock.patch.object(main.time, "sleep") as sleeper, silenced():
            proc._throttle_vt()
        self.assertTrue(sleeper.called)
        self.assertGreater(sleeper.call_args[0][0], 10)


if __name__ == "__main__":
    unittest.main()
