import os
import re
import tempfile
import unittest
from unittest import mock

from analyzers import entropy, filetype, hash_lookup, ioc_filter, pe_analyzer, pe_indicators, strings_scan, yara_scan
from tests import fake_pefile
from tests.pe_builder import build_pe

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
RULES = os.path.join(os.path.dirname(__file__), "..", "rules", "suspicious.yar")
X, W, R = 0x20000000, 0x80000000, 0x40000000


class TempFileCase(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)

    def write(self, name, data):
        path = os.path.join(self._dir.name, name)
        with open(path, "wb") as fh:
            fh.write(data)
        if data == EICAR:                       # Windows Defender blocks the standard test file: not an app fault
            import time
            time.sleep(0.4)
            try:
                with open(path, "rb") as fh:
                    ok = fh.read() == EICAR
            except OSError:
                ok = False
            if not ok:
                self.skipTest("antivirus is blocking the EICAR test file on this machine")
        return path


class EntropyTests(TempFileCase):
    def test_small_window_bias_is_why_old_threshold_failed(self):
        # 256 random bytes cannot reach 7.5 bits/byte; 1024 can.
        self.assertLess(entropy.shannon_entropy(os.urandom(256)), 7.5)
        self.assertGreater(entropy.shannon_entropy(os.urandom(1024)), 7.5)

    def test_random_data_yields_a_region_text_does_not(self):
        rnd = entropy.analyze_file_entropy(self.write("r.bin", os.urandom(8192)))
        self.assertGreaterEqual(rnd["high_entropy_region_count"], 1)
        txt = entropy.analyze_file_entropy(self.write("t.txt", b"hello world " * 500))
        self.assertEqual(txt["high_entropy_region_count"], 0)
        self.assertEqual(txt["verdict"], "normal")

    def test_adjacent_windows_merge_into_one_region(self):
        result = entropy.analyze_file_entropy(self.write("r.bin", os.urandom(10 * 1024)))
        self.assertEqual(result["high_entropy_region_count"], 1)

    def test_missing_file(self):
        self.assertEqual(entropy.analyze_file_entropy("/nonexistent")["verdict"], "unknown")


class StringsTests(TempFileCase):
    def scan(self, data):
        return strings_scan.analyze_strings(self.write("s.bin", data))

    def test_utf16_strings_are_found(self):
        result = self.scan(b"\x00\x00" + "powershell -enc AAAA".encode("utf-16-le") + b"\x00\x00")
        self.assertIn("powershell", result["suspicious_keywords"])
        self.assertGreaterEqual(result["wide_strings"], 1)

    def test_version_strings_are_not_ips(self):
        result = self.scan(b"v 10.0.19041.1 and 6.1.7601.17514 and 999.1.1.1 ")
        self.assertEqual(result["ips"], [])

    def test_real_ip_and_url_found(self):
        result = self.scan(b"connect 8.8.8.8 then http://evil.top/a.exe now")
        self.assertIn("8.8.8.8", result["ips"])
        self.assertIn("http://evil.top/a.exe", result["urls"])

    def test_registry_without_hkey_prefix_is_found(self):
        result = self.scan(b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00")
        self.assertTrue(result["persistence_keys"])

    def test_keywords_carry_family_and_strength(self):
        result = self.scan(b"vssadmin delete shadows /all and cmd.exe")
        hits = {h["keyword"]: h for h in result["keyword_hits"]}
        self.assertEqual(hits["vssadmin delete shadows"]["strength"], "strong")
        self.assertEqual(hits["cmd.exe"]["strength"], "weak")

    def test_results_are_deterministic(self):
        data = b" ".join(b"http://a%d.example.org/x" % i for i in range(5))
        self.assertEqual(self.scan(data)["urls"], self.scan(data)["urls"])


class IocFilterTests(unittest.TestCase):
    def test_benign_urls_dropped_suspicious_kept(self):
        urls, _, dropped = ioc_filter.filter_iocs(
            ["http://schemas.microsoft.com/x", "http://ocsp.digicert.com", "http://evil.top/a"], [])
        self.assertEqual(urls, ["http://evil.top/a"])
        self.assertEqual(dropped, 2)

    def test_ip_filtering(self):
        _, ips, _ = ioc_filter.filter_iocs([], ["192.168.1.1", "127.0.0.1", "10.0.0.5", "1.0.0.0",
                                                "0.1.2.3", "8.8.8.8", "203.0.113.5"])
        self.assertEqual(ips, ["8.8.8.8"])  # TEST-NET-3 is reserved, version-like dropped

    def test_defang(self):
        self.assertEqual(ioc_filter.defang("http://evil.top/a"), "hxxp://evil[.]top/a")


class FiletypeTests(TempFileCase):
    def test_kinds(self):
        self.assertEqual(filetype.identify(self.write("a.png", b"\x89PNG\r\n\x1a\n" + bytes(64)))["kind"], "image")
        self.assertTrue(filetype.identify(self.write("a.png", b"\x89PNG\r\n\x1a\n" + bytes(64)))["compressed"])
        self.assertEqual(filetype.identify(self.write("a.zip", b"PK\x03\x04" + bytes(64)))["kind"], "zip")
        self.assertEqual(filetype.identify(self.write("a.elf", b"\x7fELF" + bytes(64)))["kind"], "elf")
        self.assertEqual(filetype.identify(self.write("a.ps1", b"Get-Process"))["kind"], "script")
        self.assertEqual(filetype.identify(self.write("a.txt", b"hello there"))["kind"], "text")
        self.assertEqual(filetype.identify(self.write("a.bin", bytes(range(256)) * 4))["kind"], "unknown")

    def test_pe_requires_pe_signature(self):
        self.assertEqual(filetype.identify(self.write("p.exe", build_pe([(".text", X | R, b"\x90" * 16)])))["kind"], "pe")
        fake = bytearray(256); fake[0:2] = b"MZ"
        self.assertNotEqual(filetype.identify(self.write("f.exe", bytes(fake)))["kind"], "pe")

    def test_eicar(self):
        self.assertTrue(filetype.identify(self.write("e.com", EICAR))["is_eicar"])
        self.assertFalse(filetype.identify(self.write("n.txt", b"hello"))["is_eicar"])

    def test_eicar_signature_is_recognised_without_writing_the_file(self):
        # Windows Defender deletes the real test file on some machines, so exercise the detector on bytes.
        with mock.patch.object(filetype.os.path, "getsize", return_value=len(EICAR)), \
                mock.patch("builtins.open", mock.mock_open(read_data=EICAR)):
            info = filetype.identify("e.com")
        self.assertTrue(info["is_eicar"])
        self.assertEqual(info["kind"], "text")


class HashLookupTests(TempFileCase):
    def test_hashes(self):
        h = hash_lookup.calculate_hashes(self.write("h.bin", b"abc"))
        self.assertEqual(h["md5"], "900150983cd24fb0d6963f7d28e17f72")
        self.assertEqual(h["sha256"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def _response(self, status, payload=None):
        resp = mock.Mock(status_code=status)
        resp.json.return_value = payload or {}
        return resp

    def test_no_key_skips_lookup(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(hash_lookup.virustotal_lookup("a" * 64)["checked"])

    def test_total_engines_counts_only_voting_engines(self):
        payload = {"data": {"attributes": {
            "last_analysis_stats": {"malicious": 5, "suspicious": 1, "undetected": 60, "harmless": 4,
                                    "timeout": 3, "type-unsupported": 12, "failure": 2},
            "popular_threat_classification": {"suggested_threat_label": "trojan.x"}}}}
        with mock.patch.dict(os.environ, {"VT_API_KEY": "k"}), \
                mock.patch.object(hash_lookup, "requests") as req:
            req.get.return_value = self._response(200, payload)
            result = hash_lookup.virustotal_lookup("a" * 64)
        self.assertTrue(result["checked"])
        self.assertEqual(result["total_engines"], 70)
        self.assertEqual(result["threat_label"], "trojan.x")

    def test_error_statuses_are_explained(self):
        for status, text in ((404, "not found"), (401, "rejected"), (429, "rate limit")):
            with mock.patch.dict(os.environ, {"VT_API_KEY": "k"}), \
                    mock.patch.object(hash_lookup, "requests") as req:
                req.get.return_value = self._response(status)
                result = hash_lookup.virustotal_lookup("a" * 64)
            self.assertFalse(result["checked"])
            self.assertIn(text, result["note"].lower())
        self.assertTrue(result["note"])

    def test_network_failure_never_raises(self):
        with mock.patch.dict(os.environ, {"VT_API_KEY": "k"}), \
                mock.patch.object(hash_lookup, "requests") as req:
            req.get.side_effect = RuntimeError("boom")
            self.assertIn("boom", hash_lookup.virustotal_lookup("a" * 64)["note"])


class PeAnalyzerLogicTests(TempFileCase):
    """Uses a fake pefile so the logic is tested identically everywhere."""

    def run_pe(self, **kwargs):
        sections = kwargs.pop("sections")
        pe_class = fake_pefile.make_pe_class(sections, **kwargs)
        path = self.write("x.exe", b"MZ" + bytes(100))
        with mock.patch.object(pe_analyzer, "pefile", fake_pefile.make_module(pe_class)):
            return pe_analyzer.analyze_pe(path)

    def text(self, size=2048):
        return fake_pefile.FakeSection(".text", X | R, b"\x90" * size)

    def test_upx_sections_detected_without_leading_dot(self):
        result = self.run_pe(sections=[fake_pefile.FakeSection("UPX0", X | W | R, b""),
                                       fake_pefile.FakeSection("UPX1", X | W | R, b"\x01" * 600)])
        self.assertEqual(result["packers"], ["UPX"])
        self.assertTrue(result["suspicious_sections"])

    def test_wide_and_hook_variants_detected(self):
        names = ["ShellExecuteW", "SetWindowsHookExW", "InternetOpenW", "URLDownloadToFileW", "GetTickCount"]
        result = self.run_pe(sections=[self.text()], imports=names)
        found = {i["function"] for i in result["suspicious_imports"]}
        self.assertEqual(found, set(names) - {"GetTickCount"})

    def test_signature_presence_flag(self):
        self.assertFalse(self.run_pe(sections=[self.text()])["signature_present"])
        self.assertTrue(self.run_pe(sections=[self.text()], cert=(0x5000, 0x800))["signature_present"])

    def test_section_entropy_present_and_flagged(self):
        import random
        random.seed(1)
        noisy = bytes(random.getrandbits(8) for _ in range(2048))
        result = self.run_pe(sections=[self.text(), fake_pefile.FakeSection(".data", W | R, noisy)])
        flagged = [s["name"] for s in result["sections"] if s["flagged"]]
        self.assertEqual(flagged, [".data"])

    def test_ordinal_imports_counted(self):
        result = self.run_pe(sections=[self.text()], imports=["a"], ordinals=9)
        self.assertEqual(result["ordinal_import_count"], 9)
        self.assertTrue(any("ordinal" in w for w in result["warnings"]))

    def test_missing_pefile_degrades(self):
        path = self.write("x.exe", b"MZ")
        with mock.patch.object(pe_analyzer, "pefile", None):
            self.assertIn("not installed", pe_analyzer.analyze_pe(path)["errors"][0])


class PeIndicatorLogicTests(TempFileCase):
    def run_extra(self, sections, size=4096, **kwargs):
        pe_class = fake_pefile.make_pe_class(sections, **kwargs)
        path = self.write("x.exe", bytes(size))
        with mock.patch.object(pe_indicators, "pefile", fake_pefile.make_module(pe_class)):
            return pe_indicators.analyze_pe_extra(path)

    def text(self):
        return fake_pefile.FakeSection(".text", X | R, b"\x90" * 1024, virtual_address=0x1000)

    def test_rwx_and_few_imports(self):
        result = self.run_extra([fake_pefile.FakeSection(".evil", X | W | R, b"\x90" * 512)], imports=["a", "b"])
        self.assertEqual(result["rwx_sections"], [".evil"])
        self.assertTrue(result["few_imports"])

    def test_normal_binary_is_quiet(self):
        result = self.run_extra([self.text()], imports=["f%d" % i for i in range(40)])
        self.assertEqual(result["findings"], [])
        self.assertFalse(result["ep_suspicious"])

    def test_dotnet_and_dll_not_flagged_for_few_imports(self):
        self.assertFalse(self.run_extra([self.text()], imports=["a"], dotnet=True)["few_imports"])
        self.assertFalse(self.run_extra([self.text()], imports=["a"], dll=True)["few_imports"])

    def test_entry_point_in_last_noncode_section(self):
        s1, s2 = self.text(), fake_pefile.FakeSection(".stub", X | R, b"\x90" * 512, virtual_address=0x2000)
        result = self.run_extra([s1, s2], imports=["f%d" % i for i in range(40)], entry_point=0x2010)
        self.assertTrue(result["ep_suspicious"])

    def test_entry_point_outside_sections(self):
        result = self.run_extra([self.text()], imports=["f%d" % i for i in range(40)], entry_point=0x9000)
        self.assertTrue(result["ep_suspicious"])

    def test_certificate_excluded_from_overlay(self):
        # whole 4096-byte file after offset 1024 is the certificate -> no overlay
        result = self.run_extra([self.text()], size=4096, imports=["f%d" % i for i in range(40)],
                                overlay_start=1024, cert=(1024, 3072))
        self.assertEqual(result["overlay_size"], 0)
        self.assertTrue(result["has_certificate_table"])

    def test_large_overlay_flagged(self):
        result = self.run_extra([self.text()], size=400 * 1024, imports=["f%d" % i for i in range(40)],
                                overlay_start=1024)
        self.assertTrue(result["overlay_suspicious"])

    def test_future_timestamp_and_tls(self):
        result = self.run_extra([self.text()], imports=["f%d" % i for i in range(40)],
                                timestamp=4_000_000_000, tls=True)
        self.assertTrue(result["timestamp_future"])
        self.assertTrue(result["tls_callbacks"])
        # Reproducible builds store a hash here; the wording must not accuse every Microsoft binary of forgery.
        self.assertIn("reproducible builds", " ".join(result["findings"]))
        self.assertNotIn("forged", " ".join(result["findings"]).lower())

    def test_missing_pefile_degrades(self):
        path = self.write("x.exe", b"MZ")
        with mock.patch.object(pe_indicators, "pefile", None):
            self.assertFalse(pe_indicators.analyze_pe_extra(path)["available"])


@unittest.skipUnless(pe_analyzer.pefile, "pefile not installed")
class RealPefileTests(TempFileCase):
    def test_rwx_section_and_upx_names_with_real_pefile(self):
        pe = build_pe([("UPX0", X | W | R, b"\x90" * 600), ("UPX1", X | W | R, b"\x90" * 600)])
        path = self.write("packed.exe", pe)
        try:
            with open(path, "rb") as fh:
                fixture = fh.read()
        except OSError as exc:
            self.skipTest("Windows security software blocks the generated PE fixture: {}".format(exc))
        self.assertEqual(fixture, pe)
        result = pe_analyzer.analyze_pe(path)
        self.assertTrue(result["valid_pe"], result["errors"])
        self.assertEqual(result["packers"], ["UPX"])
        extra = pe_indicators.analyze_pe_extra(path)
        self.assertEqual(sorted(extra["rwx_sections"]), ["UPX0", "UPX1"])


class YaraRuleTests(TempFileCase):
    def test_ruleset_lint(self):
        """Always runs: structural checks that do not need yara-python."""
        with open(RULES, encoding="utf-8") as fh:
            src = fh.read()
        body = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
        rules = re.findall(r"^rule\s+(\w+)\s*\{(.*?)^\}", body, flags=re.S | re.M)
        self.assertGreaterEqual(len(rules), 10)
        names = [n for n, _ in rules]
        self.assertEqual(len(names), len(set(names)))
        for name, block in rules:
            for key in ("description", "severity", "family"):
                self.assertRegex(block, r"\b%s\s*=" % key, "{} lacks meta {}".format(name, key))

    @unittest.skipUnless(yara_scan.yara, "yara-python not installed")
    def test_rules_compile_and_eicar_matches(self):
        yara_scan._RULES_CACHE.clear()
        result = yara_scan.scan_file(self.write("eicar.com", EICAR))
        self.assertIsNone(result["error"])
        self.assertIn("EICAR_Test_File", [m["rule"] for m in result["matches"]])

    @unittest.skipUnless(yara_scan.yara, "yara-python not installed")
    def test_unicode_path_is_scanned(self):
        sample = self.write("sample-日本語.exe", b"MZ sample")
        rules = self.write("unicode_path.yar", b'rule Unicode_Path { strings: $mz = "MZ" condition: $mz }')
        if os.name == "nt":
            with mock.patch.object(yara_scan, "_windows_short_path", return_value=None):
                result = yara_scan.scan_file(sample, rules_path=rules)
        else:
            result = yara_scan.scan_file(sample, rules_path=rules)
        self.assertIsNone(result["error"])
        self.assertIn("Unicode_Path", [m["rule"] for m in result["matches"]])

    @unittest.skipUnless(yara_scan.yara, "yara-python not installed")
    def test_pe_only_rules_ignore_plain_text(self):
        text = b"VirtualAllocEx WriteProcessMemory CreateRemoteThread UPX0 IsDebuggerPresent VMware VirtualBox"
        result = yara_scan.scan_file(self.write("blog.txt", text))
        self.assertEqual(result["matches"], [])

    @unittest.skipUnless(yara_scan.yara, "yara-python not installed")
    def test_injection_chain_matches_pe(self):
        pe = build_pe([(".text", X | R, b"VirtualAllocEx\x00WriteProcessMemory\x00CreateRemoteThread\x00")])
        result = yara_scan.scan_file(self.write("inj.exe", pe))
        self.assertIn("Process_Injection_API_Chain", [m["rule"] for m in result["matches"]])

    def test_missing_yara_degrades_without_crashing(self):
        with mock.patch.object(yara_scan, "yara", None):
            result = yara_scan.scan_file(self.write("a.bin", b"x"))
        self.assertIn("not installed", result["error"])


if __name__ == "__main__":
    unittest.main()
