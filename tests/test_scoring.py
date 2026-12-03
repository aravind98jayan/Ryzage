import unittest

import scoring
from scoring import compute_score, verdict_for

EMPTY = dict(
    pe_result={"valid_pe": False},
    entropy_result={"overall_entropy": 0.0},
    string_result={},
    yara_result={"matches": []},
    vt_result={"checked": False},
)


def score(**overrides):
    kwargs = dict(EMPTY)
    kwargs.update(overrides)
    return compute_score(
        kwargs["pe_result"], kwargs["entropy_result"], kwargs["string_result"],
        kwargs["yara_result"], kwargs["vt_result"],
        pe_extra=kwargs.get("pe_extra"), file_info=kwargs.get("file_info"), signature=kwargs.get("signature"),
    )


def imp(name, family, weight):
    return {"function": name, "dll": "x.dll", "reason": "r", "family": family, "weight": weight}


def yara(rule, severity, family, desc="d"):
    return {"rule": rule, "severity": severity, "family": family, "description": desc, "attack": "T1055"}


class VerdictTests(unittest.TestCase):
    def test_alert_threshold_matches_high_verdict(self):
        self.assertEqual(scoring.HIGH_THRESHOLD, 45)
        self.assertEqual(verdict_for(44), "MEDIUM")
        self.assertEqual(verdict_for(45), "HIGH")
        self.assertEqual(verdict_for(70), "CRITICAL")
        self.assertEqual(verdict_for(20), "MEDIUM")
        self.assertEqual(verdict_for(5), "LOW")

    def test_empty_is_never_called_clean(self):
        result = score()
        self.assertEqual(result["score"], 0)
        self.assertNotIn("CLEAN", result["verdict"])
        self.assertIn("not a guarantee", result["verdict"])


class VirusTotalTests(unittest.TestCase):
    def test_strong_consensus_raises_verdict_floor(self):
        result = score(vt_result={"checked": True, "malicious": 60, "total_engines": 70})
        self.assertEqual(result["verdict"], "CRITICAL")
        self.assertGreaterEqual(result["score"], 70)

    def test_small_consensus_is_high(self):
        result = score(vt_result={"checked": True, "malicious": 3, "total_engines": 70})
        self.assertEqual(result["verdict"], "HIGH")

    def test_single_detection_does_not_force_floor(self):
        result = score(vt_result={"checked": True, "malicious": 1, "total_engines": 70})
        self.assertLess(result["score"], 20)

    def test_not_found_is_noted_not_scored(self):
        result = score(vt_result={"checked": False, "not_found": True})
        self.assertEqual(result["score"], 0)
        self.assertTrue(any("never submitted" in n for n in result["notes"]))


class NoDoubleCountingTests(unittest.TestCase):
    def test_same_behaviour_from_three_sources_is_merged(self):
        pe = {"valid_pe": True, "signature_present": True, "suspicious_imports": [
            imp("VirtualAllocEx", "injection", 3), imp("WriteProcessMemory", "injection", 3),
            imp("CreateRemoteThread", "injection", 3)]}
        result = score(pe_result=pe, yara_result={"matches": [yara("Inj", "high", "injection")]})
        injection = [e for e in result["evidence"] if e["family"] == "injection"][0]
        self.assertEqual(injection["points"], 15)          # 12 (chain) + 3 corroboration, capped at 15
        self.assertEqual(result["breakdown"]["capabilities"], 15)
        self.assertEqual(sorted(injection["sources"]), ["imports", "yara"])

    def test_bucket_cap_limits_capabilities(self):
        matches = [yara("R{}".format(i), "high", "fam{}".format(i)) for i in range(6)]
        result = score(yara_result={"matches": matches})
        self.assertEqual(result["breakdown"]["capabilities"], scoring.BUCKET_CAPS["capabilities"])

    def test_yara_no_longer_uncapped(self):
        matches = [yara("R{}".format(i), "high", "fam{}".format(i)) for i in range(10)]
        self.assertLessEqual(score(yara_result={"matches": matches})["score"], 100)

    def test_single_anti_debug_api_not_scored(self):
        pe = {"valid_pe": True, "signature_present": True,
              "suspicious_imports": [imp("IsDebuggerPresent", "anti_analysis", 1)]}
        self.assertEqual(score(pe_result=pe)["breakdown"]["capabilities"], 0)
        pe["suspicious_imports"].append(imp("CheckRemoteDebuggerPresent", "anti_analysis", 2))
        self.assertGreater(score(pe_result=pe)["breakdown"]["capabilities"], 0)

    def test_weak_keywords_are_capped(self):
        hits = [{"keyword": k, "family": "powershell", "strength": "weak"} for k in "abcde"]
        result = score(string_result={"keyword_hits": hits})
        self.assertEqual(result["breakdown"]["capabilities"], scoring.STRING_WEAK_CAP)

    def test_strong_keyword_outweighs_weak(self):
        hits = [{"keyword": "your files have been encrypted", "family": "ransomware", "strength": "strong"}]
        self.assertEqual(score(string_result={"keyword_hits": hits})["breakdown"]["capabilities"], 8)


class EntropyGatingTests(unittest.TestCase):
    def test_compressed_containers_are_not_penalised(self):
        result = score(entropy_result={"overall_entropy": 7.95}, file_info={"kind": "zip"})
        self.assertEqual(result["breakdown"]["packing"], 0)
        self.assertTrue(any("normally compressed" in n for n in result["notes"]))

    def test_unknown_binary_with_high_entropy_is_scored(self):
        result = score(entropy_result={"overall_entropy": 7.95}, file_info={"kind": "unknown"})
        self.assertEqual(result["breakdown"]["packing"], 10)

    def test_pe_whole_file_entropy_weighted_down(self):
        pe = {"valid_pe": True, "signature_present": True}
        result = score(pe_result=pe, entropy_result={"overall_entropy": 7.95}, file_info={"kind": "pe"})
        self.assertEqual(result["breakdown"]["packing"], 6)

    def test_rsrc_only_high_entropy_is_minor(self):
        pe = {"valid_pe": True, "signature_present": True,
              "sections": [{"name": ".rsrc", "entropy": 7.9, "flagged": True}]}
        self.assertEqual(score(pe_result=pe)["breakdown"]["packing"], 2)

    def test_packed_binary_packing_bucket_is_capped(self):
        pe = {"valid_pe": True, "signature_present": False, "suspicious_sections": ["upx0 (UPX)"],
              "sections": [{"name": "UPX1", "entropy": 7.9, "flagged": True},
                           {"name": "UPX0", "entropy": 7.5, "flagged": True}]}
        extra = {"available": True, "rwx_sections": ["UPX0"], "ep_suspicious": True, "few_imports": True,
                 "import_count": 3, "section_size_anomalies": ["UPX0"]}
        result = score(pe_result=pe, pe_extra=extra, entropy_result={"overall_entropy": 7.9},
                       file_info={"kind": "pe"})
        self.assertEqual(result["breakdown"]["packing"], 25)
        self.assertIn(result["verdict"], ("MEDIUM", "HIGH"))


class ProvenanceAndNetworkTests(unittest.TestCase):
    def test_unsigned_only_penalises_pe(self):
        self.assertEqual(score(pe_result={"valid_pe": False})["breakdown"]["provenance"], 0)
        self.assertEqual(score(pe_result={"valid_pe": True, "signature_present": False})["breakdown"]["provenance"], 3)
        self.assertEqual(score(pe_result={"valid_pe": True, "signature_present": True})["breakdown"]["provenance"], 0)

    def test_public_iocs_score_network_bucket(self):
        result = score(string_result={"urls": ["http://evil.top/x"], "ips": []})
        self.assertEqual(result["breakdown"]["network"], 5)


class ReasonsAndTestFileTests(unittest.TestCase):
    def test_reasons_name_the_actual_apis(self):
        pe = {"valid_pe": True, "signature_present": True,
              "suspicious_imports": [imp("VirtualAllocEx", "injection", 3)]}
        self.assertTrue(any("VirtualAllocEx" in r for r in score(pe_result=pe)["reasons"]))

    def test_eicar_gets_test_file_verdict_even_with_vt_hits(self):
        result = score(file_info={"kind": "text", "is_eicar": True},
                       vt_result={"checked": True, "malicious": 60, "total_engines": 70})
        self.assertEqual(result["verdict"], scoring.TEST_FILE_VERDICT)

    def test_yara_test_rule_marks_test_file(self):
        result = score(yara_result={"matches": [yara("EICAR_Test_File", "test", "test")]})
        self.assertEqual(result["verdict"], scoring.TEST_FILE_VERDICT)

    def test_score_never_exceeds_100(self):
        matches = [yara("R{}".format(i), "high", "fam{}".format(i)) for i in range(20)]
        result = score(yara_result={"matches": matches},
                       vt_result={"checked": True, "malicious": 70, "total_engines": 70})
        self.assertLessEqual(result["score"], 100)


if __name__ == "__main__":
    unittest.main()


def sig(status, **kw):
    base = {"applicable": True, "present": True, "status": status, "digest_match": True,
            "signer": {"common_name": "Contoso"}}
    base.update(kw)
    return base


PE_UNSIGNED = {"valid_pe": True, "signature_present": False}
PE_SIGNED = {"valid_pe": True, "signature_present": True}
RISKY = [yara("r1", "high", "injection"), yara("r2", "high", "persistence"), yara("r3", "high", "ransomware")]


class SignatureScoringTests(unittest.TestCase):
    def test_modified_after_signing_adds_points(self):
        r = score(pe_result=PE_SIGNED, signature=sig("modified", digest_match=False))
        self.assertEqual(r["breakdown"]["provenance"], 8)

    def test_self_signed_and_untrusted_are_small(self):
        self.assertEqual(score(pe_result=PE_SIGNED, signature=sig("self_signed"))["breakdown"]["provenance"], 2)
        self.assertEqual(score(pe_result=PE_SIGNED, signature=sig("untrusted"))["breakdown"]["provenance"], 3)

    def test_plain_signed_unverified_gets_no_credit_or_penalty(self):
        r = score(pe_result=PE_SIGNED, signature=sig("signed"), yara_result={"matches": RISKY})
        base = score(pe_result=PE_SIGNED, yara_result={"matches": RISKY})
        self.assertEqual(r["score"], base["score"])
        self.assertEqual(r["signature_credit"], 0)

    def test_trusted_signature_lowers_score_without_changing_verdict(self):
        base = score(pe_result=PE_SIGNED, yara_result={"matches": RISKY})
        r = score(pe_result=PE_SIGNED, signature=sig("trusted"), yara_result={"matches": RISKY})
        self.assertEqual(r["verdict"], base["verdict"])
        self.assertEqual(r["signature_credit"], base["score"] - r["score"])
        self.assertLessEqual(r["signature_credit"], scoring.TRUSTED_SIGNATURE_CREDIT)
        self.assertGreaterEqual(r["score"], 0)
        self.assertTrue(any("verified by Windows" in x for x in r["reasons"]))
        self.assertTrue(all(v >= 0 for v in r["breakdown"].values()))

    def test_credit_never_lowers_the_verdict_at_any_score(self):
        for pts in range(0, 101):
            floor = max([t for _, t in scoring.VERDICT_BANDS if t <= pts] or [0])
            credit = max(0, min(scoring.TRUSTED_SIGNATURE_CREDIT, pts - floor))
            self.assertEqual(scoring.verdict_for(pts - credit), scoring.verdict_for(pts), pts)

    def test_credit_never_goes_below_zero(self):
        r = score(pe_result=PE_SIGNED, signature=sig("trusted"))
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["signature_credit"], 0)

    def test_no_credit_when_virustotal_flags_it(self):
        vt = {"checked": True, "malicious": 12, "total_engines": 70}
        r = score(pe_result=PE_SIGNED, signature=sig("trusted"), vt_result=vt)
        self.assertEqual(r["signature_credit"], 0)
        self.assertGreaterEqual(r["score"], 70)

    def test_no_credit_if_digest_mismatch(self):
        r = score(pe_result=PE_SIGNED, signature=sig("trusted", digest_match=False), yara_result={"matches": RISKY})
        self.assertEqual(r["signature_credit"], 0)

    def test_catalog_trusted_waives_unsigned_penalty(self):
        trusted = sig("trusted", present=False, signer=None)
        self.assertEqual(score(pe_result=PE_UNSIGNED, signature=trusted)["breakdown"]["provenance"], 0)
        self.assertEqual(score(pe_result=PE_UNSIGNED)["breakdown"]["provenance"], 3)

    def test_unreadable_signature_scores_nothing(self):
        r = score(pe_result=PE_SIGNED, signature=sig("unreadable"))
        self.assertEqual(r["score"], 0)

    def test_signature_scored_without_pefile(self):
        r = score(pe_result={"valid_pe": False}, signature=sig("modified", digest_match=False))
        self.assertEqual(r["breakdown"]["provenance"], 8)
