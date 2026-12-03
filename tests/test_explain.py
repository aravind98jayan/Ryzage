import re
import unittest

import scoring
from ryzage_gui.core import explain
from tests.test_gui_dashboard import report


class ExplainTests(unittest.TestCase):
    def test_every_scoring_family_and_yara_family_has_knowledge(self):
        for family in scoring.FAMILY_LABELS:
            self.assertIn(family, explain.KB, family)
        with open("rules/suspicious.yar", encoding="utf-8") as fh:
            families = set(re.findall(r'family = "(\w+)"', fh.read())) - {"test"}
        for family in families:
            self.assertIn(family, explain.KB, family)

    def test_entries_are_complete(self):
        for family, info in explain.KB.items():
            for key in ("what", "why", "innocent", "verify"):
                self.assertTrue(info.get(key), (family, key))
            self.assertGreaterEqual(len(info["verify"]), 1)

    def test_cards_follow_evidence_order_and_levels(self):
        rep = report()
        rep["risk_assessment"]["evidence"] = [
            {"family": "injection", "points": 12, "sources": ["imports", "yara"], "labels": ["chain"]},
            {"family": "unsigned", "points": 3, "sources": ["pe"], "labels": ["No digital-signature table"]},
            {"family": "never_heard_of_it", "points": 7, "sources": ["x"], "labels": []}]
        cards = explain.explain_report(rep)["cards"]
        self.assertEqual([c["family"] for c in cards], ["injection", "unsigned", "never_heard_of_it"])
        self.assertEqual([c["level"] for c in cards], ["Strong", "Minor", "Moderate"])
        self.assertTrue(cards[2]["verify"])                       # unknown families still get guidance

    def test_summary_lines(self):
        rep = report()
        rep["risk_assessment"]["evidence"] = []
        rep["risk_assessment"]["signature_credit"] = 15
        rep["signature"] = {"applicable": True, "summary": "Valid signature by Contoso."}
        rep["known_good"] = {"source": "golden", "ignored": False}
        rep["virustotal"] = {"checked": True, "malicious": 0, "not_found": False}
        text = " ".join(explain.explain_report(rep)["summary"])
        self.assertIn("Contoso", text)
        self.assertIn("golden", text)
        self.assertIn("lowered by 15", text)

    def test_clean_file_message_and_robustness(self):
        rep = report()
        rep["risk_assessment"]["evidence"] = []
        self.assertIn("not a guarantee", explain.format_explain_text(rep))
        for bad in ({}, {"risk_assessment": None}, {"risk_assessment": {"evidence": None}}):
            explain.explain_report(bad)
        self.assertIn("Why it matters", explain.format_explain_text(
            {"risk_assessment": {"evidence": [{"family": "ransomware", "points": 8}]}}))


if __name__ == "__main__":
    unittest.main()
