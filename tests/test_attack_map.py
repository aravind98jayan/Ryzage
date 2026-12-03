import json
import os
import tempfile
import unittest

from analyzers import attack_map
from ryzage_gui.core import attack, exporters, viewmodel
from ryzage_gui.core.history import HistoryStore
from tests.test_gui_dashboard import report


def risk(**fam):
    return {"evidence": [{"family": f, "points": p} for f, p in fam.items()]}


def imports(*names, family="injection"):
    return {"suspicious_imports": [{"function": n, "family": family} for n in names]}


def kw(keyword, family, strength="weak"):
    return {"keyword_hits": [{"keyword": keyword, "family": family, "strength": strength}]}


def ids(items):
    return [t["id"] for t in items]


class DeriveTests(unittest.TestCase):
    def test_every_mapped_id_is_in_the_table(self):
        for tid, _family in attack_map.KEYWORD_MAP.values():
            self.assertIn(tid, attack_map.TECHNIQUES)

    def test_injection_chain(self):
        found = attack_map.derive(imports("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"), {}, {}, None,
                                  risk(injection=12))
        self.assertEqual(ids(found), ["T1055"])
        self.assertEqual(found[0]["sources"], ["imports"])

    def test_hollowing_apc_and_hijack(self):
        found = attack_map.derive(imports("NtUnmapViewOfSection", "SetThreadContext", "QueueUserAPC"), {}, {}, None,
                                  risk(injection=9))
        self.assertEqual(set(ids(found)), {"T1055.012", "T1055.004"})
        solo = attack_map.derive(imports("SetThreadContext", "VirtualAllocEx"), {}, {}, None, risk(injection=5))
        self.assertIn("T1055.003", ids(solo))

    def test_family_gate_blocks_weak_evidence(self):
        self.assertEqual(attack_map.derive(imports("VirtualAllocEx"), {}, {}, None, risk(injection=2)), [])
        self.assertEqual(attack_map.derive({}, kw("cmd.exe", "execution"), {}, None, risk(execution=2)), [])

    def test_keywords(self):
        found = attack_map.derive({}, kw("vssadmin delete shadows", "defense_evasion", "strong"), {}, None,
                                  risk(defense_evasion=8))
        self.assertEqual(ids(found), ["T1490"])
        found = attack_map.derive({}, kw("frombase64string", "powershell"), {}, None, risk(powershell=6))
        self.assertEqual(ids(found), ["T1140"])

    def test_generic_apis_map_to_nothing(self):
        pe = {"suspicious_imports": [{"function": "ShellExecuteW", "family": "execution"},
                                     {"function": "CreateToolhelp32Snapshot", "family": "recon"},
                                     {"function": "InternetOpenA", "family": "network_api"}]}
        self.assertEqual(attack_map.derive(pe, {}, {}, None, risk(execution=9, recon=9, network_api=9)), [])

    def test_yara_ids_always_included_and_merged(self):
        yara = {"matches": [{"rule": "Inject", "attack": "T1055"}]}
        found = attack_map.derive(imports("VirtualAllocEx", "WriteProcessMemory"), {}, yara, None, risk(injection=10))
        self.assertEqual(ids(found), ["T1055"])
        self.assertEqual(found[0]["sources"], ["imports", "yara"])
        self.assertEqual(ids(attack_map.derive({}, {}, yara, None, None)), ["T1055"])

    def test_packing_structure(self):
        pe = {"suspicious_sections": ["UPX0"]}
        self.assertEqual(ids(attack_map.derive(pe, {}, {}, None, None)), ["T1027.002"])
        pe = {"sections": [{"name": ".text", "flagged": True}]}
        self.assertEqual(ids(attack_map.derive(pe, {}, {}, {"rwx_sections": [".text"]}, None)), ["T1027.002"])
        self.assertEqual(attack_map.derive(pe, {}, {}, {}, None), [])

    def test_persistence_key_and_garbage_input(self):
        found = attack_map.derive({}, {"persistence_keys": ["Software\\...\\Run"]}, {}, None, risk(persistence=5))
        self.assertEqual(ids(found), ["T1547.001"])
        for bad in (None, {}, {"keyword_hits": None, "suspicious_imports": None}):
            attack_map.derive(bad, bad, bad, bad, bad)


class IntegrationTests(unittest.TestCase):
    def test_extract_prefers_derived_then_falls_back_to_yara(self):
        rep = report(attacks=["T1055"])
        self.assertEqual(attack.extract_techniques(rep), ["T1055"])
        rep["attack"] = [{"id": "T1486"}, {"id": "T1486"}, {"id": "T1490"}]
        self.assertEqual(attack.extract_techniques(rep), ["T1486", "T1490"])

    def test_rows_and_text(self):
        rep = report()
        rep["attack"] = [{"id": "T1490", "name": "Inhibit system recovery", "tactics": ["Impact"],
                          "sources": ["strings"], "evidence": "Strings: vssadmin delete shadows"}]
        self.assertEqual(viewmodel.attack_rows(rep)[0][:3], ("T1490", "Inhibit system recovery", "Impact"))
        self.assertIn("vssadmin", viewmodel.format_attack_text(rep))

    def test_history_counts_derived_techniques(self):
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        rep = report("a.exe", "HIGH", 60, sha="%064x" % 1)
        rep["attack"] = [{"id": "T1486"}]
        store.add(rep)
        self.assertEqual(store.technique_counts(), {"T1486": 1})

    def test_navigator_layer_for_a_report(self):
        rep = report("evil.exe")
        rep["attack"] = [{"id": "T1055", "name": "Process injection", "tactics": [], "sources": ["imports"],
                          "evidence": "Imports: VirtualAllocEx"}]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "l.json")
            self.assertEqual(exporters.export_navigator_layer(rep, path), 1)
            with open(path) as fh:
                layer = json.load(fh)
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertEqual(layer["versions"]["layer"], "4.5")
        self.assertEqual(layer["techniques"][0]["techniqueID"], "T1055")
        self.assertIn("VirtualAllocEx", layer["techniques"][0]["comment"])

    def test_history_layer_and_empty(self):
        layer = exporters.navigator_layer({"T1055": 3, "T1486": 1}, "x")
        self.assertEqual(layer["gradient"]["maxValue"], 3)
        self.assertEqual(exporters.navigator_layer({}, "x")["techniques"], [])

    def test_html_export_has_attack_and_signature(self):
        rep = report()
        rep["attack"] = [{"id": "T1055", "name": "<b>x</b>", "tactics": [], "sources": ["yara"], "evidence": ""}]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.html")
            exporters.export_html(rep, path)
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        self.assertIn("T1055", text)
        self.assertNotIn("<b>x</b>", text)
        self.assertIn("Digital signature", text)


if __name__ == "__main__":
    unittest.main()
