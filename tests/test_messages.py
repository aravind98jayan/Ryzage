import unittest

from ryzage_gui.core import messages as m


class Wording(unittest.TestCase):
    def test_delete(self):
        ask = m.delete_confirm("invoice.exe")
        self.assertEqual(ask["text"], "Are you sure you want to delete 'invoice.exe'?")
        self.assertEqual(ask["yes"], "Yes, delete it")
        done = m.delete_done("invoice.exe", True)
        self.assertIn("Recycle Bin", done["text"])
        self.assertIn("Empty the Recycle Bin to remove it for good", done["text"])
        self.assertIn("Trash", m.delete_done("x", False)["text"])

    def test_quarantine(self):
        ask = m.quarantine_confirm("invoice.exe")
        self.assertEqual(ask["text"], "Are you sure? 'invoice.exe' will be moved to the quarantine vault!")
        self.assertEqual(ask["yes"], "Quarantine")
        done = m.quarantine_done("invoice.exe", 5)["text"]
        self.assertIn("made read-only", done)
        self.assertIn("Restore it from the Quarantine page", done)
        self.assertIn("deleted after 5 days", done)
        self.assertIn("after 1 day.", m.quarantine_done("x", 1)["text"])
        self.assertNotIn("deleted after", m.quarantine_done("x", 0)["text"])      # 0 = never: no false promise

    def test_trust(self):
        ask = m.trust_confirm("invoice.exe")
        self.assertEqual(ask["text"], "Do you want to trust this file, 'invoice.exe'?")
        self.assertEqual(ask["detail"], "Only trust it if you're sure it's safe!")
        self.assertEqual(ask["yes"], "Yes, trust it")
        self.assertIn("It will be restored", m.trust_confirm("x", "It will be restored to C:\\a.")["detail"])
        done = m.trust_done("invoice.exe")["text"]
        self.assertIn("no longer appears under Needs attention", done)
        self.assertIn("If the file is changed, it is checked again", done)

    def test_view_info_describes_only_the_current_mode(self):
        basic, pro = m.view_info("basic"), m.view_info("pro")
        self.assertEqual(basic["title"], "Basic view")
        self.assertTrue(basic["text"].startswith(
            "Basic shows a plain-language summary of each file and the actions you can take: Trust, Quarantine, "
            "Delete and Open folder."))
        self.assertNotIn("Pro adds", basic["text"])
        self.assertEqual(pro["title"], "Pro view")
        self.assertTrue(pro["text"].startswith(
            "Pro adds the technical detail: file hashes, signature information, the full score breakdown and evidence, "
            "the Explain and ATT&CK tabs, and report exports."))
        self.assertNotIn("Basic shows", pro["text"])
        self.assertGreater(len(basic["text"]), 300)         # each has its own, denser explanation
        self.assertGreater(len(pro["text"]), 300)
        self.assertEqual(m.view_info("anything-else")["title"], "Basic view")

    def test_basic_summary_wording(self):
        from ryzage_gui.core import viewmodel
        high = viewmodel._PLAIN_ADVICE["HIGH"]
        self.assertTrue(high.startswith("This file has several malicious/threat indicators. Do not open it unless you are sure."))
        self.assertNotIn("where it came from", high)
        for text in viewmodel._PLAIN_ADVICE.values():
            self.assertNotIn("where it came from", text)

if __name__ == "__main__":
    unittest.main()
