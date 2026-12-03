"""The version is v2.B.C: B = the X entries, C = the Y entries plus the Z entries in docs/VERSION_LEDGER.md."""

import os
import re
import unittest

import main
import ryzage_gui

LEDGER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "VERSION_LEDGER.md")


def counts():
    found = {"X": 0, "Y": 0, "Z": 0}
    with open(LEDGER, encoding="utf-8") as fh:
        for line in fh:
            m = re.match(r"^([XYZ])\d+\. \S", line)
            if m:
                found[m.group(1)] += 1
    return found


class VersionTests(unittest.TestCase):
    def test_version_matches_the_ledger(self):
        c = counts()
        self.assertEqual(main.__version__, "2.{}.{}".format(c["X"], c["Y"] + c["Z"]),
                         "add the change to docs/VERSION_LEDGER.md and update __version__ in both places")

    def test_cli_and_gui_agree(self):
        self.assertEqual(main.__version__, ryzage_gui.__version__)

    def test_ledger_numbers_are_sequential(self):
        with open(LEDGER, encoding="utf-8") as fh:
            lines = [l for l in fh if re.match(r"^[XYZ]\d+\. ", l)]
        for letter in "XYZ":
            nums = [int(re.match(r"^[XYZ](\d+)\.", l).group(1)) for l in lines if l.startswith(letter)]
            self.assertEqual(nums, list(range(1, len(nums) + 1)), letter)


if __name__ == "__main__":
    unittest.main()
