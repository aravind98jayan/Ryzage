"""The scan worker process (core/scanproc.py): results, cancel, pause, crash and fallback behaviour."""

import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from ryzage_gui.core import scanproc


def make_files(folder, count):
    paths = []
    for i in range(count):
        path = os.path.join(folder, "f{:02d}.txt".format(i))
        with open(path, "w") as handle:
            handle.write("hello {}\n".format(i))
        paths.append(path)
    return paths


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def run_batch(self, paths, cancel=lambda: False, paused=lambda: False, **opts):
        base = {"use_vt": False, "max_size_mb": 100, "recursive": True, "exclusions": [], "incremental": False}
        base.update(opts)
        return list(scanproc.run_batch(paths, base, cancel, paused))

    def test_scans_every_file_in_a_separate_process(self):
        make_files(self.tmp.name, 5)
        messages = self.run_batch([self.tmp.name])
        kinds = [m[0] for m in messages]
        self.assertEqual(kinds.count("start"), 5)
        self.assertEqual(kinds.count("result"), 5)
        self.assertEqual(kinds[-1], "done")
        self.assertEqual(messages[-1][1]["ok"], 5)
        self.assertIn("risk_assessment", [m for m in messages if m[0] == "result"][0][1])

    def test_exclusions_reach_the_worker(self):
        make_files(self.tmp.name, 3)
        messages = self.run_batch([self.tmp.name], exclusions=[".txt"])
        self.assertEqual(messages[-1][1]["total"], 0)
        self.assertEqual(messages[-1][1]["excluded"], 3)

    def test_stop_ends_the_batch_early(self):
        make_files(self.tmp.name, 30)
        seen = []

        def cancel():
            return len(seen) >= 2
        out = []
        for msg in scanproc.run_batch([self.tmp.name], {"recursive": True}, cancel, lambda: False):
            out.append(msg)
            seen.append(msg) if msg[0] == "start" else None
        self.assertEqual(out[-1][0], "done")
        self.assertTrue(out[-1][1]["cancelled"])
        self.assertLess(out[-1][1]["ok"], 30)

    def test_pause_holds_the_next_file_until_resumed(self):
        make_files(self.tmp.name, 20)
        state = {"paused": False}
        starts = []

        def resume_later():
            time.sleep(1.5)
            state["paused"] = False
        out = []
        for msg in scanproc.run_batch([self.tmp.name], {"recursive": True}, lambda: False, lambda: state["paused"]):
            out.append(msg)
            if msg[0] == "start":
                starts.append(time.monotonic())
                if len(starts) == 3:
                    state["paused"] = True
                    threading.Thread(target=resume_later, daemon=True).start()
        self.assertEqual(out[-1][0], "done")
        self.assertEqual(out[-1][1]["ok"], 20)
        gaps = [b - a for a, b in zip(starts, starts[1:])]
        self.assertGreater(max(gaps), 1.0)          # the batch really stood still while paused

    def test_unavailable_worker_is_reported_before_anything_runs(self):
        class Boom:
            def Process(self, *a, **k):
                raise OSError("no processes here")

            def Queue(self):
                return mock.Mock()

            def Event(self):
                return mock.Mock()
        with mock.patch("multiprocessing.get_context", return_value=Boom()):
            with self.assertRaises(scanproc.WorkerUnavailable):
                list(scanproc.run_batch(["x"], {}, lambda: False, lambda: False))

    def test_a_worker_that_dies_part_way_is_reported_as_crashed(self):
        make_files(self.tmp.name, 6)
        messages = []
        with mock.patch.object(scanproc, "_worker", _dying_worker):
            for msg in scanproc.run_batch([self.tmp.name], {"recursive": True}, lambda: False, lambda: False):
                messages.append(msg)
        self.assertEqual(messages[-1][0], "crashed")
        self.assertTrue(messages[-1][1])
        self.assertGreaterEqual(messages[-1][2]["failed"], 1)

    def test_seen_checker_never_writes(self):
        with mock.patch("ryzage_gui.core.paths.history_db", return_value=os.path.join(self.tmp.name, "missing.db")):
            self.assertIsNone(scanproc._seen_checker())


def _dying_worker(paths, opts, out, cancel, pause):
    """Says it is ready, starts one file, then dies the way a native crash would."""
    out.put(("ready",))
    out.put(("start", paths[0], 1, 6))
    time.sleep(0.2)
    os._exit(3)


if __name__ == "__main__":
    unittest.main()
