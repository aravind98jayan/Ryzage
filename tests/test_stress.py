"""Hard tests: hostile inputs, scale, concurrency and responsiveness.

Quick versions run by default. Set RYZAGE_STRESS=1 to add the 100 MB runs.
"""

import ctypes
import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
from unittest import mock

import main as engine
from analyzers import strings_scan
from ryzage_gui.core import dashboard, monitor, quarantine, service, settings
from ryzage_gui.core.history import HistoryStore
from tests.pe_builder import build_pe
from tests.test_analyzers import TempFileCase
from tests.test_gui_core import IsolatedHome
from tests.test_gui_dashboard import report

HEAVY = os.environ.get("RYZAGE_STRESS") == "1"
engine.QUIET = True
X, W, R = 0x20000000, 0x80000000, 0x40000000


def max_stall_ms(work):
    """Run work() in a thread; return how long the calling thread was starved (= UI freeze) in ms."""
    done, stalls = threading.Event(), []

    def run():
        try:
            work()
        finally:
            done.set()
    thread = threading.Thread(target=run)
    thread.start()
    last = time.perf_counter()
    while not done.is_set():
        time.sleep(0.005)
        now = time.perf_counter()
        stalls.append(now - last - 0.005)
        last = now
    thread.join()
    return max(stalls + [0]) * 1000


class HostileFileTests(TempFileCase):
    def corpus(self):
        rnd = random.Random(1234)
        files = {
            "empty": b"", "one_byte": b"M", "mz_only": b"MZ", "nuls_1mb": bytes(1 << 20),
            "random_2mb": os.urandom(2 << 20), "oneline_3mb": b"A" * (3 << 20),
            "urls_200k": b"http://a.example/x " * 200_000, "hkey_flood": b"HKEY_" * 400_000,
            "dots": b"1." * 1_000_000, "bom_utf16": "\ufeffpowershell -enc AAAA".encode("utf-16"),
            "tiny_strings": b"abcd\x00" * 300_000, "http_then_junk": b"http://" + b"a" * (4 << 20),
            "ctrl_chars": bytes(rnd.getrandbits(8) % 32 for _ in range(500_000)),
        }
        pe = build_pe([(".text", X | R, b"\x90" * 600), ("UPX1", X | W | R, b"\xcc" * 600)])
        files["valid_pe"] = pe
        for cut in (0x10, 0x3C, 0x40, 0x44, 0x80, 0x100, 0x1FF, 0x200, len(pe) - 7):
            files["pe_cut_%x" % cut] = pe[:cut]
        for i in range(60):                       # byte-flipped PEs (header corruption)
            mutated = bytearray(pe)
            for _ in range(rnd.randint(1, 12)):
                mutated[rnd.randrange(0, min(len(mutated), 0x200))] = rnd.getrandbits(8)
            files["pe_mut_%d" % i] = bytes(mutated)
        return files

    def test_nothing_in_the_corpus_crashes_the_engine(self):
        for name, data in self.corpus().items():
            path = self.write(name + ".bin", data)
            start = time.monotonic()
            rep = engine.analyze_file(path, max_size_mb=0)
            self.assertLess(time.monotonic() - start, 30, name)
            risk = rep["risk_assessment"]
            self.assertTrue(0 <= risk["score"] <= 100, name)
            self.assertEqual(rep["meta"]["stage_errors"], [], name)
            json.dumps(rep, default=str)

    def test_awkward_file_names(self):
        # Keep the full path below Windows' legacy MAX_PATH limit: tempfile
        # roots can already be long inside packaged or sandboxed environments.
        names = ["файл with spaces.exe", "日本語.exe", "-dash-start.exe", "emoji_\U0001F600.exe", "a" * 100 + ".exe", "semi;colon&amp.exe"]
        if os.name != "nt":                      # Windows does not allow a double quote or a line break in a name
            names += ["quote'\"name.exe", "new\nline.exe"]
        for name in names:
            path = self.write(name, b"MZ hello")
            rep = engine.analyze_file(path)
            self.assertEqual(rep["file"], path)
            store = HistoryStore(":memory:")
            store.add(rep)
            self.assertEqual(store.list()[0]["path"], path)
            store.close()

    def test_unreadable_file_is_reported_not_fatal(self):
        if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root can read a chmod-0 file")
        path = self.write("locked.bin", b"secret")
        handle = None
        if os.name == "nt":
            kernel32 = ctypes.windll.kernel32
            kernel32.CreateFileW.restype = ctypes.c_void_p
            kernel32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                                              ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                                              ctypes.c_void_p]
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            # Read access with no sharing: every later open of the file fails, like a locked file.
            handle = kernel32.CreateFileW(path, 0x80000000, 0, None, 3, 0x80, None)
            if not handle or handle == ctypes.c_void_p(-1).value:
                self.skipTest("could not lock the file")
        else:
            os.chmod(path, 0)
        reports = []
        try:
            summary = service.scan_files([path], on_result=reports.append)
        finally:
            if handle:
                kernel32.CloseHandle(handle)
            else:
                os.chmod(path, 0o600)
        self.assertIn((summary["ok"], summary["failed"]), ((0, 1), (1, 0)))
        if reports:
            notes = " ".join(reports[0]["risk_assessment"].get("notes") or [])
            self.assertIn("INCOMPLETE ANALYSIS", notes)

    def test_link_loop_and_deep_trees_do_not_hang(self):
        deep = self._dir.name
        for i in range(20):
            deep = os.path.join(deep, "d%d" % i)
        os.makedirs(deep)
        with open(os.path.join(deep, "leaf.txt"), "wb") as fh:
            fh.write(b"x")
        link = os.path.join(self._dir.name, "loop")
        if os.name == "nt":
            # Symlinks need admin rights on Windows; a directory junction does not and is followed by os.walk.
            made = subprocess.run(["cmd", "/c", "mklink", "/J", link, self._dir.name],
                                  capture_output=True, text=True)
            if made.returncode != 0:
                self.skipTest("could not create a junction")
        else:
            os.symlink(self._dir.name, link)
        try:
            start = time.monotonic()
            files = service.expand_paths([self._dir.name], recursive=True)
            self.assertLess(time.monotonic() - start, 5)
            self.assertEqual(len(files), 1, files)
            self.assertTrue(files[0].endswith("leaf.txt"))
            self.assertEqual(len({os.path.realpath(f) for f in files}), 1)
        finally:
            if os.name == "nt":
                os.rmdir(link)          # removes the junction, not its target
            else:
                os.unlink(link)


class RegexWorstCaseTests(TempFileCase):
    def test_pathological_inputs_finish_quickly(self):
        cases = {"http_junk": b"http://" + b"a" * (5 << 20), "hkey": b"HKEY_" + b"A" * (3 << 20),
                 "dotted": b"1." * (2 << 20), "digits": b"1" * (4 << 20), "run_key": b"CurrentVersion\\Run" * 100_000,
                 "mixed": (b"10.0." * 50 + b"\n") * 20_000}
        for name, data in cases.items():
            start = time.monotonic()
            strings_scan.analyze_strings(self.write(name, data))
            self.assertLess(time.monotonic() - start, 15, name)


class ChunkBoundaryTests(TempFileCase):
    def test_indicators_straddling_chunk_borders_are_found(self):
        chunk = strings_scan.CHUNK_SIZE
        needle = b" powershell http://evil.top/x CurrentVersion\\Run "
        for shift in (-len(needle) // 2, -5, -1, 0, 1, 7, len(needle) // 2 + 3):
            data = bytearray(b"\x01" * (chunk * 2 + 100))
            at = chunk + shift - len(needle) // 2
            data[at:at + len(needle)] = needle
            result = strings_scan.analyze_strings(self.write("b%d.bin" % shift, bytes(data)))
            self.assertIn("powershell", result["suspicious_keywords"], shift)
            self.assertIn("http://evil.top/x", result["urls"], shift)
            self.assertTrue(result["persistence_keys"], shift)

    def test_string_counts_match_a_whole_file_reference(self):
        rnd = random.Random(7)
        words = [b"alpha", b"beta1234", b"http://x.example/y", b"GetProcAddress", b"zz", b"\x00\x01"]
        data = b"".join(rnd.choice(words) + bytes([rnd.randrange(0, 32)]) for _ in range(500_000))
        data += "wide string here".encode("utf-16-le") + b"\x00\x00"
        path = self.write("ref.bin", data)
        result = strings_scan.analyze_strings(path)
        ascii_ref = len(strings_scan.ASCII_RE.findall(data))
        wide_ref = len(strings_scan.WIDE_RE.findall(data))
        self.assertEqual(result["total_strings"], ascii_ref + wide_ref)
        self.assertEqual(result["wide_strings"], wide_ref)

    def test_collected_indicators_are_bounded(self):
        data = b"\n".join(b"http://h%d.example/p" % i for i in range(30_000))
        result = strings_scan.analyze_strings(self.write("many.bin", data))
        self.assertLessEqual(len(result["urls"]), strings_scan.MAX_LIST)


class ResponsivenessTests(TempFileCase):
    def test_string_scan_never_freezes_the_ui_thread(self):
        text = (b"The quick brown fox http://example.org/a?b=1 jumps over 10.1.2.3 lazy dogs.\n" * 160_000)
        path = self.write("text.txt", text + os.urandom(4 << 20))
        stall = max_stall_ms(lambda: strings_scan.analyze_strings(path))
        self.assertLess(stall, 400, "UI thread starved for %.0f ms" % stall)

    def test_full_analysis_never_freezes_the_ui_thread(self):
        path = self.write("mixed.bin", os.urandom(6 << 20) + b"vssadmin delete shadows" * 50_000)
        stall = max_stall_ms(lambda: engine.analyze_file(path, max_size_mb=0))
        self.assertLess(stall, 400, "UI thread starved for %.0f ms" % stall)

    def test_memory_stays_bounded_on_a_big_text_file(self):
        path = self.write("big.txt", b"The quick brown fox http://example.org/a?b=1 jumps over 10.1.2.3 lazy dogs.\n" * 100_000)   # 8 MB
        tracemalloc.start()
        try:
            strings_scan.analyze_strings(path)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak / 1e6, 40, "peak %.0f MB for an 8 MB file" % (peak / 1e6))

    @unittest.skipUnless(HEAVY, "set RYZAGE_STRESS=1")
    def test_100mb_files_stay_responsive(self):
        for kind, make in (("random", lambda n: os.urandom(n)), ("text", lambda n: b"fox http://e.org/a 10.1.2.3 dogs\n" * (n // 33))):
            path = os.path.join(self._dir.name, kind)
            with open(path, "wb") as fh:
                for _ in range(25):
                    fh.write(make(4 << 20))
            stall = max_stall_ms(lambda: engine.analyze_file(path, max_size_mb=0))
            self.assertLess(stall, 500, kind)
            os.remove(path)


class ConcurrencyTests(unittest.TestCase):
    def test_database_survives_parallel_writers_readers_and_deleters(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = HistoryStore(os.path.join(tmp, "h.sqlite3"))
            errors, stop = [], threading.Event()

            def writer(n):
                try:
                    for i in range(120):
                        store.add(report("w%d_%d.exe" % (n, i), random.choice(["HIGH", "LOW", "CRITICAL"]), 10,
                                         sha="%064x" % (n * 1000 + i), attacks=["T1055"]))
                        store.record_vt_lookup()
                except Exception as exc:
                    errors.append(("w", exc))

            def reader():
                try:
                    s = settings.Settings()
                    while not stop.is_set():
                        store.list(limit=50)
                        store.attention_candidates()
                        dashboard.build(store, s, {}, check_files=False)
                        store.top_techniques()
                except Exception as exc:
                    errors.append(("r", exc))

            def deleter():
                try:
                    while not stop.is_set():
                        rows = store.list(limit=5)
                        store.delete([r["id"] for r in rows[:2]])
                        store.trust("%064x" % random.randrange(10**6), "x")
                        time.sleep(0.01)
                except Exception as exc:
                    errors.append(("d", exc))
            writers = [threading.Thread(target=writer, args=(n,)) for n in range(6)]
            others = [threading.Thread(target=reader) for _ in range(3)] + [threading.Thread(target=deleter)]
            for t in writers + others:
                t.start()
            for t in writers:
                t.join(60)
            stop.set()
            for t in others:
                t.join(30)
            self.assertEqual(errors, [])
            self.assertEqual(store.vt_today(), 720)
            self.assertGreater(store.count(), 0)
            store.close()

    def test_dashboard_build_is_fast_at_scale(self):
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        rep = report("a.exe", "HIGH", 50, attacks=["T1055"])
        for i in range(5000):
            rep["hashes"]["sha256"] = "%064x" % i
            rep["risk_assessment"]["verdict"] = ["LOW", "HIGH", "MEDIUM", "CRITICAL"][i % 4]
            store.add(rep)
        start = time.perf_counter()
        for _ in range(5):
            dashboard.build(store, settings.Settings(), {}, check_files=False)
        self.assertLess((time.perf_counter() - start) / 5, 0.4)
        start = time.perf_counter()
        store.list(search="a.exe", verdict="HIGH", limit=1000)
        self.assertLess(time.perf_counter() - start, 0.3)


class FloodAndChurnTests(IsolatedHome, TempFileCase):
    def setUp(self):
        IsolatedHome.setUp(self)
        TempFileCase.setUp(self)

    @unittest.skipUnless(__import__("importlib").util.find_spec("watchdog"), "watchdog not installed")
    def test_200_file_flood_is_fully_processed_once_each(self):
        seen, lock = [], threading.Lock()

        def factory(loc):
            return engine.WatchProcessor(settle=0, stable_timeout=10, console_alerts=False,
                                         on_report=lambda p, r: (lock.acquire(), seen.append(os.path.basename(p)), lock.release()))
        mgr = monitor.MonitorManager(factory)
        before = threading.active_count()
        mgr.apply([{"path": self._dir.name, "mode": "realtime", "paused": False}])
        time.sleep(0.4)
        for i in range(200):
            with open(os.path.join(self._dir.name, "flood_%03d.txt" % i), "wb") as fh:
                fh.write(b"hello %d" % i)
        deadline = time.time() + 90
        while len(seen) < 200 and time.time() < deadline:
            time.sleep(0.25)
        mgr.stop_all()
        self.assertEqual(len(seen), 200)
        self.assertEqual(len(set(seen)), 200)                                   # no duplicates
        time.sleep(0.3)
        self.assertLessEqual(threading.active_count(), before + 1)             # no leaked threads

    @unittest.skipUnless(__import__("importlib").util.find_spec("watchdog"), "watchdog not installed")
    def test_rapid_pause_resume_and_edits_do_not_leak_or_crash(self):
        dirs = [tempfile.mkdtemp() for _ in range(3)]
        self.addCleanup(lambda: [__import__("shutil").rmtree(d, ignore_errors=True) for d in dirs])
        mgr = monitor.MonitorManager(lambda loc: mock.Mock())
        before = threading.active_count()
        rnd = random.Random(3)
        for _ in range(60):
            locs = [{"path": d, "mode": rnd.choice(["realtime", "both", "scheduled"]), "paused": rnd.random() < 0.4} for d in dirs]
            status = mgr.apply(locs, enabled=rnd.random() < 0.8)
            self.assertEqual(set(status), set(dirs))
        mgr.apply([{"path": d, "mode": "realtime", "paused": False} for d in dirs])
        self.assertEqual(set(mgr._watchers), set(dirs))
        mgr.stop_all()
        time.sleep(0.5)
        self.assertLessEqual(threading.active_count(), before + 1)

    def test_300_file_incremental_scan_and_mid_scan_cancel(self):
        for i in range(300):
            self.write("f%03d.txt" % i, b"payload %d" % i)
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)

        def skip(path):
            st = os.stat(path)
            return store.is_unchanged(path, st.st_size, st.st_mtime)

        def remember(rep):
            st = os.stat(rep["file"])
            store.remember(rep["file"], st.st_size, st.st_mtime)
        start = time.monotonic()
        first = service.scan_files([self._dir.name], skip=skip, on_result=remember)
        self.assertEqual((first["ok"], first["skipped"]), (300, 0))
        second = service.scan_files([self._dir.name], skip=skip)
        self.assertEqual((second["ok"], second["skipped"]), (0, 300))
        self.assertLess(time.monotonic() - start, 60)
        seen = []
        cancelled = service.scan_files([self._dir.name], on_result=lambda r: seen.append(1), is_cancelled=lambda: len(seen) >= 10)
        self.assertTrue(cancelled["cancelled"])
        self.assertEqual(cancelled["ok"], 10)

    def test_quarantine_and_restore_60_awkward_files(self):
        import hashlib
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        reports, originals = [], {}
        names = ["évil %d.exe" % i if i % 3 == 0 else "日本語_%d.exe" % i if i % 3 == 1 else "plain_%d.exe" % i for i in range(60)]
        for i, name in enumerate(names):
            data = b"MZ" + os.urandom(64) + bytes([i])
            path = self.write(name, data)
            originals[path] = data
            reports.append(report(name, "HIGH", 60, sha=hashlib.sha256(data).hexdigest(), path=path))
        ids = [quarantine.quarantine_file(store, r) for r in reports]
        self.assertTrue(all(not os.path.exists(p) for p in originals))
        self.assertEqual(len(store.quarantine_list()), 60)
        self.assertEqual(len({r["stored_path"] for r in store.quarantine_list()}), 60)       # unique vault names
        for qid in ids:
            quarantine.restore(store, qid)
        for path, data in originals.items():
            with open(path, "rb") as fh:
                self.assertEqual(fh.read(), data)
        self.assertEqual(store.quarantine_list(), [])


class SettingsFuzzTests(IsolatedHome):
    def test_garbage_settings_files_never_crash_loading(self):
        from ryzage_gui.core import paths
        rnd = random.Random(5)
        payloads = [os.urandom(4096), b"", b"{", b"[]", b"null", b"\xff\xfe\x00{", b'{"locations": "x"}', b'{"locations": [1, null, {"path": 5}]}',
                    b'{"theme": ["a"], "alert_threshold": {"x": 1}}', b"[" * 5000 + b"]" * 5000, b'{"last_runs": [1,2,3]}',
                    json.dumps({"locations": [{"path": "/a" * 5000, "mode": "both"}] * 3000}).encode(), b'{"splitter_sizes": [1e999, 5]}']
        payloads += [bytes(rnd.getrandbits(8) for _ in range(rnd.randint(1, 600))) for _ in range(100)]
        for payload in payloads:
            with open(paths.settings_file(), "wb") as fh:
                fh.write(payload)
            loaded = settings.load()
            self.assertIn(loaded.theme, settings.THEMES)
            self.assertTrue(1 <= loaded.alert_threshold <= 100)
            self.assertIsInstance(loaded.locations, list)


if __name__ == "__main__":
    unittest.main()


class RegexDosRegressionTests(TempFileCase):
    """A hostile file must never make the scanner quadratic (found by the corpus test: HKEY_ repeated hung >20 s)."""

    def test_repeated_hive_prefix_is_linear(self):
        for size in (200_000, 400_000):
            start = time.monotonic()
            strings_scan.analyze_strings(self.write("h%d" % size, b"HKEY_" * size))
            self.assertLess(time.monotonic() - start, 5, size)

    def test_registry_keys_are_still_found(self):
        result = strings_scan.analyze_strings(self.write("r", b"x HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run y"))
        self.assertTrue(any(k.startswith("HKEY_CURRENT_USER\\Software") for k in result["registry_keys"]))

    def test_yara_regex_is_bounded(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "rules", "suspicious.yar"), encoding="utf-8") as fh:
            rules = fh.read()
        self.assertNotRegex(rules, r"\[a-z0-9\\-\\\.\]\+")


class BugHuntRegressionTests(TempFileCase):
    """Bugs found in the second hard-testing round."""

    def test_entropy_scan_yields_the_gil(self):
        # was 600 ms of UI starvation on a 7 MB file: the window loop never handed the GIL over
        from analyzers import entropy
        path = self.write("rand.bin", os.urandom(8 << 20))
        stall = max_stall_ms(lambda: entropy.analyze_file_entropy(path))
        self.assertLess(stall, 250, "UI thread starved for %.0f ms" % stall)

    def test_table_entropy_matches_the_textbook_formula(self):
        import math
        from collections import Counter
        from analyzers import entropy
        rnd = random.Random(3)
        for n in (1, 2, 17, 256, 1023, 1024):
            for data in (os.urandom(n), bytes(rnd.choice(b"abc") for _ in range(n)), b"\x00" * n):
                counts = Counter(data)
                expected = -sum(c / n * math.log2(c / n) for c in counts.values())
                self.assertAlmostEqual(entropy._entropy_from_counts(counts.values(), n), expected, places=9)
        self.assertEqual(entropy._entropy_from_counts([], 0), 0.0)

    def test_recursive_walk_skips_kernel_pseudo_filesystems(self):
        root = tempfile.mkdtemp()
        for name in ("proc", "sys", "keep"):
            os.makedirs(os.path.join(root, name, "sub"))
            open(os.path.join(root, name, "sub", "f.txt"), "w").close()
        fake = frozenset(os.path.abspath(os.path.join(root, n)) for n in ("proc", "sys"))
        with mock.patch.object(engine, "PSEUDO_FS_DIRS", fake):
            files = engine.collect_files(root, recursive=True)
        self.assertEqual([os.path.relpath(f, root) for f in files], [os.path.join("keep", "sub", "f.txt")])
        # an explicit request for such a folder is still honoured
        with mock.patch.object(engine, "PSEUDO_FS_DIRS", fake):
            self.assertEqual(len(engine.collect_files(os.path.join(root, "proc"), recursive=True)), 1)

    def test_watcher_stop_never_blocks_and_drops_the_queue(self):
        import types
        from ryzage_gui.core.watcher import FolderWatcher

        class Handler:
            pass

        class Observer:
            def schedule(self, *a, **k): pass
            def start(self): pass
            def stop(self): pass
            def join(self, timeout=None): pass

        modules = {"watchdog": types.ModuleType("watchdog"), "watchdog.events": types.ModuleType("watchdog.events"),
                   "watchdog.observers": types.ModuleType("watchdog.observers")}
        modules["watchdog.events"].FileSystemEventHandler = Handler
        modules["watchdog.observers"].Observer = Observer
        handled, release = [], threading.Event()

        class Slow:
            def handle(self, path):
                release.wait(10)
                handled.append(path)

        with mock.patch.dict(sys.modules, modules):
            watcher = FolderWatcher(tempfile.gettempdir(), Slow(), workers=2)
            watcher.start()
            for i in range(10):
                watcher._queue.put("f%d" % i)
            time.sleep(0.2)                      # both workers are now busy
            start = time.monotonic()
            watcher.stop()
            elapsed = time.monotonic() - start
            release.set()
            time.sleep(0.5)
        self.assertLess(elapsed, 1.5, "stop() blocked for %.1f s" % elapsed)
        self.assertLessEqual(len(handled), 2, "queued files were still analyzed after stop()")
