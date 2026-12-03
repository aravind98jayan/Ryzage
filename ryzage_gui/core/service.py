"""Bridges the GUI to the Ryzage analysis engine (main.py / scoring.py)."""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import main as engine  # noqa: E402

engine.QUIET = True  # the GUI shows results itself; keep the engine from printing


def configure(settings):
    """Apply user settings that live inside the engine."""
    engine.signature_mod.OS_TRUST_ENABLED = bool(settings.verify_signature_trust)


def expand_paths(paths, recursive=True, is_excluded=None, counter=None):
    """Files and folders -> a de-duplicated, ordered list of files. Files found by expanding a folder are
    dropped when `is_excluded(path)` says so (and counted in counter["excluded"]); a file passed
    explicitly is always kept, because choosing it by hand is a deliberate request."""
    seen, files = set(), []
    for path in paths:
        explicit = os.path.isfile(path)
        if os.path.isdir(path):
            candidates = engine.collect_files(path, recursive)
        elif explicit:
            candidates = [path]
        else:
            candidates = []
        for candidate in candidates:
            real = os.path.abspath(candidate)
            if not explicit and is_excluded is not None and is_excluded(real):
                if counter is not None:
                    counter["excluded"] = counter.get("excluded", 0) + 1
                continue
            if real not in seen:
                seen.add(real)
                files.append(real)
    return files


def scan_files(paths, use_vt=False, max_size_mb=100, recursive=True,
               on_start=None, on_result=None, on_error=None, is_cancelled=None, skip=None, is_excluded=None):
    """Scan files one by one, reporting through callbacks. A single bad file
    never aborts the batch. `skip(path) -> bool` lets callers leave out unchanged
    files (incremental scans). Returns {"ok", "failed", "skipped", "cancelled", "total", "excluded"}."""
    counter = {}
    files = expand_paths(paths, recursive, is_excluded, counter)
    ok = failed = skipped = 0
    cancelled = False
    for index, path in enumerate(files, 1):
        if is_cancelled and is_cancelled():
            cancelled = True
            break
        if skip is not None:
            try:
                if skip(path):
                    skipped += 1
                    continue
            except OSError:
                pass  # unreadable here; let the analysis report the real error
        if on_start:
            on_start(path, index, len(files))
        if use_vt and not engine.VT_PACER.wait(is_cancelled):       # free tier: 4 lookups a minute
            cancelled = True
            break
        try:
            report = engine.analyze_file(path, use_vt=use_vt, max_size_mb=max_size_mb,
                                         is_cancelled=is_cancelled)
        except engine.formats_mod.archive_scan.ScanCancelled:
            cancelled = True
            break
        except Exception as exc:
            failed += 1
            if on_error:
                on_error(path, str(exc))
            continue
        ok += 1
        if on_result:
            on_result(report)
    return {"ok": ok, "failed": failed, "skipped": skipped, "cancelled": cancelled, "total": len(files),
            "excluded": counter.get("excluded", 0)}
