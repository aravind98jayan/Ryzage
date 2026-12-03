#!/usr/bin/env python3
"""
Ryzage - Static Malware Triage Tool

Static analysis only: files are read, never executed. The output is a
heuristic risk score for first-pass triage, not a verdict of maliciousness.
Cross-check anything HIGH/CRITICAL with a sandbox before acting on it.

Usage:
    python main.py suspicious.exe
    python main.py suspicious.exe --vt --json report.json
    python main.py ./samples --recursive --csv summary.csv
    python main.py --watch ./incoming --watch-json-dir ./reports [--watch-vt]
"""

import argparse
import csv
import datetime
import json
import math
import os
import queue
import tempfile
import sys
import threading
import time
from itertools import chain

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from analyzers.entropy import (  # noqa: E402
    ENTROPY_ELEVATED, ENTROPY_MODERATE, ENTROPY_VERY_HIGH, analyze_file_entropy,
)
from analyzers.filetype import identify  # noqa: E402
from analyzers.hash_lookup import calculate_hashes, virustotal_lookup  # noqa: E402
from analyzers.ioc_filter import defang, filter_iocs  # noqa: E402
from analyzers.pe_analyzer import analyze_pe  # noqa: E402
from analyzers.pe_indicators import analyze_pe_extra  # noqa: E402
from analyzers import attack_map, formats as formats_mod, similarity, signature as signature_mod  # noqa: E402
from analyzers.strings_scan import analyze_strings  # noqa: E402
from analyzers.yara_scan import scan_file as yara_scan_file  # noqa: E402
from scoring import HIGH_THRESHOLD, compute_score, verdict_rank  # noqa: E402

__version__ = "2.42.163"

DEFAULT_ALERT_THRESHOLD = HIGH_THRESHOLD  # alert == verdict HIGH or worse
DEFAULT_MAX_SIZE_MB = 100
MAX_SIZE_MB = 4096
VT_MIN_INTERVAL_SECONDS = 16  # free tier allows 4 requests/minute
WATCH_WORKERS = 4             # files are waited-for and analyzed in parallel, so a burst does not queue up
# Walking "/" must not descend into kernel pseudo-filesystems: they hold endless fake files,
# and some (e.g. /proc/kmsg, trace pipes) block forever when read.
PSEUDO_FS_DIRS = frozenset() if os.name == "nt" else frozenset(("/proc", "/sys", "/dev", "/run"))
TEMP_SUFFIXES = (".crdownload", ".part", ".partial", ".tmp", ".download", ".opdownload")
FAIL_ON_CHOICES = ("low", "medium", "high", "critical")

QUIET = False
_PLYER_TIP_SHOWN = False


def out(message=""):
    if not QUIET:
        try:
            print(message)
        except UnicodeEncodeError:
            encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
            print(str(message).encode(encoding, "replace").decode(encoding, "replace"))


def banner():
    out("=" * 60)
    out(" Ryzage - Static Malware Triage Tool v{}".format(__version__))
    out(" Static analysis only: files are never executed")
    out("=" * 60)


# --------------------------------------------------------------------------
# Print helpers (one per analyzer)
# --------------------------------------------------------------------------
def print_filetype_details(info):
    out("  Type         : {} ({})".format(info.get("description"), info.get("kind")))
    out("  Size         : {:,} bytes".format(info.get("size_bytes", 0)))


def print_hash_details(hashes):
    for label, key in (("MD5", "md5"), ("SHA1", "sha1"), ("SHA256", "sha256")):
        out("  {:<7}: {}".format(label, hashes.get(key) or "N/A"))


def print_pe_details(pe_result, pe_extra):
    if not pe_result.get("valid_pe"):
        for err in pe_result.get("errors") or ["Not a valid PE file - skipping PE analysis."]:
            out("  [!] {}".format(err))
        return

    ts = pe_result.get("compile_timestamp")
    try:
        ts_str = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError, OverflowError, OSError):
        ts_str = str(ts)
    out("  Valid PE            : Yes{}".format(" (DLL)" if pe_result.get("is_dll") else ""))
    out("  Sections            : {}".format(pe_result.get("num_sections", "N/A")))
    out("  Compile time        : {}".format(ts_str))
    out("  Signature table     : {}".format(
        "present (NOT cryptographically verified)" if pe_result.get("signature_present") else "absent"))
    out("  Imports             : {} ({} by ordinal)".format(
        pe_result.get("import_count", 0), pe_result.get("ordinal_import_count", 0)))
    if pe_extra and pe_extra.get("imphash"):
        out("  Imphash             : {}".format(pe_extra["imphash"]))

    sections = pe_result.get("sections") or []
    if sections:
        out("  Section table (name / entropy / raw size / flags):")
        for s in sections:
            flags = "".join([
                "X" if s.get("executable") else "-",
                "W" if s.get("writable") else "-",
            ])
            mark = "  [!] high entropy" if s.get("flagged") else ""
            out("    {:<10} {:>6}  {:>10,}  {}{}".format(
                s["name"] or "<unnamed>", s["entropy"], s["raw_size"], flags, mark))

    if pe_result.get("suspicious_sections"):
        out("  [!] Packer sections : {}".format(", ".join(pe_result["suspicious_sections"])))

    imports = pe_result.get("suspicious_imports") or []
    if imports:
        out("  [!] Suspicious imports ({}):".format(len(imports)))
        for imp in imports:
            out("      - {} ({}) [{}] {}".format(imp["function"], imp["dll"], imp.get("family", "?"), imp["reason"]))
    else:
        out("  Suspicious imports  : None detected")

    for w in pe_result.get("warnings") or []:
        out("  [!] {}".format(w))

    if pe_extra and pe_extra.get("available"):
        for finding in pe_extra.get("findings") or []:
            out("  [!] {}".format(finding))
    elif pe_extra and pe_extra.get("errors"):
        for err in pe_extra["errors"]:
            out("  [i] Extra PE indicators unavailable: {}".format(err))


def print_signature_details(sig):
    if not sig or not sig.get("applicable"):
        return
    out("  Signature      : {}".format(sig.get("summary")))
    signer = sig.get("signer") or {}
    if sig.get("present") and signer:
        out("  Signer         : {}".format(signer.get("subject") or signer.get("common_name")))
        out("  Issuer         : {}".format(signer.get("issuer")))
        out("  Valid          : {} to {}{}".format(signer.get("not_before"), signer.get("not_after"),
                                                    "  (EXPIRED)" if sig.get("expired") else ""))
        extras = [t for t, on in (("countersigned (timestamped)", sig.get("countersigned")),
                                  ("dual-signed", sig.get("dual_signed"))) if on]
        if extras:
            out("  Also           : {}".format(", ".join(extras)))
    trust = sig.get("os_trust") or {}
    if trust.get("checked"):
        out("  Windows trust  : {}".format(trust.get("status")))


def print_entropy_details(result):
    overall = result.get("overall_entropy", 0.0)
    out("  Overall entropy : {} / 8.0  ({})".format(overall, result.get("verdict", "unknown")))
    if overall > ENTROPY_VERY_HIGH:
        out("  [!] Very high entropy: strongly suggests packed or encrypted content")
    elif overall > ENTROPY_ELEVATED:
        out("  [!] Elevated entropy: possibly compressed or packed")
    elif overall > ENTROPY_MODERATE:
        out("  [~] Moderate entropy: may contain compressed data")

    regions = result.get("high_entropy_regions") or []
    count = result.get("high_entropy_region_count", len(regions))
    if regions:
        out("  [!] High-entropy regions: {}".format(count))
        for r in regions[:10]:
            out("      offset {} size {:,} -> entropy {}".format(r["offset"], r["size"], r["entropy"]))
        if count > 10:
            out("      ... and {} more".format(count - 10))


def print_strings_details(result):
    out("  Strings extracted : {} ({} UTF-16)".format(result.get("total_strings", 0), result.get("wide_strings", 0)))
    hits = result.get("keyword_hits") or []
    if hits:
        out("  [!] Suspicious keywords ({}):".format(len(hits)))
        for h in hits:
            out("      - {} [{}/{}]".format(h["keyword"], h["family"], h["strength"]))
    for label, key in (("URLs", "urls"), ("IPs", "ips"), ("Autorun registry keys", "persistence_keys"),
                       ("Registry keys", "registry_keys")):
        items = result.get(key) or []
        if items:
            out("  [!] {} ({}):".format(label, len(items)))
            for item in items[:10]:
                out("      - {}".format(defang(item) if key in ("urls", "ips") else item))
    if result.get("iocs_filtered_out"):
        out("  [i] {} benign-looking URL/IP indicator(s) filtered out".format(result["iocs_filtered_out"]))


def print_yara_details(result):
    if result.get("error"):
        out("  [!] YARA: {}".format(result["error"]))
        return
    matches = result.get("matches") or []
    if not matches:
        out("  No YARA rules matched.")
        return
    out("  [!] {} YARA rule(s) matched:".format(len(matches)))
    for m in matches:
        attack = " [{}]".format(m["attack"]) if m.get("attack") else ""
        out("      {} (severity {}){}".format(m["rule"], str(m.get("severity", "?")).upper(), attack))
        if m.get("description"):
            out("        {}".format(m["description"]))


def print_vt_details(vt):
    if not vt.get("checked"):
        out("  {}".format(vt.get("note") or "VT lookup skipped."))
        return
    malicious, suspicious, total = vt.get("malicious", 0), vt.get("suspicious", 0), vt.get("total_engines", 0)
    out("  Engines voting : {}".format(total))
    out("  Malicious      : {}".format(malicious))
    out("  Suspicious     : {}".format(suspicious))
    if vt.get("threat_label"):
        out("  Threat label   : {}".format(vt["threat_label"]))
    if malicious:
        out("  [!] Flagged malicious by {}/{} engines".format(malicious, total))
    elif suspicious:
        out("  [~] Flagged suspicious by {}/{} engines".format(suspicious, total))
    else:
        out("  No engine flagged this file (does not prove it is safe)")
    if vt.get("permalink"):
        out("  Report         : {}".format(vt["permalink"]))


def print_summary(report):
    risk = report["risk_assessment"]
    out("=" * 60)
    out(" VERDICT    : {}".format(risk["verdict"]))
    out(" RISK SCORE : {} / {}".format(risk["score"], risk["max_score"]))
    out("=" * 60)
    if risk["reasons"]:
        out("\nFindings:")
        for reason in risk["reasons"]:
            out("  - {}".format(reason))
    else:
        out("\nNo suspicious indicators detected.")
    if risk.get("notes"):
        out("\nNotes:")
        for note in risk["notes"]:
            out("  - {}".format(note))
    if report.get("attack"):
        out("\nMITRE ATT&CK (capabilities seen in the file, not observed behaviour):")
        for t in report["attack"]:
            out("  - {} {}  [{}]".format(t["id"], t["name"], ", ".join(t["sources"])))
    breakdown = ", ".join("{} {}/{}".format(k, v, risk["caps"][k]) for k, v in risk["breakdown"].items())
    out("\nScore breakdown: {}\n".format(breakdown))


# --------------------------------------------------------------------------
# Alerts
# --------------------------------------------------------------------------
def trigger_alert(filepath, report, log_path=None):
    """Terminal banner + bell, optional desktop notification, alerts.log entry."""
    global _PLYER_TIP_SHOWN
    risk = report["risk_assessment"]
    score, verdict = risk["score"], risk["verdict"]

    sys.stdout.write("\a")
    sys.stdout.flush()
    print("\n" + "!" * 60)
    print(" ALERT: {} RISK FILE".format(verdict))
    print(" File   : {}".format(filepath))
    print(" Score  : {} / {}".format(score, risk["max_score"]))
    print("!" * 60 + "\n")

    try:
        from plyer import notification
        notification.notify(
            title="Ryzage: {} risk file".format(verdict),
            message="{}\nScore {}/{}".format(os.path.basename(filepath), score, risk["max_score"]),
            timeout=10,
        )
    except ImportError:
        if not _PLYER_TIP_SHOWN:
            print("[i] Tip: pip install plyer for native desktop notifications")
            _PLYER_TIP_SHOWN = True
    except Exception as exc:
        out("[i] Desktop notification unavailable: {}".format(exc))

    log_path = log_path or os.path.join(ROOT, "alerts.log")
    try:
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write("{} | {} | sha256={} | score={}/{} | verdict={}\n".format(
                datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), filepath,
                (report.get("hashes") or {}).get("sha256"), score, risk["max_score"], verdict))
    except OSError as exc:
        out("[i] Could not write alert log: {}".format(exc))


def maybe_alert(filepath, report, threshold, log_path=None):
    if report["risk_assessment"]["score"] >= threshold:
        trigger_alert(filepath, report, log_path)
        return True
    return False


# --------------------------------------------------------------------------
# Pipeline
# --------------------------------------------------------------------------
def run_stage(name, func, default, stage_errors, *args):
    """Run one analyzer; a failure is recorded and never aborts the scan."""
    try:
        return func(*args)
    except formats_mod.archive_scan.ScanCancelled:
        raise
    except Exception as exc:  # deliberate: one broken stage must not kill the report
        stage_errors.append("{}: {}".format(name, exc))
        out("  [!] {} failed: {}".format(name, exc))
        return dict(default)


def _format_size_mb(max_size_mb):
    """A readable size for the limit in an error message (500 KB, 1.5 MB, 2 GB)."""
    if max_size_mb >= 1024:
        return "{:g} GB".format(max_size_mb / 1024.0)
    if max_size_mb < 1:
        return "{:g} KB".format(max_size_mb * 1024.0)
    return "{:g} MB".format(max_size_mb)


def analyze_file(filepath, use_vt=False, max_size_mb=DEFAULT_MAX_SIZE_MB, is_cancelled=None):
    if (isinstance(max_size_mb, bool) or not isinstance(max_size_mb, (int, float))
            or not math.isfinite(max_size_mb) or not 0 <= max_size_mb <= MAX_SIZE_MB):
        raise ValueError("max_size_mb must be a number from 0 to {} (0 = no limit)".format(MAX_SIZE_MB))
    if not os.path.isfile(filepath):
        raise ValueError("Not a file: {}".format(filepath))
    size = os.path.getsize(filepath)
    if max_size_mb and size > max_size_mb * 1024 * 1024:
        raise ValueError("File is {:.1f} MB, over the {} limit (use --max-size-mb)".format(
            size / (1024 * 1024), _format_size_mb(max_size_mb)))

    started = time.monotonic()
    stage_errors = []
    out("[*] Analyzing: {}\n".format(filepath))

    out("[*] Identifying file type...")
    file_info = run_stage("filetype", identify, {"kind": "unknown", "description": "Unknown",
                                                  "size_bytes": size, "compressed": False,
                                                  "is_eicar": False}, stage_errors, filepath)
    print_filetype_details(file_info)

    out("\n[*] Calculating hashes...")
    hashes = run_stage("hashes", calculate_hashes, {"md5": None, "sha1": None, "sha256": None},
                       stage_errors, filepath)
    print_hash_details(hashes)

    out("\n[*] Running PE structural analysis...")
    pe_result = run_stage("pe_analysis", analyze_pe,
                          {"valid_pe": False, "errors": [], "warnings": []}, stage_errors, filepath)
    pe_extra = {"available": False, "errors": []}
    if pe_result.get("valid_pe"):
        pe_extra = run_stage("pe_indicators", analyze_pe_extra, pe_extra, stage_errors, filepath)
    print_pe_details(pe_result, pe_extra)

    sig_result = run_stage("signature", signature_mod.analyze_signature,
                           signature_mod.empty_result(applicable=False), stage_errors, filepath)
    if sig_result.get("applicable"):
        out("\n[*] Checking digital signature...")
        print_signature_details(sig_result)

    out("\n[*] Calculating entropy...")
    entropy_result = run_stage("entropy", analyze_file_entropy,
                               {"overall_entropy": 0.0, "high_entropy_regions": [], "verdict": "unknown"},
                               stage_errors, filepath)
    print_entropy_details(entropy_result)

    out("\n[*] Extracting and scanning strings...")
    string_result = run_stage("strings", analyze_strings,
                              {"urls": [], "ips": [], "registry_keys": [], "persistence_keys": [],
                               "suspicious_keywords": [], "keyword_hits": [], "total_strings": 0,
                               "wide_strings": 0}, stage_errors, filepath)
    kept_urls, kept_ips, dropped = filter_iocs(string_result.get("urls"), string_result.get("ips"))
    string_result["urls_unfiltered"] = list(string_result.get("urls") or [])
    string_result["ips_unfiltered"] = list(string_result.get("ips") or [])
    string_result["urls"], string_result["ips"], string_result["iocs_filtered_out"] = kept_urls, kept_ips, dropped
    print_strings_details(string_result)

    out("\n[*] Running YARA rules...")
    yara_result = run_stage("yara", yara_scan_file, {"matches": [], "error": None}, stage_errors, filepath)
    print_yara_details(yara_result)

    vt_result = {"checked": False, "note": "VT lookup skipped (use --vt)"}
    if use_vt:
        out("\n[*] Querying VirusTotal (hash only, file is not uploaded)...")
        vt_result = run_stage("virustotal", virustotal_lookup,
                              {"checked": False, "note": "VT lookup failed"}, stage_errors,
                              hashes.get("sha256"))
        print_vt_details(vt_result)

    out("\n[*] Computing risk score...\n")
    out("[*] Checking the file format (scripts, documents, PDFs, shortcuts, archives)...")
    format_result = run_stage("formats", formats_mod.analyze, formats_mod.empty(), stage_errors,
                              filepath, file_info, is_cancelled)
    fingerprints = run_stage("similarity", similarity.fingerprint, {"available": False}, stage_errors,
                             filepath, file_info)
    risk = compute_score(pe_result, entropy_result, string_result, yara_result, vt_result,
                         pe_extra=pe_extra, file_info=file_info, signature=sig_result, format_result=format_result)
    if sig_result and signature_mod.should_check_trust(sig_result, risk["score"]):
        out("[*] Asking Windows whether it trusts the signature...")
        trust = run_stage("signature_trust", signature_mod.check_os_trust, {"checked": False, "reason": "failed"},
                          stage_errors, filepath)
        signature_mod.apply_os_trust(sig_result, trust)
        print_signature_details(sig_result)
        risk = compute_score(pe_result, entropy_result, string_result, yara_result, vt_result,
                             pe_extra=pe_extra, file_info=file_info, signature=sig_result, format_result=format_result)

    # A missing optional dependency means the score may under-report; say so.
    risk.setdefault("notes", [])
    gaps = []
    if yara_result.get("error"):
        gaps.append("YARA ({})".format(yara_result["error"]))
    if any("not installed" in e for e in (pe_result.get("errors") or [])):
        gaps.append("PE analysis (pefile not installed)")
    gaps.extend(e.split(":")[0] for e in stage_errors)
    if gaps:
        risk["notes"].append("INCOMPLETE ANALYSIS - the score may under-report. Unavailable: " + "; ".join(gaps))
    if format_result.get("complete") is False:
        incomplete_facts = [fact for fact in format_result.get("facts", [])
                            if fact.startswith("Inspection incomplete:")]
        detail = " ".join(incomplete_facts) or "the format scan could not inspect all contents"
        risk["notes"].append("INCOMPLETE FORMAT ANALYSIS - " + detail)

    attack = run_stage("attack_map", attack_map.derive, [], stage_errors,
                       pe_result, string_result, yara_result, pe_extra, risk)

    report = {
        "meta": {
            "tool": "Ryzage",
            "version": __version__,
            "analyzed_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "duration_seconds": round(time.monotonic() - started, 2),
            "stage_errors": stage_errors,
        },
        "file": filepath,
        "file_info": file_info,
        "hashes": hashes,
        "pe_analysis": pe_result,
        "pe_indicators": pe_extra,
        "entropy_analysis": entropy_result,
        "string_analysis": string_result,
        "yara_analysis": yara_result,
        "signature": sig_result,
        "format_analysis": format_result,
        "similarity": fingerprints,
        "attack": attack,
        "virustotal": vt_result,
        "iocs_defanged": {
            "urls": [defang(u) for u in kept_urls],
            "ips": [defang(i) for i in kept_ips],
        },
        "risk_assessment": risk,
    }
    print_summary(report)
    return report


def iter_files(path, recursive=False):
    if os.path.isfile(path):
        yield path
        return
    if recursive:
        seen_dirs = set()
        for root, dirs, names in os.walk(path, onerror=lambda exc: None):
            # Windows follows directory junctions even with followlinks=False, so a
            # junction pointing at an ancestor is walked again and again (bounded
            # only by the path-length limit). Visit each real directory once.
            if os.name == "nt":
                try:
                    real = os.path.normcase(os.path.realpath(root))
                except OSError:
                    real = os.path.normcase(os.path.abspath(root))
                if real in seen_dirs:
                    dirs[:] = []
                    continue
                seen_dirs.add(real)
            dirs.sort()
            if PSEUDO_FS_DIRS:
                dirs[:] = [d for d in dirs if os.path.abspath(os.path.join(root, d)) not in PSEUDO_FS_DIRS]
            for name in sorted(names):
                yield os.path.join(root, name)
    else:
        with os.scandir(path) as entries:
            for entry in sorted((entry for entry in entries if entry.is_file()), key=lambda entry: entry.path):
                yield entry.path


def collect_files(path, recursive=False):
    return sorted(iter_files(path, recursive))


def write_json(path, payload):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, default=str)


def csv_safe(value):
    """Spreadsheet formula injection guard: a cell that starts with = + - @ (or a tab / carriage return) is run as a
    formula by Excel and LibreOffice. File names and evidence strings come from untrusted files, so they are prefixed
    with an apostrophe, the standard mitigation, before they are written to a CSV."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def write_csv(path, reports):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["file", "kind", "sha256", "score", "verdict", "top_findings"])
        for r in reports:
            writer.writerow(csv_row(r))


def csv_row(report):
    risk = report["risk_assessment"]
    return [
        csv_safe(report["file"]), report["file_info"].get("kind"), report["hashes"].get("sha256"),
        risk["score"], risk["verdict"], csv_safe(" | ".join(risk["reasons"][:3])),
    ]


def _bounded_int(value, low, high, option):
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("{} must be an integer".format(option))
    if not low <= number <= high:
        raise argparse.ArgumentTypeError("{} must be between {} and {}".format(option, low, high))
    return number


def _max_size_arg(value):
    return _bounded_int(value, 0, MAX_SIZE_MB, "--max-size-mb (0 = no limit)")


def _alert_threshold_arg(value):
    return _bounded_int(value, 1, 100, "--alert-threshold")


def _open_atomic_text(path, newline=None):
    destination = os.path.abspath(path)
    directory = os.path.dirname(destination)
    fd, temporary = tempfile.mkstemp(prefix="." + os.path.basename(destination) + ".", suffix=".tmp",
                                     dir=directory, text=True)
    return destination, temporary, os.fdopen(fd, "w", encoding="utf-8", newline=newline)


# --------------------------------------------------------------------------
# Watch mode
# --------------------------------------------------------------------------
def is_temp_file(path):
    base = os.path.basename(path).lower()
    return base.endswith(TEMP_SUFFIXES) or base.startswith("~$") or base.endswith(".report.json")


def _can_open(path):
    try:
        with open(path, "rb"):
            return True
    except OSError:
        return False


def wait_until_stable(path, timeout=60.0, interval=0.25, settle=0.0, quiet_age=2.0):
    """Wait until nobody appears to be writing the file any more.

    Fast path: a file last modified more than `quiet_age` seconds ago (a finished
    download that was just renamed into place, a file moved in) is ready at once.
    Otherwise size and modification time must be identical on two consecutive
    checks. Bounded by `timeout` so a locked or endlessly growing file cannot
    stall the watcher."""
    deadline = time.monotonic() + timeout
    if settle:
        time.sleep(settle)
    previous = None
    while True:
        try:
            current = (os.path.getsize(path), os.path.getmtime(path))
        except OSError:
            return False
        settled = time.time() - current[1] >= quiet_age or previous == current
        if settled and _can_open(path):
            return True
        previous = current
        if time.monotonic() >= deadline:
            return False
        time.sleep(interval)


class VtPacer:
    """Spaces VirusTotal lookups so a batch scan stays inside the free tier (4 requests a minute). Without it a
    folder scan with the VirusTotal option on would get HTTP 429 for every file after the fourth, and those files
    would silently lose their reputation signal. Shared by everything that scans in this process."""

    def __init__(self, interval=None):
        self.interval = interval
        self._lock = threading.Lock()
        self._last = None

    def wait(self, is_cancelled=None, on_wait=None):
        """Block until the next lookup slot. Returns False when cancelled while waiting."""
        interval = VT_MIN_INTERVAL_SECONDS if self.interval is None else self.interval
        with self._lock:                    # reserve the slot, then sleep outside the lock
            now = time.monotonic()
            slot = now if self._last is None else max(now, self._last + interval)
            self._last = slot
        delay = slot - now
        if delay > 0 and on_wait:
            on_wait(delay)
        while True:
            remaining = slot - time.monotonic()
            if remaining <= 0:
                return True
            if is_cancelled is not None and is_cancelled():
                return False
            time.sleep(min(remaining, 0.25))


VT_PACER = VtPacer()


class PathQueue:
    """Work queue of file paths that coalesces watcher events. A path that is already waiting is not queued
    twice, and a path that is being analysed when another event for it arrives (a download still growing, a
    file overwritten in place) is queued once more when the current analysis finishes, so the final content is
    always the one that gets scanned and workers never pile up on one busy file."""

    def __init__(self):
        self._queue = queue.Queue()
        self._lock = threading.Lock()
        self._pending, self._active, self._dirty = set(), set(), set()

    def put(self, path):
        key = os.path.abspath(path)
        with self._lock:
            if key in self._active:
                self._dirty.add(key)
            elif key not in self._pending:
                self._pending.add(key)
                self._queue.put(key)

    def get(self):
        """Next path (marked active until done() is called), or None for the stop sentinel."""
        item = self._queue.get()
        if item is None:
            return None
        with self._lock:
            self._pending.discard(item)
            self._active.add(item)
        return item

    def done(self, item):
        with self._lock:
            self._active.discard(item)
            if item in self._dirty:
                self._dirty.discard(item)
                self._pending.add(item)
                self._queue.put(item)

    def clear(self):
        with self._lock:
            self._pending.clear()
            self._dirty.clear()
            try:
                while True:
                    self._queue.get_nowait()
            except queue.Empty:
                pass

    def stop(self, workers):
        for _ in range(workers):
            self._queue.put(None)


class WatchProcessor:
    """Analyzes files handed over by the filesystem watcher. Kept separate from
    watchdog so the logic can be tested without it."""

    def __init__(self, json_dir=None, use_vt=False, max_size_mb=DEFAULT_MAX_SIZE_MB,
                 alert_threshold=DEFAULT_ALERT_THRESHOLD, alert_log=None, dedupe_seconds=5.0,
                 settle=0.0, stable_timeout=60.0, on_report=None, console_alerts=True, is_excluded=None, arrival=None):
        self.arrival = arrival              # optional hold-on-arrival helper (the GUI supplies it): take(path) / finish(taken, report) / abort(taken)
        self.is_excluded = is_excluded      # callback(path) -> bool, supplied by the GUI
        self.on_report = on_report          # callback(path, report), used by the GUI
        self.console_alerts = console_alerts
        self.json_dir = json_dir
        self.use_vt = use_vt
        self.max_size_mb = max_size_mb
        self.alert_threshold = alert_threshold
        self.alert_log = alert_log
        self.dedupe_seconds = dedupe_seconds
        self.settle = settle
        self.stable_timeout = stable_timeout
        self._recent = {}
        self._last_vt = 0.0
        self._lock = threading.Lock()       # handle() may be called from several worker threads

    SEEN_LIMIT = 5000

    @staticmethod
    def _signature(path):
        try:
            st = os.stat(path)
            return (st.st_size, st.st_mtime_ns)
        except OSError:
            return None

    def _is_duplicate(self, path):
        """True when this exact content (same size and modification time) was already handled. A file that is
        overwritten in place has a new signature, so it is scanned again, however soon after the first scan."""
        signature = self._signature(path)
        if signature is None:
            return False                    # let wait_until_stable report that it vanished
        with self._lock:
            if self._recent.get(path) == signature:
                return True
            self._recent.pop(path, None)
            self._recent[path] = signature
            while len(self._recent) > self.SEEN_LIMIT:
                self._recent.pop(next(iter(self._recent)))
            return False

    def _throttle_vt(self):
        with self._lock:                    # reserve the next free slot, then sleep outside the lock
            now = time.monotonic()
            slot = max(now, self._last_vt + VT_MIN_INTERVAL_SECONDS) if self._last_vt else now
            self._last_vt = slot
        wait = slot - now
        if wait > 0:
            out("[i] Waiting {:.0f}s to respect the VirusTotal free-tier rate limit".format(wait))
            time.sleep(wait)

    def _is_excluded(self, path):
        if self.is_excluded is None:
            return False
        try:
            return bool(self.is_excluded(path))
        except Exception:  # noqa: BLE001 - a broken filter must not stop monitoring
            return False

    def handle(self, path):
        path = os.path.abspath(path)
        if is_temp_file(path) or self._is_excluded(path):
            return None
        if not wait_until_stable(path, timeout=self.stable_timeout, settle=self.settle):
            out("[!] Skipping {} (disappeared, locked, or never finished writing)".format(path))
            return None
        if self._is_duplicate(path):         # checked on the settled content, so a growing file is scanned once
            return None

        out("\n[NEW FILE DETECTED] {}".format(path))
        out("-" * 60)
        taken = None
        if self.arrival is not None:
            try:
                taken = self.arrival.take(path)      # the file waits inside the app while it is scanned (None: scan it in place)
            except Exception as exc:  # noqa: BLE001 - holding is a bonus; the scan must still happen
                out("[!] Could not hold {}: {}".format(path, exc))
                taken = None
        scan_path = taken["stored"] if taken else path
        try:
            if self.use_vt:
                self._throttle_vt()
            report = analyze_file(scan_path, use_vt=self.use_vt, max_size_mb=self.max_size_mb)
        except Exception as exc:
            out("[!] Error analyzing {}: {}".format(path, exc))
            if taken:
                self.arrival.abort(taken)            # never leave the user's file behind
            return None
        if taken:
            outcome = self.arrival.finish(taken, report)
            report["_arrival"] = outcome            # the GUI reads and removes this before saving the report

        if self.json_dir:
            os.makedirs(self.json_dir, exist_ok=True)
            sha = (report["hashes"].get("sha256") or "nohash")[:12]
            out_path = os.path.join(self.json_dir, "{}.{}.report.json".format(os.path.basename(path), sha))
            write_json(out_path, report)
            out("[*] Report saved to {}".format(out_path))

        if self.on_report:
            try:
                self.on_report(path, report)
            except Exception as exc:  # a faulty callback must not stop the watcher
                out("[!] on_report callback failed: {}".format(exc))
        if self.console_alerts:
            maybe_alert(path, report, self.alert_threshold, self.alert_log)
        out("-" * 60)
        return report


def watch_folder(folder, processor):
    try:
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer
    except ImportError:
        print("[!] 'watchdog' is not installed. Run: pip install watchdog")
        return 1

    if not os.path.isdir(folder):
        print("[!] Not a valid folder: {}".format(folder))
        return 1

    work = PathQueue()

    def worker():
        while True:
            item = work.get()
            if item is None:
                return
            try:
                processor.handle(item)
            except Exception as exc:  # keep the watcher alive
                print("[!] Unexpected error on {}: {}".format(item, exc))
            finally:
                work.done(item)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(WATCH_WORKERS)]
    for thread in threads:
        thread.start()

    class Handler(FileSystemEventHandler):
        # Downloads and moves arrive as "moved" events (partial file renamed to
        # its final name), so both creation and move destinations are queued.
        def on_created(self, event):
            if not event.is_directory:
                work.put(event.src_path)

        def on_moved(self, event):
            if not event.is_directory:
                work.put(event.dest_path)

        def on_modified(self, event):       # a file overwritten in place must be scanned again
            if not event.is_directory:
                work.put(event.src_path)

    observer = Observer()
    observer.schedule(Handler(), folder, recursive=True)
    observer.start()
    print("[*] Watching (recursively): {}".format(os.path.abspath(folder)))
    print("[*] Drop files in to have them analyzed. Press Ctrl+C to stop.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Stopping...")
    finally:
        observer.stop()
        observer.join()
        work.stop(len(threads))
        for thread in threads:
            thread.join(timeout=5)
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(description="Ryzage - static malware triage (files are never executed)")
    p.add_argument("target", nargs="?", help="File or directory to analyze")
    p.add_argument("--recursive", "-r", action="store_true", help="Recurse into subdirectories")
    p.add_argument("--json", metavar="FILE", help="Write the full report (list if several files) as JSON")
    p.add_argument("--csv", metavar="FILE", help="Write a one-row-per-file summary as CSV")
    p.add_argument("--vt", action="store_true", help="Also look up the SHA-256 on VirusTotal (needs VT_API_KEY)")
    p.add_argument("--watch", metavar="FOLDER", help="Watch a folder and analyze new files")
    p.add_argument("--watch-json-dir", metavar="DIR", help="With --watch: save one JSON report per file here")
    p.add_argument("--watch-vt", action="store_true", help="With --watch: also query VirusTotal (rate-limited)")
    p.add_argument("--alert-threshold", type=_alert_threshold_arg, default=DEFAULT_ALERT_THRESHOLD,
                   help="Alert when score >= this value (default {} = HIGH)".format(DEFAULT_ALERT_THRESHOLD))
    p.add_argument("--alert-log", metavar="FILE", help="Alert log path (default: alerts.log next to main.py)")
    p.add_argument("--max-size-mb", type=_max_size_arg, default=DEFAULT_MAX_SIZE_MB,
                   help="Skip files larger than this (default {}; max {}; 0 = no limit)".format(
                       DEFAULT_MAX_SIZE_MB, MAX_SIZE_MB))
    p.add_argument("--fail-on", choices=FAIL_ON_CHOICES,
                   help="Exit with status 1 if any file reaches this verdict or worse (for CI/scripts)")
    p.add_argument("--no-signature-trust", action="store_true",
                   help="Do not ask Windows to verify signature trust (embedded signatures are still read)")
    p.add_argument("--quiet", "-q", action="store_true", help="Suppress per-file output (summary/exit code only)")
    p.add_argument("--version", action="version", version="Ryzage {}".format(__version__))
    return p


def main(argv=None):
    global QUIET
    parser = build_parser()
    args = parser.parse_args(argv)
    QUIET = args.quiet
    if args.no_signature_trust:
        signature_mod.OS_TRUST_ENABLED = False

    try:  # avoid UnicodeEncodeError on legacy Windows consoles / redirected output
        sys.stdout.reconfigure(errors="replace")
    except (AttributeError, ValueError):
        pass

    if args.watch and args.target:
        parser.error("use either a target path or --watch, not both")
    if not args.watch and not args.target:
        parser.error("provide a file/directory to analyze, or use --watch FOLDER")

    banner()

    if args.watch:
        processor = WatchProcessor(
            json_dir=args.watch_json_dir, use_vt=args.watch_vt, max_size_mb=args.max_size_mb,
            alert_threshold=args.alert_threshold, alert_log=args.alert_log,
        )
        return watch_folder(args.watch, processor)

    if not os.path.exists(args.target):
        print("[!] Not found: {}".format(args.target))
        return 2

    if args.json and args.csv and os.path.normcase(os.path.abspath(args.json)) == os.path.normcase(os.path.abspath(args.csv)):
        parser.error("--json and --csv must use different output paths")

    input_is_file = os.path.isfile(args.target)
    files = iter_files(args.target, args.recursive)
    first_path = next(files, None)
    if first_path is None:
        print("[!] No files to analyze in {}".format(args.target))
        return 2

    worst = report_count = 0
    json_output = csv_output = None
    json_destination = json_temporary = csv_destination = csv_temporary = None
    json_first = True
    try:
        for path in chain((first_path,), files):
            try:
                if args.vt:
                    VT_PACER.wait(on_wait=lambda secs: out(
                        "[i] Waiting {:.0f}s to respect the VirusTotal free-tier rate limit".format(secs)))
                report = analyze_file(path, use_vt=args.vt, max_size_mb=args.max_size_mb)
            except Exception as exc:
                print("[!] Skipping {}: {}".format(path, exc))
                continue
            report_count += 1
            worst = max(worst, verdict_rank(report["risk_assessment"]["verdict"]))
            maybe_alert(path, report, args.alert_threshold, args.alert_log)

            if args.json:
                if json_output is None:
                    json_destination, json_temporary, json_output = _open_atomic_text(args.json)
                    if not input_is_file:
                        json_output.write("[\n")
                if not json_first:
                    json_output.write(",\n")
                json.dump(report, json_output, indent=2, default=str)
                json_first = False

            if args.csv:
                if csv_output is None:
                    csv_destination, csv_temporary, csv_output = _open_atomic_text(args.csv, newline="")
                    writer = csv.writer(csv_output)
                    writer.writerow(["file", "kind", "sha256", "score", "verdict", "top_findings"])
                writer.writerow(csv_row(report))

            if args.quiet and not input_is_file:
                risk = report["risk_assessment"]
                print("{:>3}  {:<28} {}".format(risk["score"], risk["verdict"], path))

        if json_output is not None and not input_is_file:
            json_output.write("\n]")
        for output in (json_output, csv_output):
            if output is not None:
                output.close()
        if report_count:
            if json_temporary:
                os.replace(json_temporary, json_destination)
                print("[*] JSON report saved to {}".format(args.json))
            if csv_temporary:
                os.replace(csv_temporary, csv_destination)
                print("[*] CSV summary saved to {}".format(args.csv))
    finally:
        try:
            for output in (json_output, csv_output):
                if output is not None and not output.closed:
                    output.close()
        finally:
            for temporary in (json_temporary, csv_temporary):
                if temporary and os.path.exists(temporary):
                    os.unlink(temporary)

    if args.fail_on and worst >= verdict_rank(args.fail_on.upper()):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
