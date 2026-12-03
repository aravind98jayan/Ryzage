"""Calibration helper: measure how Ryzage's scores behave on files you already know are clean or malicious.

    python calibrate.py --clean C:\\Windows\\System32 "C:\\Program Files" --malware D:\\samples

It scans both sets (files are only read, never run) and writes two files into the current folder:

    calibration-results.csv   one row per file: label, SHA-256, score, verdict, evidence families
    calibration-summary.txt   false-positive / detection rates at every threshold, the findings that fire most on
                              clean files (noisy) and on malware (strong), and the files that need a look

Send those two files back (no samples are inside them) and the weights in scoring.py can be tuned from real numbers.

Safety: handle real malware only inside an isolated, snapshotted virtual machine with no network and no shared
folders. Ryzage never executes a file, but unpacking or opening one by accident is still dangerous.
"""

import argparse
import csv
import os
import random
import sys
import time

import main as engine

THRESHOLDS = tuple(range(5, 100, 5))
MIN_SAMPLES_WARNING = 30         # below this the percentages mean very little


def scan_corpus(paths, label, limit=0, recursive=True, max_size_mb=64, progress=None, seed=1):
    """Analyse the files under `paths` (a random sample of `limit` when limit is set, the same sample every run for a
    given seed, so a result can be reproduced). Returns (rows, skipped); skipped is a list of (path, reason)."""
    files = []
    for path in paths:
        if os.path.isfile(path):
            files.append(path)
        elif os.path.isdir(path):
            files.extend(engine.collect_files(path, recursive=recursive))
        else:
            raise SystemExit("Not found: {}".format(path))
    if limit and len(files) > limit:
        files = sorted(random.Random(seed).sample(files, limit))
    rows, skipped = [], []
    for index, path in enumerate(files, 1):
        if progress:
            progress(label, index, len(files), path)
        try:
            report = engine.analyze_file(path, use_vt=False, max_size_mb=max_size_mb)
        except Exception as exc:  # noqa: BLE001 - one unreadable file must not stop a long run
            skipped.append((path, str(exc)[:120]))
            continue
        rows.append(row_from_report(report, label))
    return rows, skipped


def row_from_report(report, label):
    risk = report["risk_assessment"]
    evidence = risk.get("evidence") or []
    notes = " ".join(risk.get("notes") or [])
    return {
        "label": label,
        "file": os.path.basename(report.get("file", "")),
        "sha256": (report.get("hashes") or {}).get("sha256") or "",
        "size": (report.get("file_info") or {}).get("size_bytes") or 0,
        "is_pe": bool((report.get("pe_analysis") or {}).get("valid_pe")),
        "signed": bool((report.get("signature") or {}).get("present")),
        "score": int(risk["score"]),
        "verdict": risk["verdict"],
        "families": sorted({item["family"] for item in evidence}),
        "evidence": ";".join("{}:{}".format(item["family"], item["points"]) for item in evidence),
        "top_reason": (risk.get("reasons") or [""])[0],
        "incomplete": "INCOMPLETE ANALYSIS" in notes,
    }


def _rate(count, total):
    return 100.0 * count / total if total else 0.0


def sweep(clean, malware, thresholds=THRESHOLDS):
    """For each score threshold: the share of clean files at or above it (false positives) and of malware (detections)."""
    table = []
    for t in thresholds:
        fp = sum(1 for r in clean if r["score"] >= t)
        tp = sum(1 for r in malware if r["score"] >= t)
        table.append({"threshold": t, "false_positive_pct": _rate(fp, len(clean)),
                      "detection_pct": _rate(tp, len(malware)), "fp": fp, "tp": tp})
    return table


def best_thresholds(table):
    """The threshold that separates the sets best (largest detection minus false-positive rate), and the lowest
    threshold that keeps false positives at or under 1% of clean files."""
    best = max(table, key=lambda x: (x["detection_pct"] - x["false_positive_pct"], -x["threshold"])) if table else None
    low_fp = next((x for x in table if x["false_positive_pct"] <= 1.0), None)
    return best, low_fp


def family_stats(clean, malware):
    """How often each finding family appears in each set. Returns rows sorted by how noisy / how strong they are."""
    names = sorted({f for r in clean + malware for f in r["families"]})
    stats = []
    for name in names:
        c = sum(1 for r in clean if name in r["families"])
        m = sum(1 for r in malware if name in r["families"])
        stats.append({"family": name, "clean_pct": _rate(c, len(clean)), "malware_pct": _rate(m, len(malware)),
                      "clean": c, "malware": m})
    return stats


def advice(stats, n_clean, n_malware):
    """Plain-language hints. They are leads for a human, not automatic changes."""
    lines = []
    if not n_malware:
        lines.append("No labeled malware set was supplied, so detection rates and clean/malware comparisons cannot be measured.")
        if n_clean < MIN_SAMPLES_WARNING:
            lines.append("Only {} clean files: use at least {} before judging the false-alarm rate.".format(
                n_clean, MIN_SAMPLES_WARNING))
        return lines
    if n_clean < MIN_SAMPLES_WARNING or n_malware < MIN_SAMPLES_WARNING:
        lines.append("Only {} clean and {} malware files: results below {} per set are too small to trust. "
                     "Use a bigger corpus before changing any weight.".format(n_clean, n_malware, MIN_SAMPLES_WARNING))
    for s in stats:
        if s["clean_pct"] >= 5 and s["clean_pct"] >= s["malware_pct"]:
            lines.append("NOISY  {:<24} on {:4.1f}% of clean files but {:4.1f}% of malware: consider fewer points.".format(
                s["family"], s["clean_pct"], s["malware_pct"]))
        elif s["malware_pct"] >= 30 and s["clean_pct"] <= 2:
            lines.append("STRONG {:<24} on {:4.1f}% of malware but {:4.1f}% of clean files: could earn more points.".format(
                s["family"], s["malware_pct"], s["clean_pct"]))
        elif s["malware_pct"] < 5 and s["clean_pct"] < 1 and s["clean"] + s["malware"] > 0:
            lines.append("RARE   {:<24} seen in too few files to judge.".format(s["family"]))
    return lines


def summary_text(clean, malware, skipped, header=""):
    out = []
    if header:
        out.append(header)
    out.append("Clean files scanned:   {}   Malware files scanned: {}   Skipped: {}".format(
        len(clean), len(malware), len(skipped)))
    if not malware:
        out.append("Detection rates are unavailable: no labeled malicious corpus was supplied.")
    incomplete = sum(1 for r in clean + malware if r["incomplete"])
    if incomplete:
        out.append("WARNING: {} files had INCOMPLETE ANALYSIS (pefile or YARA missing?). Install the optional "
                   "requirements and run again, or these scores under-report.".format(incomplete))
    nonpe = sum(1 for r in clean + malware if not r["is_pe"])
    out.append("Files that are not Windows programs (PE): {} (they can only score on strings, YARA and entropy).".format(nonpe))
    out.append("")
    out.append("Verdicts            " + "".join("{:>10}".format(v) for v in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")))
    sets = [("clean", clean)]
    if malware:
        sets.append(("malware", malware))
    for name, rows in sets:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "NONE": 0}
        for r in rows:
            counts[r["verdict"] if r["verdict"] in counts else "NONE"] += 1
        out.append("{:<20}".format(name) + "".join("{:>10}".format(counts[v]) for v in counts))
    out.append("")
    table = sweep(clean, malware)
    out.append("Threshold   clean flagged   malware detected")
    for x in table:
        detection = "{:6.1f}% ({:>4})".format(x["detection_pct"], x["tp"]) if malware else "N/A (no malware set)"
        out.append("  >= {:<5}  {:6.1f}% ({:>4})   {}".format(
            x["threshold"], x["false_positive_pct"], x["fp"], detection))
    best, low_fp = best_thresholds(table)
    out.append("")
    if best and malware:
        out.append("Best separation:        score >= {} (detects {:.1f}%, flags {:.1f}% of clean)".format(
            best["threshold"], best["detection_pct"], best["false_positive_pct"]))
    if low_fp:
        if malware:
            out.append("Lowest with <=1% false alarms: score >= {} (detects {:.1f}%)".format(
                low_fp["threshold"], low_fp["detection_pct"]))
        else:
            out.append("Lowest threshold with <=1% false alarms in this clean set: score >= {}".format(
                low_fp["threshold"]))
    out.append("")
    stats = family_stats(clean, malware)
    out.append("Findings by family (share of files each appears in)")
    out.append("  {:<24}{:>10}{:>10}".format("family", "clean", "malware") if malware else
               "  {:<24}{:>10}".format("family", "clean"))
    for s in sorted(stats, key=lambda s: -(s["clean_pct"] + s["malware_pct"])):
        if malware:
            out.append("  {:<24}{:>9.1f}%{:>9.1f}%".format(s["family"], s["clean_pct"], s["malware_pct"]))
        else:
            out.append("  {:<24}{:>9.1f}%".format(s["family"], s["clean_pct"]))
    out.append("")
    out.append("Leads")
    out.extend("  " + line for line in advice(stats, len(clean), len(malware)))
    out.append("")
    out.append("Clean files scoring MEDIUM or higher (look at these first)")
    for r in sorted((r for r in clean if r["score"] >= 20), key=lambda r: -r["score"])[:25]:
        out.append("  {:>3}  {}  {}".format(r["score"], r["file"], r["top_reason"][:90]))
    out.append("")
    if malware:
        out.append("Malware scoring below MEDIUM (missed)")
        for r in sorted((r for r in malware if r["score"] < 20), key=lambda r: r["score"])[:25]:
            out.append("  {:>3}  {}  {}".format(r["score"], r["file"], r["top_reason"][:90]))
    else:
        out.append("Malware misses: unavailable without a labeled malicious corpus.")
    if skipped:
        out.append("")
        out.append("Skipped files")
        out.extend("  {}  ({})".format(os.path.basename(p), why) for p, why in skipped[:25])
    return "\n".join(out)


def write_results(rows, path, anonymous=False):
    fields = ["label", "file", "sha256", "size", "is_pe", "signed", "score", "verdict", "evidence", "top_reason", "incomplete"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for r in rows:
            row = {k: engine.csv_safe(r[k]) if isinstance(r[k], str) else r[k] for k in fields}
            if anonymous:
                row["file"] = ""
            writer.writerow(row)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Measure Ryzage's false-positive and detection rates on your own corpora.")
    parser.add_argument("--clean", nargs="+", required=True, metavar="PATH", help="folders or files known to be benign")
    parser.add_argument("--malware", nargs="+", default=[], metavar="PATH",
                        help="optional folders or files known to be malicious (only inside an isolated VM)")
    parser.add_argument("--limit", type=int, default=0, help="scan a random sample of this many files per set (0 = all)")
    parser.add_argument("--seed", type=int, default=1, help="seed for the random sample (same seed = same files)")
    parser.add_argument("--out", default=".", help="folder for the two result files (default: current folder)")
    parser.add_argument("--anonymous", action="store_true", help="leave file names out of the CSV (hashes stay)")
    parser.add_argument("--max-size-mb", type=int, default=64)
    args = parser.parse_args(argv)

    engine.QUIET = True
    started = time.monotonic()

    def progress(label, index, total, path):
        sys.stderr.write("\r{:<8} {}/{}  {}".format(label, index, total, os.path.basename(path)[:40].ljust(40)))
        sys.stderr.flush()

    clean, skipped_clean = scan_corpus(args.clean, "clean", args.limit, max_size_mb=args.max_size_mb, progress=progress, seed=args.seed)
    malware, skipped_mal = scan_corpus(args.malware, "malware", args.limit, max_size_mb=args.max_size_mb, progress=progress, seed=args.seed)
    sys.stderr.write("\n")
    os.makedirs(args.out, exist_ok=True)
    write_results(clean + malware, os.path.join(args.out, "calibration-results.csv"), anonymous=args.anonymous)
    header = "Ryzage {} calibration, {:.0f}s, Python {}".format(engine.__version__, time.monotonic() - started,
                                                                    sys.version.split()[0])
    text = summary_text(clean, malware, skipped_clean + skipped_mal, header)
    with open(os.path.join(args.out, "calibration-summary.txt"), "w", encoding="utf-8") as fh:
        fh.write(text + "\n")
    print(text)
    print("\nWrote calibration-results.csv and calibration-summary.txt to {}".format(os.path.abspath(args.out)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
