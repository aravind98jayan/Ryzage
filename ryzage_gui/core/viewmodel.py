"""Turns a report dict into display text/rows. No Qt imports, fully testable."""

import datetime

from ryzage_gui.core import attack


_BIDI = {c: "<U+%04X>" % c for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x200E, 0x200F, 0x061C)}


def display_text(text):
    """File names and paths for display. Unicode direction overrides (e.g. U+202E, which makes
    'invoice_gpj.exe' render as 'invoice_exe.jpg') are shown as visible <U+202E> markers, so a file cannot
    disguise its real extension in a security tool. Control characters are removed. The raw value is kept
    everywhere that needs to open or move the file."""
    if not text:
        return text or ""
    text = str(text).translate(_BIDI)
    return "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in text)


def short_verdict(verdict):
    """'NO INDICATORS FOUND (not a guarantee)' -> 'NO INDICATORS FOUND'."""
    return str(verdict).split(" (")[0]


def _local_time(report):
    iso = (report.get("meta") or {}).get("analyzed_at_utc")
    try:
        return datetime.datetime.fromisoformat(iso).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def row_info(report):
    risk = report["risk_assessment"]
    path = report.get("file", "")
    return {
        "verdict": short_verdict(risk["verdict"]),
        "verdict_full": risk["verdict"],
        "score": int(risk["score"]),
        "filename": display_text(path.replace("\\", "/").rsplit("/", 1)[-1] or path),
        "path": display_text(path),
        "kind": (report.get("file_info") or {}).get("kind") or "",
        "sha256": (report.get("hashes") or {}).get("sha256") or "",
        "when": _local_time(report),
    }


def history_row_info(row):
    """Same shape as row_info, built from a HistoryStore.list() row."""
    when = row.get("scanned_at", "")
    try:
        when = datetime.datetime.fromisoformat(when).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        pass
    return {
        "verdict": short_verdict(row["verdict"]), "verdict_full": row["verdict"], "score": row["score"],
        "filename": display_text(row["filename"]), "path": display_text(row["path"]), "kind": row.get("kind") or "",
        "sha256": row.get("sha256") or "", "when": when,
    }


def format_findings(report):
    risk = report["risk_assessment"]
    lines = ["Verdict: {}   Score: {} / {}".format(risk["verdict"], risk["score"], risk["max_score"]), ""]
    reasons = risk.get("reasons") or []
    if reasons:
        lines.append("Findings")
        lines += ["  - {}".format(r) for r in reasons]
    else:
        lines.append("No suspicious indicators were detected by the checks that ran.")
    if risk.get("notes"):
        lines += ["", "Notes"] + ["  - {}".format(n) for n in risk["notes"]]
    steps = next_steps(report)
    if steps:
        lines += ["", "Suggested next steps"] + ["  {}. {}".format(i, step) for i, step in enumerate(steps, 1)]
    lines += ["", "Static analysis is a heuristic for triage, not a verdict. Confirm HIGH/CRITICAL results in a sandbox."]
    return "\n".join(lines)


_PLAIN_HEADLINES = (("CRITICAL", "Very likely harmful"), ("HIGH", "Likely harmful"), ("MEDIUM", "Suspicious"),
                    ("LOW", "Probably fine"), ("TEST", "Antivirus test file"), ("NO INDICATORS", "Nothing suspicious found"))
_PLAIN_ADVICE = {
    "CRITICAL": "This file has many malicious/threat indicators. Do not open it. Quarantine it (you can bring it back later) or delete it.",
    "HIGH": "This file has several malicious/threat indicators. Do not open it unless you are sure. Quarantine it (you can bring it back later) or delete it.",
    "MEDIUM": "This file has a few unusual traits. Only keep it if you expected it. If not, quarantine it.",
    "LOW": "Most likely fine. If you recognise the file, you can trust it.",
    "TEST": "This is the harmless antivirus test file. You can delete it.",
    "NO INDICATORS": "No action needed.",
}


def format_basic(report, max_reasons=4):
    """The plain summary for the Basic view: what it is, why, and what to do. No hashes, no jargon sections."""
    risk = report["risk_assessment"]
    verdict = str(risk.get("verdict", "")).upper()
    key = next((k for k, _ in _PLAIN_HEADLINES if verdict.startswith(k)), "LOW")
    headline = dict(_PLAIN_HEADLINES)[key]
    lines = ["{}  (risk score {} out of {})".format(headline, risk["score"], risk["max_score"]), ""]
    reasons = [str(r) for r in (risk.get("reasons") or [])][:max_reasons]
    if reasons:
        lines.append("Why it was flagged")
        lines += ["  - {}".format(r) for r in reasons]
        lines.append("")
    lines += ["What to do", "  " + _PLAIN_ADVICE[key]]
    for note in (risk.get("notes") or [])[:2]:
        if "signature" in str(note).lower():
            lines += ["", str(note)]
    lines += ["", "This is a quick automatic check, not a guarantee. Switch to Pro (the switch at the bottom of the sidebar) for the full evidence."]
    return "\n".join(lines)


def next_steps(report):
    """Short, concrete actions for the analyst, chosen from the verdict, signature and reputation."""
    risk = report.get("risk_assessment") or {}
    verdict = str(risk.get("verdict", "")).upper()
    sig = report.get("signature") or {}
    vt = report.get("virustotal") or {}
    steps = []
    if verdict.startswith(("CRITICAL", "HIGH")):
        steps.append("Do not run it. Use Quarantine to move it out of reach; you can restore it later.")
        steps.append("Detonate a copy in a sandbox (ANY.RUN, Hybrid Analysis, CAPE) and compare with these findings.")
    elif verdict.startswith("MEDIUM"):
        steps.append("Check where the file came from. If you do not recognise it, treat it like a HIGH result.")
        steps.append("Open the Explain tab and verify the strongest signals with the tools it suggests.")
    elif verdict.startswith("TEST"):
        steps.append("This is the harmless EICAR antivirus test file. Delete it when you are done testing.")
    elif verdict.startswith("LOW"):
        steps.append("Probably fine. Skim the findings; if the file is expected, Trust it to stop re-checking it.")
    else:
        steps.append("No action needed. Absence of indicators is not a guarantee; unexpected files deserve a second look.")
    if sig.get("status") == "modified":
        steps.append("Re-download the file from the publisher and compare SHA-256; a modified signed file is a red flag.")
    if not vt.get("checked") and verdict.startswith(("CRITICAL", "HIGH", "MEDIUM")):
        steps.append("Enable the VirusTotal option and rescan to get engine consensus for this hash (only the hash is sent).")
    known = report.get("known_good")
    if known and not known.get("ignored"):
        steps.append("This file is on your known-good list, so it is trusted automatically.")
    return steps


def format_file_details(report):
    info, hashes, vt = report.get("file_info") or {}, report.get("hashes") or {}, report.get("virustotal") or {}
    meta = report.get("meta") or {}
    lines = [
        "Path     : {}".format(report.get("file", "")),
        "Type     : {} ({})".format(info.get("description", "?"), info.get("kind", "?")),
        "Size     : {:,} bytes".format(info.get("size_bytes", 0) or 0),
        "MD5      : {}".format(hashes.get("md5") or "N/A"),
        "SHA-1    : {}".format(hashes.get("sha1") or "N/A"),
        "SHA-256  : {}".format(hashes.get("sha256") or "N/A"),
        "",
    ]
    if vt.get("checked"):
        lines += ["VirusTotal: {}/{} engines flag this hash".format(vt.get("malicious", 0), vt.get("total_engines", 0))]
        if vt.get("threat_label"):
            lines.append("  Threat label: {}".format(vt["threat_label"]))
        if vt.get("permalink"):
            lines.append("  {}".format(vt["permalink"]))
    else:
        lines.append("VirusTotal: {}".format(vt.get("note") or "not queried"))
    fmt = report.get("format_analysis") or {}
    if fmt.get("applicable"):
        lines += ["Format   : {} scan".format(fmt.get("type"))] + ["  " + f for f in fmt.get("facts", [])[:6]] + [""]
    fp = report.get("similarity") or {}
    if fp.get("available") and (fp.get("imphash") or fp.get("fuzzy")):
        lines += ["Fingerprints (to spot related files)"]
        if fp.get("imphash"):
            lines.append("  Imphash    : {}".format(fp["imphash"]))
        if fp.get("fuzzy"):
            lines.append("  Fuzzy hash : {}".format(fp["fuzzy"]))
        if fp.get("section_hashes"):
            lines.append("  Sections   : {} hashed".format(len(fp["section_hashes"])))
        lines.append("")
    entropy = report.get("entropy_analysis") or {}
    lines += ["", "Entropy  : {} / 8.0 ({})".format(entropy.get("overall_entropy", "?"), entropy.get("verdict", "?"))]
    for region in (entropy.get("high_entropy_regions") or [])[:10]:
        lines.append("  high-entropy region at {} ({:,} bytes, {})".format(region["offset"], region["size"], region["entropy"]))
    errors = meta.get("stage_errors") or []
    if errors:
        lines += ["", "Analysis problems"] + ["  - {}".format(e) for e in errors]
    lines += ["", "Analyzed {} in {}s by Ryzage {}".format(
        meta.get("analyzed_at_utc", "?"), meta.get("duration_seconds", "?"), meta.get("version", "?"))]
    return "\n".join(lines)


def signature_lines(report):
    """Human-readable signature block for the PE tab."""
    sig = report.get("signature") or {}
    pe = report.get("pe_analysis") or {}
    if not sig.get("applicable"):
        return ["Signature       : {}".format(
            "present (not inspected)" if pe.get("signature_present") else "absent")]
    lines = ["Signature       : {}".format(sig.get("summary"))]
    signer = sig.get("signer") or {}
    if sig.get("present") and signer:
        lines.append("  Signer        : {}".format(signer.get("subject") or signer.get("common_name")))
        lines.append("  Issuer        : {}".format(signer.get("issuer")))
        lines.append("  Valid         : {} to {}{}".format(signer.get("not_before"), signer.get("not_after"),
                                                           "  (expired; fine if timestamped)" if sig.get("expired") else ""))
        flags = [t for t, on in (("countersigned / timestamped", sig.get("countersigned")),
                                 ("dual-signed", sig.get("dual_signed"))) if on]
        if flags:
            lines.append("  Also          : " + ", ".join(flags))
        if sig.get("digest_match") is not None:
            lines.append("  File matches  : {}".format("yes" if sig["digest_match"] else "NO (modified after signing)"))
    trust = sig.get("os_trust") or {}
    if trust.get("checked"):
        lines.append("  Windows trust : {}".format(trust.get("status")))
    elif sig.get("present"):
        lines.append("  Windows trust : not checked ({})".format(trust.get("reason") or "not needed"))
    return lines


def context_lines(report):
    """One-line facts shown under the file path: signature and known-good status."""
    out = []
    sig = report.get("signature") or {}
    if sig.get("applicable"):
        out.append(sig.get("summary") or "")
    known = report.get("known_good")
    if known and known.get("ignored"):
        out.append("On known-good list \u201c{}\u201d, but {}.".format(known.get("source", "?"), known.get("reason", "overridden")))
    elif known:
        out.append("On your known-good list \u201c{}\u201d: trusted.".format(known.get("source", "?")))
    return [line for line in out if line]


def format_pe_text(report):
    pe, extra = report.get("pe_analysis") or {}, report.get("pe_indicators") or {}
    if not pe.get("valid_pe"):
        return "\n".join(pe.get("errors") or ["Not a PE file; PE checks do not apply."])
    lines = signature_lines(report) + [
        "Sections        : {}".format(pe.get("num_sections")),
        "Imports         : {} ({} by ordinal)".format(pe.get("import_count", 0), pe.get("ordinal_import_count", 0)),
    ]
    if extra.get("imphash"):
        lines.append("Imphash         : {}".format(extra["imphash"]))
    if pe.get("packers"):
        lines.append("Packers         : {}".format(", ".join(pe["packers"])))
    imports = pe.get("suspicious_imports") or []
    lines += ["", "Suspicious imports ({})".format(len(imports))]
    lines += ["  {} [{}] {}".format(i["function"], i.get("family", "?"), i["reason"]) for i in imports] or ["  none"]
    findings = (extra.get("findings") or []) + (pe.get("warnings") or [])
    if findings:
        lines += ["", "Structural findings"] + ["  - {}".format(f) for f in findings]
    return "\n".join(lines)


def format_ioc_text(report):
    strings = report.get("string_analysis") or {}
    iocs = report.get("iocs_defanged") or {}
    lines = ["Strings extracted: {} ({} UTF-16)".format(strings.get("total_strings", 0), strings.get("wide_strings", 0)), ""]
    hits = strings.get("keyword_hits") or []
    lines.append("Suspicious keywords ({})".format(len(hits)))
    lines += ["  {} [{}/{}]".format(h["keyword"], h["family"], h["strength"]) for h in hits] or ["  none"]
    lines += ["", "Network indicators (defanged)"]
    lines += ["  {}".format(x) for x in iocs.get("urls", []) + iocs.get("ips", [])] or ["  none"]
    if strings.get("iocs_filtered_out"):
        lines.append("  ({} benign-looking indicators filtered out)".format(strings["iocs_filtered_out"]))
    for title, key in (("Autorun registry locations", "persistence_keys"), ("Other registry keys", "registry_keys")):
        items = strings.get(key) or []
        if items:
            lines += ["", title] + ["  {}".format(i) for i in items[:20]]
    return "\n".join(lines)


def yara_rows(report):
    yara = report.get("yara_analysis") or {}
    if yara.get("error"):
        return [("(YARA unavailable)", "", "", yara["error"])]
    return [(m.get("rule", ""), str(m.get("severity", "")).upper(), m.get("attack") or "", m.get("description", ""))
            for m in yara.get("matches", [])]


CATEGORY_INFO = (
    ("packing", "Packing / structure",
     "Entropy, packer signatures, writable+executable sections, entry-point position, import count and section sizes."),
    ("capabilities", "Capabilities",
     "Behaviours the file looks able to perform (injection, ransomware, PowerShell abuse, persistence, credential "
     "theft ...). Imports, strings and YARA evidence for the same behaviour are merged, not added up."),
    ("network", "Network IOCs",
     "Public URLs and IP addresses found in the file, after benign ones (schemas, certificate hosts, private ranges) "
     "are filtered out."),
    ("provenance", "Provenance",
     "Where the file comes from: missing signature table, forged compile time, large appended overlay, TLS callbacks."),
    ("virustotal", "VirusTotal",
     "Antivirus-engine consensus for the file's SHA-256 hash (optional; only the hash is ever sent)."),
)


def breakdown_details(report):
    """Per-category explanation + the exact evidence behind each score bucket."""
    from scoring import FAMILY_LABELS
    risk = report["risk_assessment"]
    evidence = risk.get("evidence")
    vt = report.get("virustotal") or {}
    result = []
    for key, title, description in CATEGORY_INFO:
        lines = []
        if key == "virustotal":
            if vt.get("checked"):
                lines.append("{}/{} engines flag this hash as malicious.".format(vt.get("malicious", 0), vt.get("total_engines", 0)))
                if vt.get("threat_label"):
                    lines.append("Suggested threat label: {}".format(vt["threat_label"]))
                if vt.get("permalink"):
                    lines.append(vt["permalink"])
            elif vt.get("not_found"):
                lines.append("Hash unknown to VirusTotal (never submitted). That is not evidence of safety.")
            else:
                lines.append(vt.get("note") or "VirusTotal was not queried for this scan.")
        elif evidence is None:
            lines.append("This scan was saved by an older version without per-item evidence.")
        else:
            for item in evidence:
                if item["bucket"] != key:
                    continue
                text = "{}: {}".format(FAMILY_LABELS.get(item["family"], item["family"]), item["labels"][0])
                text += "  [+{} pts; sources: {}]".format(item["points"], ", ".join(item["sources"]))
                lines.append(text)
        if not lines:
            lines.append("Nothing detected in this category.")
        result.append({"key": key, "title": title, "description": description,
                       "points": risk["breakdown"].get(key, 0), "cap": risk["caps"].get(key, 0), "lines": lines})
    return result


def relative_time(iso, now=None):
    """'just now', '5 min ago', '3 h ago', 'yesterday', '12 Oct'."""
    try:
        then = datetime.datetime.fromisoformat(iso).astimezone()
    except (TypeError, ValueError):
        return ""
    now = now or datetime.datetime.now().astimezone()
    secs = (now - then).total_seconds()
    if secs < 60:
        return "just now"
    if secs < 3600:
        return "{} min ago".format(int(secs // 60))
    if secs < 86400 and then.date() == now.date():
        return "{} h ago".format(int(secs // 3600))
    if then.date() == now.date() - datetime.timedelta(days=1):
        return "yesterday"
    return then.strftime("%d %b")


def relative_future(timestamp, now):
    """'due now', 'in 25 min', 'in 3 h', 'in 2 days' for an epoch timestamp."""
    secs = timestamp - now
    if secs <= 0:
        return "due now"
    if secs < 3600:
        return "in {} min".format(max(int(secs // 60), 1))
    if secs < 86400:
        return "in {} h".format(int(secs // 3600))
    return "in {} days".format(int(secs // 86400))


def attack_rows(report):
    """[(id, name, tactics, sources, evidence)] for the ATT&CK table. Falls back to YARA ids for older reports."""
    derived = report.get("attack")
    if isinstance(derived, list) and derived:
        return [(t.get("id", ""), t.get("name") or attack.technique_name(t.get("id", "")),
                 ", ".join(t.get("tactics") or attack.technique_tactics(t.get("id", ""))),
                 ", ".join(t.get("sources") or []), t.get("evidence", "")) for t in derived if isinstance(t, dict)]
    rows = {}
    for match in (report.get("yara_analysis") or {}).get("matches", []) or []:
        tid = match.get("attack")
        if isinstance(tid, str) and tid:
            rows.setdefault(tid, []).append(match.get("rule", "?"))
    return [(tid, attack.technique_name(tid), ", ".join(attack.technique_tactics(tid)), "yara",
             "YARA rule " + ", ".join(rules)) for tid, rules in sorted(rows.items())]


def format_attack_text(report):
    """Plain-text ATT&CK summary (used by exports and tests)."""
    rows = attack_rows(report)
    if not rows:
        return "No MITRE ATT&CK techniques were identified for this file."
    lines = ["MITRE ATT&CK techniques (capabilities found in the file, not observed behaviour)", ""]
    for tid, name, tactics, sources, evidence in rows:
        lines.append("  {:<10} {}  [{}]".format(tid, name, sources))
        if evidence:
            lines.append("             {}".format(evidence))
    return "\n".join(lines)


def format_similar(matches, report=None):
    """Text for the Similar files tab. `matches` comes from HistoryStore.similar_to."""
    fp = (report or {}).get("similarity") or {}
    if not fp.get("available") or not (fp.get("imphash") or fp.get("fuzzy") or fp.get("section_hashes")):
        return "No fingerprint for this file (too small, or not a type that can be compared)."
    if not matches:
        return ("No similar files in your scan history yet.\n\nOnly files scanned with this version onward are "
                "compared, and files with the same SHA-256 are the same file, so they are not listed.")
    lines = ["{} similar file(s) you scanned before:".format(len(matches)), ""]
    for m in matches:
        lines.append("{}   [{} {}]".format(m["filename"], m["verdict"], m["score"]))
        lines.append("    why: " + "; ".join(m["why"]))
        lines.append("    " + m["path"])
        lines.append("")
    lines.append("Similar is not the same: related files may be the same toolkit or just the same compiler.")
    return "\n".join(lines)
