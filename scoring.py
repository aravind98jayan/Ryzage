"""
Risk Scoring Engine

Turns analyzer output into one 0-100 heuristic risk score plus a verdict.

How the score is built
----------------------
1. Every analyzer contributes *evidence*: (family, source, points, label).
2. Evidence is merged **per family**. The same behaviour seen through imports,
   strings and YARA (for example process injection) counts once at its
   strongest source, plus a small corroboration bonus when two or more
   independent sources agree. This prevents triple-counting.
3. Families roll up into buckets, each with its own cap, so no single kind of
   signal can dominate the score:

       packing / structure   25     capabilities   45     network IOCs   5
       provenance            10     VirusTotal     15                  = 100

4. VirusTotal consensus can also raise the verdict floor, because a hash that
   dozens of engines flag should never be reported as "low risk".

The weights are heuristic. Calibrate them against your own benign/malicious
corpus (see docs/VALIDATION.md) before relying on the thresholds.
"""

from analyzers.entropy import ENTROPY_ELEVATED, ENTROPY_MODERATE, ENTROPY_VERY_HIGH
from analyzers.ioc_filter import defang

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
BUCKET_CAPS = {
    "packing": 25,
    "capabilities": 45,
    "network": 5,
    "provenance": 10,
    "virustotal": 15,
}
MAX_SCORE = 100
FAMILY_CAP = 15
# A confirmed connect + shell-handoff chain is high risk on its own; the normal per-family cap would hide it.
FAMILY_CAP_OVERRIDES = {"reverse_shell": 45}
CORROBORATION_BONUS = 3

VERDICT_BANDS = (("CRITICAL", 70), ("HIGH", 45), ("MEDIUM", 20), ("LOW", 5))
CRITICAL_THRESHOLD = 70
HIGH_THRESHOLD = 45
MEDIUM_THRESHOLD = 20
LOW_THRESHOLD = 5

NO_INDICATORS = "NO INDICATORS FOUND (not a guarantee)"
TEST_FILE_VERDICT = "TEST FILE (EICAR)"
VERDICT_RANK = {NO_INDICATORS: 0, TEST_FILE_VERDICT: 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

SEVERITY_POINTS = {"high": 10, "medium": 6, "low": 3, "test": 0, "unknown": 3}
STRING_STRONG_POINTS = 8
STRING_WEAK_EACH = 2
STRING_WEAK_CAP = 6
PERSISTENCE_KEY_POINTS = 5
IMPORT_FAMILY_CAP = 10

# Families that belong to the "packing / structure" bucket; provenance and
# network families are listed explicitly; everything else is a capability.
PACKING_FAMILIES = {
    "packer_signature", "entropy", "high_entropy_sections", "high_entropy_resources",
    "rwx_section", "entry_point_anomaly", "few_imports", "section_size_anomaly",
}
PROVENANCE_FAMILIES = {"unsigned", "timestamp", "overlay", "tls_callbacks",
                       "signature_modified", "self_signed", "untrusted_signature"}

# A signature the operating system vouches for (and that still matches the file) lowers the score.
TRUSTED_SIGNATURE_CREDIT = 15
SIGNATURE_MODIFIED_POINTS = 8
SIGNATURE_SELF_SIGNED_POINTS = 2
SIGNATURE_UNTRUSTED_POINTS = 3
NETWORK_FAMILIES = {"network_iocs"}

# Families that need several distinct APIs before imports count as evidence
# (e.g. IsDebuggerPresent alone is present in most MSVC-built programs).
FAMILY_MIN_APIS = {"anti_analysis": 2}

INJECTION_ALLOC = {"VirtualAllocEx", "NtAllocateVirtualMemory", "ZwAllocateVirtualMemory", "NtMapViewOfSection"}
INJECTION_WRITE = {"WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory"}
INJECTION_EXEC = {
    "CreateRemoteThread", "NtCreateThreadEx", "RtlCreateUserThread",
    "QueueUserAPC", "NtQueueApcThread", "SetThreadContext", "NtSetContextThread",
}
INJECTION_CHAIN_POINTS = 12

FAMILY_LABELS = {
    "injection": "Process injection / hollowing",
    "keylogging": "Keylogging / input capture",
    "anti_analysis": "Anti-debug / sandbox evasion",
    "download": "Downloader behaviour",
    "network_api": "Network APIs",
    "execution": "Command / program execution",
    "reverse_shell": "Reverse shell (connect + shell handoff)",
    "recon": "Process reconnaissance",
    "powershell": "PowerShell execution / obfuscation",
    "persistence": "Persistence",
    "defense_evasion": "Defense evasion",
    "ransomware": "Ransomware indicators",
    "c2": "C2 / anonymity indicators",
    "credential_theft": "Credential theft tooling",
    "obfuscation": "Obfuscation",
    "packer_signature": "Known packer signature",
    "entropy": "High file entropy",
    "high_entropy_sections": "High-entropy section(s)",
    "high_entropy_resources": "High-entropy resources",
    "rwx_section": "Writable+executable section",
    "entry_point_anomaly": "Entry point anomaly",
    "few_imports": "Very few imports",
    "section_size_anomaly": "Section size anomaly",
    "unsigned": "No embedded signature",
    "signature_modified": "Modified after signing",
    "self_signed": "Self-signed certificate",
    "untrusted_signature": "Signature not trusted by Windows",
    "timestamp": "Forged compile timestamp",
    "overlay": "Large overlay",
    "tls_callbacks": "TLS callbacks",
    "network_iocs": "Public URL/IP indicators",
    "document_macro": "Office macro",
    "document_exploit": "Document exploit / remote content",
    "pdf_active": "PDF active content",
    "archive_risk": "Risky archive contents",
    "shortcut_abuse": "Shortcut (.lnk) abuse",
}

# Kinds where whole-file entropy is meaningless (already compressed).
ENTROPY_SKIP_KINDS = {"zip", "gzip", "rar", "7z", "image", "pdf", "cab", "iso"}


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def verdict_for(score):
    for name, threshold in VERDICT_BANDS:
        if score >= threshold:
            return name
    return NO_INDICATORS


def verdict_rank(verdict):
    return VERDICT_RANK.get(verdict, 0)


class _Evidence:
    """Collects evidence items and merges them per family."""

    def __init__(self):
        self._families = {}

    def add(self, family, source, points, label):
        if points <= 0:
            return
        fam = self._families.setdefault(family, {"by_source": {}, "labels": []})
        fam["by_source"][source] = max(fam["by_source"].get(source, 0), points)
        fam["labels"].append(label)

    def merged(self):
        out = []
        for family, data in self._families.items():
            by_source = data["by_source"]
            points = max(by_source.values())
            if len(by_source) >= 2:
                points += CORROBORATION_BONUS
            out.append({
                "family": family,
                "bucket": _bucket_for(family),
                "points": min(points, FAMILY_CAP_OVERRIDES.get(family, FAMILY_CAP)),
                "sources": sorted(by_source),
                "labels": data["labels"],
            })
        return out


def _bucket_for(family):
    if family in PACKING_FAMILIES:
        return "packing"
    if family in PROVENANCE_FAMILIES:
        return "provenance"
    if family in NETWORK_FAMILIES:
        return "network"
    return "capabilities"


def _preview(items, limit=5):
    items = list(items)
    text = ", ".join(str(i) for i in items[:limit])
    return text + (" ..." if len(items) > limit else "")


# --------------------------------------------------------------------------
# Evidence collectors
# --------------------------------------------------------------------------
def _collect_entropy(ev, pe_result, entropy_result, file_info):
    kind = file_info.get("kind")
    if kind in ENTROPY_SKIP_KINDS:
        return
    overall = entropy_result.get("overall_entropy", 0) or 0
    is_pe = bool(pe_result.get("valid_pe"))

    # For PE files the per-section figures are the better signal, so whole-file
    # entropy (which resources/overlays skew) is weighted down.
    if overall > ENTROPY_VERY_HIGH:
        pts = 6 if is_pe else 10
    elif overall > ENTROPY_ELEVATED:
        pts = 3 if is_pe else 6
    elif overall > ENTROPY_MODERATE:
        pts = 0 if is_pe else 2
    else:
        pts = 0
    ev.add("entropy", "entropy", pts, "Overall entropy {} / 8.0".format(overall))


def _collect_pe_structure(ev, pe_result, pe_extra):
    if not pe_result.get("valid_pe"):
        return

    sections = pe_result.get("sections") or []
    flagged = [s for s in sections if s.get("flagged")]
    code_or_data = [s for s in flagged if s.get("name", "").lower() != ".rsrc"]
    if code_or_data:
        ev.add("high_entropy_sections", "sections", 8 if len(code_or_data) >= 2 else 6,
               "High-entropy section(s): " + _preview("{} ({})".format(s["name"], s["entropy"]) for s in code_or_data))
    elif flagged:
        ev.add("high_entropy_resources", "sections", 2,
               "High-entropy .rsrc (compressed icons or an embedded payload)")

    if pe_result.get("suspicious_sections"):
        ev.add("packer_signature", "pe_sections", 8,
               "Packer section name(s): " + _preview(pe_result["suspicious_sections"]))

    if not pe_extra or not pe_extra.get("available"):
        return
    if pe_extra.get("rwx_sections"):
        ev.add("rwx_section", "pe_extra", 5,
               "Writable+executable section(s): " + _preview(pe_extra["rwx_sections"]))
    if pe_extra.get("ep_suspicious"):
        ev.add("entry_point_anomaly", "pe_extra", 4, "Entry point in an unusual location")
    if pe_extra.get("few_imports"):
        ev.add("few_imports", "pe_extra", 3, "Only {} imported functions".format(pe_extra.get("import_count", 0)))
    if pe_extra.get("section_size_anomalies"):
        ev.add("section_size_anomaly", "pe_extra", 3,
               "Executable section raw/virtual size mismatch: " + _preview(pe_extra["section_size_anomalies"], 3))
    if pe_extra.get("overlay_suspicious"):
        ev.add("overlay", "pe_extra", 2, "{:,} byte overlay".format(pe_extra.get("overlay_size", 0)))
    # A future compile timestamp is deliberately NOT scored: reproducible builds store a content hash there, so
    # almost every current Microsoft binary would be penalised. The PE panel still shows the fact.
    if pe_extra.get("tls_callbacks"):
        ev.add("tls_callbacks", "pe_extra", 2, "TLS callbacks present")


def _collect_provenance(ev, pe_result, pe_extra, signature=None):
    sig_ok = bool(signature and signature.get("applicable"))
    status = (signature or {}).get("status")
    if pe_result.get("valid_pe"):
        signed = pe_result.get("signature_present", pe_result.get("is_signed"))
        if not signed and not (sig_ok and signature.get("present")):
            if status == "trusted":
                return      # catalog-signed system file: Windows vouches for it, so "no embedded table" is normal
            ev.add("unsigned", "pe", 3, "No embedded signature (catalog signatures are not checked for low-risk files)")
            return
    if not sig_ok or not signature.get("present"):
        return
    who = ((signature.get("signer") or {}).get("common_name")) or "unknown signer"
    if status == "modified":
        ev.add("signature_modified", "signature", SIGNATURE_MODIFIED_POINTS,
               "Signed by {} but the file no longer matches its signature".format(who))
    elif status == "self_signed":
        ev.add("self_signed", "signature", SIGNATURE_SELF_SIGNED_POINTS, "Self-signed certificate ({})".format(who))
    elif status == "untrusted":
        ev.add("untrusted_signature", "signature", SIGNATURE_UNTRUSTED_POINTS,
               "Signature by {} is not trusted by Windows".format(who))


def _collect_imports(ev, pe_result):
    by_family = {}
    for imp in pe_result.get("suspicious_imports", []) or []:
        family = imp.get("family") or "other_api"
        by_family.setdefault(family, {})[imp.get("function", "?")] = imp.get("weight", 2)

    for family, funcs in by_family.items():
        if len(funcs) < FAMILY_MIN_APIS.get(family, 1):
            continue
        points = min(sum(funcs.values()), IMPORT_FAMILY_CAP)
        label = "Imports: " + _preview(sorted(funcs))
        if family == "injection":
            names = set(funcs)
            if names & INJECTION_ALLOC and names & INJECTION_WRITE and names & INJECTION_EXEC:
                points = max(points, INJECTION_CHAIN_POINTS)
                label = "Injection API chain (alloc+write+execute): " + _preview(sorted(funcs))
        ev.add(family, "imports", points, label)


def _collect_strings(ev, string_result):
    hits = string_result.get("keyword_hits")
    if hits is None:  # older analyzer output without categories
        for kw in string_result.get("suspicious_keywords", []) or []:
            ev.add("keywords", "strings", STRING_WEAK_EACH, "Keyword: " + kw)
    else:
        by_family = {}
        for hit in hits:
            by_family.setdefault(hit["family"], []).append(hit)
        for family, items in by_family.items():
            strong = [h["keyword"] for h in items if h["strength"] == "strong"]
            weak = [h["keyword"] for h in items if h["strength"] != "strong"]
            if strong:
                ev.add(family, "strings", STRING_STRONG_POINTS, "Strings: " + _preview(strong + weak))
            elif weak:
                ev.add(family, "strings", min(STRING_WEAK_EACH * len(weak), STRING_WEAK_CAP),
                       "Strings: " + _preview(weak))

    if string_result.get("persistence_keys"):
        ev.add("persistence", "strings", PERSISTENCE_KEY_POINTS,
               "Autorun registry location(s): " + _preview(string_result["persistence_keys"], 3))

    iocs = list(string_result.get("urls") or []) + list(string_result.get("ips") or [])
    if iocs:
        ev.add("network_iocs", "strings", 5, "Defanged: " + _preview((defang(i) for i in iocs), 3))


def _collect_formats(ev, format_result):
    for item in (format_result or {}).get("findings", []) or []:
        ev.add(item["family"], "format", int(item["points"]), item["label"])


def _collect_yara(ev, yara_result):
    for match in yara_result.get("matches", []) or []:
        severity = str(match.get("severity", "unknown")).lower()
        points = SEVERITY_POINTS.get(severity, SEVERITY_POINTS["unknown"])
        family = match.get("family") or "yara_" + match.get("rule", "rule")
        label = "YARA {}: {}".format(match.get("rule", "?"), match.get("description", "")).strip(": ")
        if match.get("attack"):
            label += " [{}]".format(match["attack"])
        ev.add(family, "yara", points, label)


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------
def compute_score(pe_result, entropy_result, string_result, yara_result, vt_result,
                  pe_extra=None, file_info=None, signature=None, format_result=None):
    file_info = file_info or {}
    ev = _Evidence()
    notes = []

    if file_info.get("kind") in ENTROPY_SKIP_KINDS:
        notes.append("Entropy not scored: {} content is normally compressed".format(file_info["kind"]))

    _collect_entropy(ev, pe_result, entropy_result, file_info)
    _collect_pe_structure(ev, pe_result, pe_extra)
    _collect_provenance(ev, pe_result, pe_extra, signature)
    _collect_imports(ev, pe_result)
    _collect_strings(ev, string_result)
    _collect_yara(ev, yara_result)
    _collect_formats(ev, format_result)

    merged = ev.merged()
    breakdown = {bucket: 0 for bucket in BUCKET_CAPS}
    for item in merged:
        breakdown[item["bucket"]] += item["points"]

    # VirusTotal: external reputation signal with a verdict floor.
    vt_floor = None
    vt_reason = None
    if vt_result.get("checked"):
        malicious = vt_result.get("malicious") or 0
        total = vt_result.get("total_engines") or 1
        if malicious > 0:
            ratio = malicious / total
            breakdown["virustotal"] = min(int(ratio * BUCKET_CAPS["virustotal"]) + 4, BUCKET_CAPS["virustotal"])
            vt_reason = "VirusTotal: {}/{} engines flag this hash as malicious".format(malicious, total)
            if vt_result.get("threat_label"):
                vt_reason += " ({})".format(vt_result["threat_label"])
            if malicious >= 10:
                vt_floor = CRITICAL_THRESHOLD
            elif malicious >= 3:
                vt_floor = HIGH_THRESHOLD
    elif vt_result.get("not_found"):
        notes.append("Hash unknown to VirusTotal (never submitted); this is not evidence of safety")

    for bucket, cap in BUCKET_CAPS.items():
        breakdown[bucket] = min(breakdown[bucket], cap)

    score = min(sum(breakdown.values()), MAX_SCORE)
    credit, credit_reason = 0, None
    if signature and signature.get("status") == "trusted" and signature.get("digest_match") is not False \
            and vt_floor is None:
        # The credit may lower the number but never the verdict: a validly signed file can still carry malware.
        band_floor = max([t for _, t in VERDICT_BANDS if t <= score] or [0])
        credit = max(0, min(TRUSTED_SIGNATURE_CREDIT, score - band_floor))
        if credit:
            who = ((signature.get("signer") or {}).get("common_name")) or "a trusted publisher"
            credit_reason = "Valid signature by {} (verified by Windows): -{} points".format(who, credit)
            notes.append("Score lowered by {} for a valid, Windows-verified signature (never enough to change the "
                         "verdict). A signature shows who published the file, not that it is safe.".format(credit))
            score -= credit
    if vt_floor is not None and score < vt_floor:
        notes.append("Score raised to {} by VirusTotal consensus".format(vt_floor))
        score = vt_floor

    verdict = verdict_for(score)
    is_test = bool(file_info.get("is_eicar")) or any(
        m.get("family") == "test" or str(m.get("severity", "")).lower() == "test"
        for m in yara_result.get("matches", []) or []
    )
    if is_test:
        verdict = TEST_FILE_VERDICT
        notes.append("EICAR is a harmless antivirus test string, not malware")

    ordered = sorted(merged, key=lambda item: -item["points"])
    reasons = []
    for item in ordered:
        text = "[{}] {}".format(FAMILY_LABELS.get(item["family"], item["family"]), item["labels"][0])
        if len(item["sources"]) >= 2:
            text += " (corroborated by: {})".format(", ".join(item["sources"]))
        reasons.append(text)
    if vt_reason:
        reasons.append(vt_reason)
    if credit_reason:
        reasons.append(credit_reason)

    return {
        "score": score,
        "max_score": MAX_SCORE,
        "verdict": verdict,
        "reasons": reasons,
        "notes": notes,
        "breakdown": breakdown,
        "caps": dict(BUCKET_CAPS),
        "signature_credit": credit,
        "evidence": ordered,
    }
