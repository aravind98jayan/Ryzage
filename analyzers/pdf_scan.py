"""PDF structure: looks for active content. The file is read as bytes, never rendered."""

import re

MAX_READ = 8 * 1024 * 1024
_KEYS = ("JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "URI", "RichMedia", "XFA",
         "AcroForm", "Encrypt", "ObjStm", "SubmitForm", "GoToR")


def _unhex(m):
    return chr(int(m.group(1), 16))


def analyze_bytes(data):
    hexed = len(re.findall(rb"/[A-Za-z]*#[0-9A-Fa-f]{2}", data))
    text = re.sub(r"#([0-9A-Fa-f]{2})", _unhex, data.decode("latin-1"))
    counts = {k: len(re.findall(r"/" + k + r"(?![A-Za-z])", text)) for k in _KEYS}
    findings, facts = [], []
    if not data.lstrip()[:8].startswith(b"%PDF"):
        facts.append("no %PDF header at the very start")
    js = counts["JavaScript"] + counts["JS"]
    auto = counts["OpenAction"] + counts["AA"]
    if js:
        findings.append({"family": "pdf_active", "points": 10 if auto else 7,
                         "label": "Contains JavaScript" + (" that runs when the file is opened" if auto else "")})
    if counts["Launch"]:
        findings.append({"family": "pdf_active", "points": 12, "label": "Can launch a program (/Launch)"})
    if counts["EmbeddedFile"]:
        findings.append({"family": "pdf_active", "points": 6, "label": "Has {} embedded file(s)".format(counts["EmbeddedFile"])})
    if counts["RichMedia"] or counts["XFA"]:
        findings.append({"family": "pdf_active", "points": 5, "label": "Rich media / XFA form content (large attack surface)"})
    active = sum(1 for flag in (js, counts["Launch"], counts["EmbeddedFile"]) if flag)
    if active >= 2:
        findings.append({"family": "pdf_active", "points": 15,
                         "label": "Several active-content features together (JavaScript / launch / embedded file)"})
    if hexed >= 3:
        findings.append({"family": "obfuscation", "points": 6,
                         "label": "PDF keywords hidden with #-escapes ({} times)".format(hexed)})
    if counts["Encrypt"]:
        findings.append({"family": "pdf_active", "points": 2, "label": "Encrypted PDF (contents cannot be inspected)"})
    if counts["URI"]:
        facts.append("{} link(s)".format(counts["URI"]))
    facts.append("keywords: " + ", ".join("{}={}".format(k, v) for k, v in counts.items() if v) if any(counts.values()) else "no active-content keywords")
    return {"findings": findings, "facts": facts, "counts": counts}


def analyze(path):
    with open(path, "rb") as fh:
        return analyze_bytes(fh.read(MAX_READ))
