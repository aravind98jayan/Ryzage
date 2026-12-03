"""Office documents: OOXML (zip) and old OLE (.doc/.xls). Macros are looked for, never run."""

import re
import time
import zipfile

from analyzers.archive_scan import MAX_ARCHIVE_SCAN_BYTES, MAX_ARCHIVE_SCAN_SECONDS, ScanCancelled

MAX_READ = 8 * 1024 * 1024
READ_CHUNK = 64 * 1024
_AUTO = re.compile(rb"auto_?open|document_open|workbook_open|auto_?exec|document_close|auto_?close", re.I)
_RISKY = re.compile(rb"createobject|wscript\.shell|shell\(|powershell|urldownloadtofile|xmlhttp|cmd(\.exe)?\s+/c|"
                    rb"environ\(|callbyname|virtualalloc", re.I)
_EXPLOIT_OLE = re.compile(rb"equation\.3|eqnedit|\x01ole10native|ole10native", re.I)


def _macro_findings(blob, label):
    out = [{"family": "document_macro", "points": 8, "label": "Contains a VBA macro ({})".format(label)}]
    if _AUTO.search(blob):
        out.append({"family": "document_macro", "points": 12,
                    "label": "Macro is set to run automatically when the document opens"})
    risky = sorted({m.group(0).decode("latin-1").lower() for m in _RISKY.finditer(blob)})
    if risky:
        out.append({"family": "execution", "points": 8, "label": "Macro text mentions: " + ", ".join(risky[:5])})
    return out


def analyze_ooxml(path, is_cancelled=None):
    findings, facts = [], []
    started = time.monotonic()
    bytes_read = 0
    incomplete_reason = None

    def read_member(zf, name):
        nonlocal bytes_read, incomplete_reason
        if is_cancelled is not None and is_cancelled():
            raise ScanCancelled("archive scan cancelled")
        if time.monotonic() - started >= MAX_ARCHIVE_SCAN_SECONDS:
            incomplete_reason = "time limit of {:.0f} seconds reached".format(MAX_ARCHIVE_SCAN_SECONDS)
            return b""
        remaining = MAX_ARCHIVE_SCAN_BYTES - bytes_read
        info = zf.getinfo(name)
        if info.file_size == 0:
            return b""
        allowance = min(MAX_READ, remaining, info.file_size)
        if remaining <= 0:
            incomplete_reason = "decompressed data limit of {} MiB reached".format(
                MAX_ARCHIVE_SCAN_BYTES // (1024 * 1024))
            return b""
        chunks = []
        member_bytes = 0
        with zf.open(name) as fh:
            while member_bytes < allowance:
                if is_cancelled is not None and is_cancelled():
                    raise ScanCancelled("archive scan cancelled")
                if time.monotonic() - started >= MAX_ARCHIVE_SCAN_SECONDS:
                    incomplete_reason = "time limit of {:.0f} seconds reached".format(MAX_ARCHIVE_SCAN_SECONDS)
                    break
                size = min(READ_CHUNK, allowance - member_bytes)
                chunk = fh.read(size)
                if not chunk:
                    break
                chunks.append(chunk)
                member_bytes += len(chunk)
                bytes_read += len(chunk)
        data = b"".join(chunks)
        if member_bytes < info.file_size and incomplete_reason is None:
            if bytes_read >= MAX_ARCHIVE_SCAN_BYTES:
                incomplete_reason = "decompressed data limit of {} MiB reached".format(
                    MAX_ARCHIVE_SCAN_BYTES // (1024 * 1024))
            elif member_bytes >= MAX_READ:
                incomplete_reason = "member exceeds the per-entry inspection limit of {} MiB".format(
                    MAX_READ // (1024 * 1024))
            else:
                incomplete_reason = "member ended before its declared size"
        return data

    with zipfile.ZipFile(path) as zf:
        names = [info.filename for info in zf.infolist()]
        lowered = [n.lower() for n in names]
        facts.append("{} parts inside".format(len(names)))
        for n, low in zip(names, lowered):
            if incomplete_reason:
                break
            if low.endswith("vbaproject.bin"):
                findings += _macro_findings(read_member(zf, n), "vbaProject.bin")
            elif "/macrosheets/" in low or low.startswith("xl/macrosheets/"):
                findings.append({"family": "document_macro", "points": 8, "label": "Excel 4.0 (XLM) macro sheet"})
            elif "/activex/" in low or "/embeddings/" in low:
                findings.append({"family": "document_exploit", "points": 5,
                                 "label": "Embedded object or ActiveX control: " + n})
            elif low.endswith(".rels"):
                rel = read_member(zf, n).decode("utf-8", "replace")
                for m in re.finditer(r'<Relationship\b[^>]*>', rel):
                    tag = m.group(0)
                    if 'TargetMode="External"' in tag and re.search(r'Target="(https?|file|\\\\)', tag, re.I):
                        kind = "attachedTemplate" in tag
                        findings.append({"family": "document_exploit", "points": 12 if kind else 5,
                                         "label": ("Loads a remote template (a common way to fetch a macro later)"
                                                   if kind else "Links to an outside resource") + " in " + n})
            elif low in ("word/document.xml", "word/settings.xml"):
                xml = read_member(zf, n).decode("utf-8", "replace")
                if re.search(r"DDEAUTO|\bDDE\b\s", xml):
                    findings.append({"family": "document_exploit", "points": 12,
                                     "label": "Dynamic Data Exchange (DDE) command in the document"})
    if incomplete_reason:
        facts.append("Inspection incomplete: {}".format(incomplete_reason))
    return {"findings": _dedupe(findings), "facts": facts, "complete": incomplete_reason is None}


def analyze_ole(path):
    with open(path, "rb") as fh:
        blob = fh.read(MAX_READ)
    findings = []
    blob16 = blob.replace(b"\x00", b"")           # crude UTF-16 to ASCII so directory names can be matched
    if re.search(rb"_vba_project|macros|vba(?=ThisDocument|Module|Project)", blob16, re.I) or b"VBA" in blob16:
        findings += _macro_findings(blob16, "OLE streams")
    if _EXPLOIT_OLE.search(blob16):
        findings.append({"family": "document_exploit", "points": 12,
                         "label": "Equation Editor / embedded OLE package (used by known document exploits)"})
    return {"findings": _dedupe(findings), "facts": ["old-format Office file (heuristic scan of {:,} bytes)".format(len(blob))]}


def _dedupe(items):
    seen, out = set(), []
    for i in items:
        key = (i["family"], i["label"])
        if key not in seen:
            seen.add(key)
            out.append(i)
    return out
