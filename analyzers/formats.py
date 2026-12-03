"""Chooses the right format scanner for a file and returns one result shape:
{"applicable": bool, "type": str, "findings": [{family, points, label}], "facts": [str], "error": str|None}"""

import os
import zipfile

from analyzers import archive_scan, elf_scan, lnk_scan, office_scan, pdf_scan, script_scan

SCRIPT_EXT = {".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd", ".sh"}
OFFICE_EXT = {".doc", ".docx", ".docm", ".dot", ".dotm", ".xls", ".xlsx", ".xlsm", ".xlsb", ".ppt", ".pptx", ".pptm",
              ".xlam", ".ppam"}


def _result(kind, data, error=None):
    data = data or {}
    return {"applicable": True, "type": kind, "findings": data.get("findings", []), "facts": data.get("facts", []),
            "error": error, "complete": data.get("complete", True)}


def empty():
    return {"applicable": False, "type": None, "findings": [], "facts": [], "error": None}


def analyze(path, file_info, is_cancelled=None):
    if is_cancelled is not None and is_cancelled():
        raise archive_scan.ScanCancelled("archive scan cancelled")
    kind = (file_info or {}).get("kind")
    ext = os.path.splitext(path)[1].lower()
    if kind == "script" or (kind == "text" and ext in SCRIPT_EXT):
        return _result("script", script_scan.analyze(path))
    if kind == "pdf":
        return _result("pdf", pdf_scan.analyze(path))
    if kind == "lnk":
        return _result("lnk", lnk_scan.analyze(path))
    if kind == "elf":
        return _result("elf", elf_scan.analyze(path))
    if kind == "ole":
        return _result("office", office_scan.analyze_ole(path))
    if kind == "zip":
        try:
            reason = archive_scan.zip_limit_reason(path)
            if reason:
                return _result("archive", archive_scan.partial_result([], reason))
            with zipfile.ZipFile(path) as zf:
                names = set(zf.namelist())
        except zipfile.BadZipFile:
            return _result("archive", {"findings": [], "facts": ["zip structure is damaged"], "complete": False})
        if is_cancelled is not None and is_cancelled():
            raise archive_scan.ScanCancelled("archive scan cancelled")
        if "[Content_Types].xml" in names:
            return _result("office", office_scan.analyze_ooxml(path, is_cancelled=is_cancelled))
        return _result("archive", archive_scan.analyze_zip(path, is_cancelled=is_cancelled))
    if kind == "gzip" or ext == ".tar":
        try:
            return _result("archive", archive_scan.analyze_tar(path, is_cancelled=is_cancelled))
        except archive_scan.ScanCancelled:
            raise
        except Exception:
            if ext == ".tar":
                raise
            return _result("archive", {"findings": [], "facts": ["single compressed file"]})
    if kind in ("rar", "7z", "cab", "iso"):
        return _result("archive", archive_scan.analyze_unlistable(kind.upper()))
    if ext in (".hta", ".wsf", ".vbs", ".js", ".bat", ".cmd", ".ps1"):
        return _result("script", script_scan.analyze(path))
    return empty()
