"""Archive listing (zip, tar/gzip) and ISO detection. Nothing is extracted to disk."""

import os
import re
import gzip
import struct
import tarfile
import time
import zipfile

RUNNABLE = {".exe", ".scr", ".dll", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
            ".hta", ".lnk", ".jar", ".com", ".pif", ".cpl"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".jpeg", ".png", ".mp4", ".zip", ".rtf"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".iso", ".img", ".cab", ".gz", ".tar"}
MAX_ENTRIES = 5000
MAX_ZIP_DIRECTORY_BYTES = 8 * 1024 * 1024
MAX_ARCHIVE_SCAN_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_SCAN_SECONDS = 5.0
_EOCD = struct.Struct("<4s4H2LH")
_ZIP64_LOCATOR = struct.Struct("<4sLQL")
_ZIP64_EOCD = struct.Struct("<4sQ2H2L4Q")


class ScanCancelled(Exception):
    """Raised when an in-progress archive scan is cancelled by its caller."""


def partial_result(entries, reason):
    return {
        "findings": _judge(entries),
        "facts": ["{} entries inspected".format(len(entries)), "Inspection incomplete: {}".format(reason)],
        "complete": False,
    }


def zip_directory_info(path):
    """Read ZIP directory limits from the end records before zipfile parses entries."""
    file_size = os.path.getsize(path)
    with open(path, "rb") as fh:
        tail_size = min(file_size, 65535 + _EOCD.size)
        fh.seek(file_size - tail_size)
        tail = fh.read(tail_size)
        marker = b"PK\x05\x06"
        pos = tail.rfind(marker)
        while pos >= 0:
            if pos + _EOCD.size <= len(tail):
                record = _EOCD.unpack_from(tail, pos)
                comment_size = record[-1]
                if pos + _EOCD.size + comment_size == len(tail):
                    _, disk, directory_disk, disk_entries, entries, directory_size, directory_offset, _ = record
                    if disk != 0 or directory_disk != 0 or disk_entries != entries:
                        raise zipfile.BadZipFile("multi-disk ZIP archives are not supported")
                    if entries == 0xFFFF or directory_size == 0xFFFFFFFF or directory_offset == 0xFFFFFFFF:
                        eocd_offset = file_size - tail_size + pos
                        if eocd_offset < _ZIP64_LOCATOR.size:
                            raise zipfile.BadZipFile("missing ZIP64 locator")
                        fh.seek(eocd_offset - _ZIP64_LOCATOR.size)
                        locator = fh.read(_ZIP64_LOCATOR.size)
                        if len(locator) != _ZIP64_LOCATOR.size:
                            raise zipfile.BadZipFile("truncated ZIP64 locator")
                        signature, locator_disk, zip64_offset, disk_count = _ZIP64_LOCATOR.unpack(locator)
                        if signature != b"PK\x06\x07" or locator_disk != 0 or disk_count != 1:
                            raise zipfile.BadZipFile("invalid ZIP64 locator")
                        fh.seek(zip64_offset)
                        zip64 = fh.read(_ZIP64_EOCD.size)
                        if len(zip64) != _ZIP64_EOCD.size:
                            raise zipfile.BadZipFile("truncated ZIP64 directory record")
                        values = _ZIP64_EOCD.unpack(zip64)
                        if values[0] != b"PK\x06\x06" or values[4] != 0 or values[5] != 0 or values[6] != values[7]:
                            raise zipfile.BadZipFile("invalid ZIP64 directory record")
                        entries, directory_size = values[7], values[8]
                    return entries, directory_size
            pos = tail.rfind(marker, 0, pos)
    raise zipfile.BadZipFile("end-of-directory record not found")


def zip_limit_reason(path):
    """Return a reason to skip ZIP parsing if its metadata exceeds safe bounds."""
    entries, directory_size = zip_directory_info(path)
    if entries > MAX_ENTRIES:
        return "entry count exceeds the {}-entry limit".format(MAX_ENTRIES)
    if directory_size > MAX_ZIP_DIRECTORY_BYTES:
        return "central directory exceeds the {} MiB limit".format(MAX_ZIP_DIRECTORY_BYTES // (1024 * 1024))
    return None


class _BoundedReader:
    """Caps the decompressed bytes and elapsed time read by the TAR parser."""

    def __init__(self, source, is_cancelled=None):
        self.source = source
        self.is_cancelled = is_cancelled
        self.started = time.monotonic()
        self.read_bytes = 0
        self.limit_reason = None

    def read(self, size=-1):
        if self.is_cancelled is not None and self.is_cancelled():
            raise ScanCancelled("archive scan cancelled")
        if time.monotonic() - self.started >= MAX_ARCHIVE_SCAN_SECONDS:
            self.limit_reason = "time limit of {:.0f} seconds reached".format(MAX_ARCHIVE_SCAN_SECONDS)
            return b""
        remaining = MAX_ARCHIVE_SCAN_BYTES - self.read_bytes
        if remaining <= 0:
            self.limit_reason = "decompressed data limit of {} MiB reached".format(
                MAX_ARCHIVE_SCAN_BYTES // (1024 * 1024))
            return b""
        if size < 0 or size > remaining:
            size = remaining
        data = self.source.read(size)
        self.read_bytes += len(data)
        return data

    def close(self):
        self.source.close()


def _judge(entries, encrypted=0, total_in=0, total_out=0):
    """entries = [(name, compressed_size, size)]."""
    findings = []
    runnable = [n for n, *_ in entries if os.path.splitext(n.lower())[1] in RUNNABLE]
    double = [n for n, *_ in entries
              if re.search(r"\.(pdf|docx?|xlsx?|txt|jpe?g|png|rtf)\s*\.(exe|scr|bat|cmd|com|lnk|js|vbs|hta|ps1)$", n.lower())]
    nested = [n for n, *_ in entries if os.path.splitext(n.lower())[1] in ARCHIVE_EXT]
    traversal = [n for n, *_ in entries if ".." in n.replace("\\", "/").split("/") or n.startswith(("/", "\\"))
                 or re.match(r"^[A-Za-z]:", n)]
    if double:
        findings.append({"family": "archive_risk", "points": 10,
                         "label": "Disguised double extension: " + double[0]})
    if runnable:
        findings.append({"family": "archive_risk", "points": 6,
                         "label": "Contains {} program/script file(s), e.g. {}".format(len(runnable), runnable[0])})
    if traversal:
        findings.append({"family": "archive_risk", "points": 8,
                         "label": "Entry path escapes the target folder: " + traversal[0]})
    if encrypted:
        findings.append({"family": "archive_risk", "points": 6,
                         "label": "{} password-protected entr{} (contents hidden from scanners)".format(
                             encrypted, "y" if encrypted == 1 else "ies")})
    if total_in and total_out > 500 * 1024 * 1024 and total_out / max(total_in, 1) > 100:
        findings.append({"family": "archive_risk", "points": 8,
                         "label": "Expands to {:,} MB from {:,} KB (possible zip bomb)".format(
                             total_out // (1024 * 1024), total_in // 1024)})
    if len(nested) >= 1 and runnable == [] and len(entries) <= 3:
        findings.append({"family": "archive_risk", "points": 3, "label": "Archive inside an archive"})
    return findings


def analyze_zip(path, is_cancelled=None):
    if is_cancelled is not None and is_cancelled():
        raise ScanCancelled("archive scan cancelled")
    try:
        reason = zip_limit_reason(path)
    except zipfile.BadZipFile:
        return {"findings": [], "facts": ["zip structure is damaged"], "complete": False}
    if reason:
        return partial_result([], reason)
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        entries = [(i.filename, i.compress_size, i.file_size) for i in infos]
        encrypted = sum(1 for i in infos if i.flag_bits & 0x1)
        findings = _judge(entries, encrypted, sum(i.compress_size for i in infos), sum(i.file_size for i in infos))
        names = {i.filename for i in infos}
        facts = ["{} entries".format(len(infos))]
        if "META-INF/MANIFEST.MF" in names:
            facts.append("Java archive (JAR)")
    return {"findings": findings, "facts": facts}


def analyze_tar(path, is_cancelled=None):
    entries = []
    with open(path, "rb") as raw:
        prefix = raw.read(2)
        raw.seek(0)
        source = gzip.GzipFile(fileobj=raw) if prefix == b"\x1f\x8b" else raw
        reader = _BoundedReader(source, is_cancelled)
        try:
            with tarfile.open(fileobj=reader, mode="r|") as tf:
                for member in tf:
                    if len(entries) >= MAX_ENTRIES:
                        return partial_result(entries, "entry count exceeds the {}-entry limit".format(MAX_ENTRIES))
                    entries.append((member.name, member.size, member.size))
        except ScanCancelled:
            raise
        except (tarfile.TarError, EOFError, OSError, gzip.BadGzipFile):
            if not reader.limit_reason:
                raise
        finally:
            if source is not raw:
                source.close()
        if reader.limit_reason:
            return partial_result(entries, reader.limit_reason)
    return {"findings": _judge(entries), "facts": ["{} entries".format(len(entries))]}


def is_iso(path):
    try:
        with open(path, "rb") as fh:
            fh.seek(0x8001)
            return fh.read(5) == b"CD001"
    except OSError:
        return False


def analyze_unlistable(kind):
    return {"findings": [{"family": "archive_risk", "points": 2,
                          "label": "{} archive: contents were not opened, so nothing inside was checked".format(kind)}],
            "facts": ["contents not inspected"]}
