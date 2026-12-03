"""Lightweight file-type identification (magic bytes, no external deps).

Used to decide which analyzers make sense for a file. For example, whole-file
entropy is meaningless for ZIPs/PNGs (already compressed) and PE-specific
checks only apply to real PE files.
"""

import os
import struct

EICAR_SIGNATURE = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"

# Kinds whose content is normally compressed, so high whole-file entropy is expected.
COMPRESSED_KINDS = {"zip", "gzip", "rar", "7z", "image", "pdf", "cab", "iso"}

SCRIPT_EXTENSIONS = {
    ".ps1", ".psm1", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta",
    ".bat", ".cmd", ".sh", ".py", ".pl", ".rb",
}

_MAGIC = [
    (b"\x7fELF", "elf", "ELF executable"),
    (b"%PDF", "pdf", "PDF document"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "OLE2 compound file (legacy Office)"),
    (b"PK\x03\x04", "zip", "ZIP container (also DOCX/XLSX/JAR/APK)"),
    (b"\x1f\x8b", "gzip", "gzip archive"),
    (b"Rar!\x1a\x07", "rar", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive"),
    (b"MSCF", "cab", "Microsoft Cabinet archive"),
    (b"\x89PNG\r\n\x1a\n", "image", "PNG image"),
    (b"\xff\xd8\xff", "image", "JPEG image"),
    (b"GIF8", "image", "GIF image"),
    (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "lnk", "Windows shortcut (.lnk)"),
]


def _is_pe(handle, head):
    if head[:2] != b"MZ" or len(head) < 0x40:
        return False
    try:
        e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        if e_lfanew + 4 <= len(head):
            return head[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"
        handle.seek(e_lfanew)
        return handle.read(4) == b"PE\x00\x00"
    except (struct.error, OSError, ValueError):
        return False


def _looks_like_text(head):
    if not head:
        return False
    printable = sum(1 for b in head if b in (9, 10, 13) or 32 <= b < 127)
    return printable / len(head) > 0.90


def identify(path):
    """Return {kind, description, size_bytes, compressed, is_eicar}."""
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        head = fh.read(4096)
        kind, description = None, None

        if _is_pe(fh, head):
            kind, description = "pe", "Windows PE executable/DLL"
        else:
            for magic, k, desc in _MAGIC:
                if head.startswith(magic):
                    kind, description = k, desc
                    break

    if kind is None and size > 0x8006:
        with open(path, "rb") as fh:
            fh.seek(0x8001)
            if fh.read(5) == b"CD001":
                kind, description = "iso", "ISO disc image"
    if kind is None:
        ext = os.path.splitext(path)[1].lower()
        if ext in SCRIPT_EXTENSIONS or head.startswith(b"#!"):
            kind, description = "script", "Script file"
        elif _looks_like_text(head):
            kind, description = "text", "Plain text"
        else:
            kind, description = "unknown", "Unknown binary data"

    return {
        "kind": kind,
        "description": description,
        "size_bytes": size,
        "compressed": kind in COMPRESSED_KINDS,
        "is_eicar": EICAR_SIGNATURE in head[:1024] and size < 1024,
    }
