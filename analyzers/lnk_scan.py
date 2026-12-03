"""Windows shortcut (.lnk) parser. Shortcuts that start PowerShell, mshta or cmd are a common first stage."""

import re
import struct

_LOLBIN = re.compile(r"powershell|pwsh|cmd(\.exe)?\b|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|"
                     r"msiexec|curl|wget|forfiles|conhost", re.I)


def _read_strings(data):
    """StringData section: name, relative path, working dir, arguments, icon. Returns the dict or {}."""
    if len(data) < 76:
        return {}
    flags = struct.unpack_from("<I", data, 20)[0]
    pos = 76
    if flags & 0x1:                                         # HasLinkTargetIDList
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    if flags & 0x2:                                         # HasLinkInfo
        pos += struct.unpack_from("<I", data, pos)[0]
    unicode_ = bool(flags & 0x80)
    out = {}
    for bit, name in ((0x4, "name"), (0x8, "relative"), (0x10, "workdir"), (0x20, "arguments"), (0x40, "icon")):
        if not flags & bit:
            continue
        if pos + 2 > len(data):
            break
        count = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        size = count * (2 if unicode_ else 1)
        chunk = data[pos:pos + size]
        out[name] = chunk.decode("utf-16-le" if unicode_ else "latin-1", "replace")
        pos += size
    return out


def analyze_bytes(data, size=None):
    size = size if size is not None else len(data)
    findings, facts = [], []
    fields = {}
    try:
        fields = _read_strings(data)
    except struct.error:
        facts.append("shortcut data could not be fully read")
    window = struct.unpack_from("<I", data, 0x3C)[0] if len(data) >= 0x40 else 1
    args = fields.get("arguments", "")
    target = fields.get("relative", "")
    scan_text = " ".join([target, args]) or data[:4096].decode("latin-1")
    hit = _LOLBIN.search(scan_text)
    if hit:
        findings.append({"family": "shortcut_abuse", "points": 8,
                         "label": "Shortcut starts a command tool: " + hit.group(0).lower()})
    if args and re.search(r"-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|downloadstring|http", args, re.I):
        findings.append({"family": "shortcut_abuse", "points": 8, "label": "Shortcut arguments download or decode something"})
    if len(args) > 260:
        findings.append({"family": "obfuscation", "points": 5, "label": "Very long arguments ({:,} characters)".format(len(args))})
    if window in (0, 7) and hit:
        findings.append({"family": "shortcut_abuse", "points": 3, "label": "Starts minimised or hidden"})
    if size > 100 * 1024:
        findings.append({"family": "shortcut_abuse", "points": 6,
                         "label": "Shortcut is {:,} bytes (normally under 5 KB; extra data can hide a payload)".format(size)})
    if args:
        facts.append("arguments: " + re.sub(r"\s+", " ", args)[:120])
    if target:
        facts.append("target: " + target[:120])
    return {"findings": findings, "facts": facts}


def analyze(path):
    with open(path, "rb") as fh:
        data = fh.read(4 * 1024 * 1024)
    import os
    return analyze_bytes(data, os.path.getsize(path))
