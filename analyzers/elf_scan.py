"""Linux ELF files: header facts, UPX packing and suspicious command strings."""

import re
import struct

MAX_READ = 8 * 1024 * 1024
_RULES = [
    ("download", 6, "Fetches files with curl/wget", rb"\b(curl|wget)\b[^\n]{0,60}(http|ftp)"),
    ("execution", 5, "Pipes downloaded data into a shell", rb"\|\s*(ba)?sh\b|/dev/tcp/|\bnc\b[^\n]{0,20}-e\b"),
    ("persistence", 7, "Writes cron, rc or SSH key persistence", rb"crontab|/etc/cron|authorized_keys|/etc/rc\.local|\.bashrc|systemctl\s+enable"),
    ("defense_evasion", 6, "Hides itself or hooks libraries", rb"LD_PRELOAD|/etc/ld\.so\.preload|ptrace|chattr\s+\+i|history\s+-c"),
    ("credential_theft", 6, "Reads password files", rb"/etc/shadow|/etc/passwd|\.ssh/id_"),
    ("ransomware", 8, "Mass-delete or disk-wipe commands", rb"rm\s+-rf\s+/\s|dd\s+if=/dev/(zero|urandom)\s+of=/dev/"),
]
_COMPILED = [(f, p, l, re.compile(rx, re.I)) for f, p, l, rx in _RULES]
_TYPES = {1: "relocatable", 2: "executable", 3: "shared object / PIE", 4: "core"}
_MACHINES = {3: "x86", 8: "MIPS", 20: "PowerPC", 40: "ARM", 62: "x86-64", 183: "ARM64", 243: "RISC-V"}


def analyze_bytes(data):
    findings, facts = [], []
    if len(data) >= 20 and data[:4] == b"\x7fELF":
        bits = 64 if data[4] == 2 else 32
        endian = "<" if data[5] == 1 else ">"
        etype, machine = struct.unpack_from(endian + "HH", data, 16)
        facts.append("{}-bit {} for {}".format(bits, _TYPES.get(etype, "type %d" % etype), _MACHINES.get(machine, "machine %d" % machine)))
    if b"UPX!" in data[:4096] or b"$Info: This file is packed with the UPX" in data:
        findings.append({"family": "packer_signature", "points": 8, "label": "Packed with UPX"})
    for family, points, label, rx in _COMPILED:
        hit = rx.search(data)
        if hit:
            findings.append({"family": family, "points": points,
                             "label": "{}: {}".format(label, hit.group(0)[:50].decode("latin-1").strip())})
    return {"findings": findings, "facts": facts}


def analyze(path):
    with open(path, "rb") as fh:
        return analyze_bytes(fh.read(MAX_READ))
