"""
Suspicious String Extractor

Pulls printable strings (ASCII *and* UTF-16LE, which is how most Windows
malware stores them) from a file and flags indicators of C2 infrastructure,
persistence and malicious intent.

Keywords carry a family and a strength:
  strong - unambiguous phrases (ransom note text, shadow-copy deletion ...)
  weak   - commonly present in legitimate admin tools too (cmd.exe, schtasks ...)
scoring.py weights them accordingly and merges them with import and YARA
evidence of the same family, so one behaviour is not counted three times.
"""

import os
import re
import time

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
WIDE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
URL_RE = re.compile(rb"https?://[^\s\x00-\x1f\"'<>]{4,256}", re.IGNORECASE)
# Strict IPv4 (octets 0-255) that is not part of a longer dotted number, so
# version strings like 10.0.19041.1 are not reported as addresses.
_OCTET = rb"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IP_RE = re.compile(rb"(?<![\d.])(?:" + _OCTET + rb"\.){3}" + _OCTET + rb"(?![\d]|\.\d)")
# {3,30}: real hive names are short; an unbounded [A-Z_]+ is quadratic on input like "HKEY_HKEY_HKEY_..."
REGISTRY_RE = re.compile(rb"HKEY_[A-Z_]{3,30}\\[^\x00-\x1f\"']{2,128}")
PERSISTENCE_RE = re.compile(
    rb"(?i)(?:CurrentVersion\\Run(?:Once|Services(?:Once)?)?\b"
    rb"|CurrentVersion\\Winlogon|Image File Execution Options"
    rb"|CurrentVersion\\Policies\\Explorer\\Run)"
)

MAX_LIST = 50

# keyword (lower-case) -> (family, strength)
KEYWORDS = {
    # execution / LOLBins (weak)
    b"cmd.exe": ("execution", "weak"),
    b"rundll32": ("execution", "weak"),
    b"mshta": ("execution", "weak"),
    b"wscript.shell": ("execution", "weak"),
    b"taskkill": ("execution", "weak"),
    b"net user": ("execution", "weak"),
    b"addinprocess": ("execution", "weak"),
    # PowerShell (weak individually, several together is meaningful)
    b"powershell": ("powershell", "weak"),
    b"-encodedcommand": ("powershell", "weak"),
    b"-enc ": ("powershell", "weak"),
    b"invoke-expression": ("powershell", "weak"),
    b"iex(": ("powershell", "weak"),
    b"downloadstring": ("powershell", "weak"),
    b"frombase64string": ("powershell", "weak"),
    # download helpers
    b"downloadfile": ("download", "weak"),
    b"bitsadmin": ("download", "weak"),
    b"certutil -decode": ("download", "weak"),
    b"certutil -urlcache": ("download", "weak"),
    # persistence
    b"schtasks": ("persistence", "weak"),
    b"reg add": ("persistence", "weak"),
    # defense evasion
    b"bcdedit": ("defense_evasion", "weak"),
    b"wevtutil cl": ("defense_evasion", "weak"),
    b"vssadmin delete shadows": ("defense_evasion", "strong"),
    b"wmic shadowcopy delete": ("defense_evasion", "strong"),
    b"add-mppreference -exclusion": ("defense_evasion", "strong"),
    b"disablerealtimemonitoring": ("defense_evasion", "strong"),
    # ransomware
    b"ransom": ("ransomware", "weak"),
    b"your files have been encrypted": ("ransomware", "strong"),
    b"decrypt your files": ("ransomware", "strong"),
    b"pay the ransom": ("ransomware", "strong"),
    # c2 / anonymity
    b".onion": ("c2", "weak"),
    b"bitcoin:": ("c2", "weak"),
    # credential theft
    b"mimikatz": ("credential_theft", "strong"),
    b"sekurlsa::": ("credential_theft", "strong"),
    b"lsadump::": ("credential_theft", "strong"),
    b"lsass": ("credential_theft", "weak"),
}


def extract_strings(data, min_length=4):
    """Extract printable ASCII strings from raw bytes."""
    pattern = re.compile(b"[\\x20-\\x7e]{%d,}" % min_length)
    return [m.group() for m in pattern.finditer(data)]


def extract_wide_strings(data):
    """Extract printable UTF-16LE strings, returned as ASCII bytes."""
    out = []
    for m in WIDE_RE.findall(data):
        try:
            out.append(m.decode("utf-16-le").encode("ascii", "ignore"))
        except UnicodeDecodeError:
            continue
    return out


def _unique_sorted(matches):
    return sorted({m.decode("ascii", errors="ignore") for m in matches})[:MAX_LIST]


CHUNK_SIZE = 1 << 20        # 1 MB: keeps every regex call short, so a UI thread is never starved
OVERLAP = 4096              # longest URL/keyword is far shorter, so nothing is lost at chunk borders
MAX_COLLECT = 5000          # memory bound for the collected indicator sets


def _trim(collected):
    if len(collected) > MAX_COLLECT:
        for extra in sorted(collected)[MAX_COLLECT:]:
            collected.discard(extra)


def analyze_strings(filepath):
    """Scan a file in 1 MB chunks (bounded memory, no long GIL-holding regex calls)."""
    result = {
        "urls": [],
        "ips": [],
        "registry_keys": [],
        "persistence_keys": [],
        "suspicious_keywords": [],
        "keyword_hits": [],
        "total_strings": 0,
        "wide_strings": 0,
    }
    if not os.path.exists(filepath):
        return result

    urls, ips, registry, persistence, found = set(), set(), set(), set(), set()
    total = wide_total = 0
    carry = b""
    with open(filepath, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            buf = carry + chunk
            skip = len(carry)              # strings that start in the carried tail were counted last round
            # Every string feeds the indicator search (a string that straddles the chunk border is seen whole);
            # only strings that START in new bytes are counted, so each is counted exactly once.
            ascii_matches = list(ASCII_RE.finditer(buf))
            texts = [m.group() for m in ascii_matches]
            counted = sum(1 for m in ascii_matches if m.start() >= skip)
            wide_texts, wide_counted = [], 0
            for m in WIDE_RE.finditer(buf):
                try:
                    wide_texts.append(m.group().decode("utf-16-le").encode("ascii", "ignore"))
                except UnicodeDecodeError:
                    continue
                if m.start() >= skip:
                    wide_counted += 1
            total += counted + wide_counted
            wide_total += wide_counted
            blob = b"\n".join(texts + wide_texts)
            lower = blob.lower()
            for keyword in KEYWORDS:           # cheap substring pre-checks gate the costlier regexes
                if keyword not in found and keyword in lower:
                    found.add(keyword)
            if b"http" in lower:
                urls.update(URL_RE.findall(blob))
            if b"." in blob:
                ips.update(IP_RE.findall(blob))
            if b"hkey_" in lower:
                registry.update(REGISTRY_RE.findall(blob))
            if b"currentversion" in lower or b"image file execution" in lower:
                persistence.update(PERSISTENCE_RE.findall(blob))
            for collected in (urls, ips, registry, persistence):
                _trim(collected)
            carry = buf[-OVERLAP:]
            time.sleep(0)                      # explicitly yield the GIL between chunks

    result["total_strings"], result["wide_strings"] = total, wide_total
    for key, collected in (("urls", urls), ("ips", ips), ("registry_keys", registry), ("persistence_keys", persistence)):
        result[key] = _unique_sorted(collected)
    for keyword, (family, strength) in KEYWORDS.items():
        if keyword in found:
            text = keyword.decode("ascii")
            result["suspicious_keywords"].append(text)
            result["keyword_hits"].append({"keyword": text, "family": family, "strength": strength})
    return result
