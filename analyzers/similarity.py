"""Similarity fingerprints so related files can be recognised even when their SHA-256 differs.

* imphash        - hash of the imported-function list (PE files); builds from one toolkit share it.
* section hashes - SHA-256 of each PE section; a repacked file often keeps some sections.
* fuzzy hash     - context-triggered piecewise hash in the style of ssdeep (blocksize:sig1:sig2). It is our own
                   pure-Python implementation: the digests are NOT interchangeable with the ssdeep program.
                   Only the first 512 KB are used so large files stay fast.
"""

import hashlib
import zlib

FUZZY_LIMIT = 512 * 1024
SPAM_LEN = 64
MIN_BLOCK = 3
_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
WINDOW = 7


def _rolls(data):
    """Rolling value at every byte (7-byte window), computed once and reused for both signatures."""
    out = []
    append = out.append
    win = [0] * WINDOW
    h1 = h2 = h3 = 0
    n = 0
    for c in data:
        k = n % WINDOW
        h2 = (h2 - h1 + WINDOW * c) & 0xFFFFFFFF
        h1 = (h1 + c - win[k]) & 0xFFFFFFFF
        win[k] = c
        n += 1
        h3 = ((h3 << 5) ^ c) & 0xFFFFFFFF
        append((h1 + h2 + h3) & 0xFFFFFFFF)
    return out


def _sig(data, rolls, block):
    out = []
    start = 0
    target = block - 1
    for i, r in enumerate(rolls):
        if r % block == target and len(out) < SPAM_LEN - 1:
            out.append(_B64[zlib.crc32(data[start:i + 1]) & 63])
            start = i + 1
    out.append(_B64[zlib.crc32(data[start:]) & 63])
    return "".join(out)


def fuzzy_hash(data):
    """Return "blocksize:sig1:sig2" or None when the data is too small to be meaningful."""
    data = bytes(data[:FUZZY_LIMIT])
    if len(data) < 4096:
        return None
    rolls = _rolls(data)
    block = MIN_BLOCK
    while block * SPAM_LEN < len(data):
        block *= 2
    while True:
        s1 = _sig(data, rolls, block)
        if block > MIN_BLOCK and len(s1) < SPAM_LEN // 2:
            block //= 2
            continue
        break
    return "{}:{}:{}".format(block, s1, _sig(data, rolls, block * 2))


def _has_common_run(a, b, n=WINDOW):
    if len(a) < n or len(b) < n:
        return False
    grams = {a[i:i + n] for i in range(len(a) - n + 1)}
    return any(b[i:i + n] in grams for i in range(len(b) - n + 1))


def _edit(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _score(a, b):
    if not _has_common_run(a, b):
        return 0
    dist = _edit(a, b)
    return max(0, round(100 - 100 * dist / max(len(a), len(b))))


def parse(digest):
    try:
        block, s1, s2 = digest.split(":")
        return int(block), s1, s2
    except (ValueError, AttributeError):
        return None


def compare(d1, d2):
    """0-100 similarity between two fuzzy digests; 0 when they are not comparable."""
    p1, p2 = parse(d1), parse(d2)
    if not p1 or not p2:
        return 0
    b1, a1, a2 = p1
    b2, c1, c2 = p2
    if b1 == b2:
        return max(_score(a1, c1), _score(a2, c2))
    if b1 == b2 * 2:
        return _score(a1, c2)
    if b2 == b1 * 2:
        return _score(a2, c1)
    return 0


def comparable_blocks(digest):
    p = parse(digest)
    if not p:
        return []
    b = p[0]
    return sorted({b, b * 2, b // 2} - {0})


def pe_fingerprints(path):
    try:
        import pefile
    except ImportError:
        return {}
    from .pe_analyzer import load_pe

    pe = load_pe(path, pefile)
    try:
        sections = []
        for s in pe.sections:
            data = s.get_data()
            if data and len(data) >= 512:
                sections.append(hashlib.sha256(data).hexdigest())
        imp = ""
        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        except Exception:
            pass
        try:
            imp = pe.get_imphash() or ""
        except Exception:
            imp = ""
        return {"imphash": imp or None, "section_hashes": sections[:16]}
    finally:
        pe.close()


def fingerprint(path, file_info=None):
    with open(path, "rb") as fh:
        data = fh.read(FUZZY_LIMIT)
    result = {"available": True, "fuzzy": fuzzy_hash(data), "fuzzy_note": "ssdeep-style, own implementation",
              "imphash": None, "section_hashes": []}
    if (file_info or {}).get("kind") == "pe":
        try:
            result.update({k: v for k, v in pe_fingerprints(path).items() if v is not None})
        except Exception as exc:                     # a damaged PE still gets its fuzzy hash
            result["pe_error"] = str(exc)[:80]
    return result
