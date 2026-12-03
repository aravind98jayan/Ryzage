"""
Entropy Analyzer

High Shannon entropy suggests packing, encryption or compression, which are
common ways of hiding a payload from signature scanners.

Notes on method
---------------
* Whole-file entropy is only a weak signal (installers, archives and images are
  legitimately ~8.0). Per-section entropy (see analyze_pe_section_entropy) is
  more precise for PE files.
* Window size matters. Entropy computed from a small sample is biased low: a
  256-byte window of *perfectly random* data only reaches ~7.3 bits/byte, so a
  7.5 threshold on 256-byte windows can never fire. 1024-byte windows reach
  ~7.8 for random data, which makes a 7.5 threshold meaningful.
* The file is streamed in windows, so large files are not loaded into memory.
"""

import math
import os
import time
from collections import Counter

# Single source of truth for thresholds (scoring.py and main.py import these).
ENTROPY_VERY_HIGH = 7.5
ENTROPY_ELEVATED = 7.0
ENTROPY_MODERATE = 6.5

SECTION_ENTROPY_THRESHOLD = 7.2
SECTION_MIN_BYTES = 512          # smaller sections give unreliable entropy
WINDOW_SIZE = 1024
WINDOW_MIN_BYTES = 512
REGION_THRESHOLD = 7.5
MAX_REGIONS_REPORTED = 20

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000


# c*log2(c) for every possible byte count in one window. For a window of N bytes,
# H = log2(N) - sum(c*log2(c)) / N, which replaces 256 float divisions and logs by
# one C-speed sum over table lookups (about 4x faster on big files).
_TABLE_MAX = WINDOW_SIZE
_CLOGC = [0.0] + [c * math.log2(c) for c in range(1, _TABLE_MAX + 1)]
YIELD_EVERY = 64                 # windows between GIL hand-overs (64 KB), so a UI thread is never starved


def _entropy_from_counts(counts, length):
    if length <= 0:
        return 0.0
    if length <= _TABLE_MAX:
        return max(math.log2(length) - sum(map(_CLOGC.__getitem__, counts)) / length, 0.0)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


def shannon_entropy(data):
    """Shannon entropy (0-8 bits per byte) of a bytes-like object."""
    if not data:
        return 0.0
    return _entropy_from_counts(Counter(data).values(), len(data))


def _verdict(overall):
    if overall > ENTROPY_VERY_HIGH:
        return "very high - likely packed/encrypted"
    if overall > ENTROPY_ELEVATED:
        return "elevated - possibly packed/compressed"
    if overall > ENTROPY_MODERATE:
        return "moderate - may contain compressed data"
    return "normal"


def analyze_file_entropy(filepath, window=WINDOW_SIZE):
    """Whole-file entropy plus a streaming window scan for local high-entropy
    regions (e.g. an encrypted payload inside an otherwise normal file).
    Adjacent high-entropy windows are merged into one region."""
    result = {
        "overall_entropy": 0.0,
        "high_entropy_regions": [],
        "high_entropy_region_count": 0,
        "verdict": "unknown",
    }
    if not os.path.exists(filepath):
        return result

    totals = Counter()
    total_len = 0
    regions = []
    current = None  # dict(start, end, weighted_sum)
    offset = 0

    with open(filepath, "rb") as fh:
        index = 0
        while True:
            chunk = fh.read(window)
            if not chunk:
                break
            index += 1
            if index % YIELD_EVERY == 0:
                time.sleep(0)
            counts = Counter(chunk)
            totals.update(counts)
            total_len += len(chunk)

            if len(chunk) >= WINDOW_MIN_BYTES:
                ent = _entropy_from_counts(counts.values(), len(chunk))
                if ent > REGION_THRESHOLD:
                    if current is not None and current["end"] == offset:
                        current["end"] = offset + len(chunk)
                        current["sum"] += ent * len(chunk)
                    else:
                        if current is not None:
                            regions.append(current)
                        current = {"start": offset, "end": offset + len(chunk), "sum": ent * len(chunk)}
            offset += len(chunk)

    if current is not None:
        regions.append(current)

    overall = _entropy_from_counts(totals.values(), total_len)
    result["overall_entropy"] = round(overall, 3)
    result["high_entropy_region_count"] = len(regions)
    result["high_entropy_regions"] = [
        {
            "offset": hex(r["start"]),
            "size": r["end"] - r["start"],
            "entropy": round(r["sum"] / (r["end"] - r["start"]), 2),
        }
        for r in regions[:MAX_REGIONS_REPORTED]
    ]
    result["verdict"] = _verdict(overall)
    return result


def analyze_pe_section_entropy(pe_obj):
    """Per-section entropy for a pefile.PE object.

    Legitimate files often carry one compressed resource section that skews the
    whole-file number, so this is the more precise packing signal."""
    sections = []
    try:
        pe_sections = list(pe_obj.sections)
    except Exception:
        return sections
    for section in pe_sections:
        try:
            data = section.get_data()
            ent = shannon_entropy(data)
            chars = section.Characteristics
            raw_size = section.SizeOfRawData
            sections.append({
                "name": section.Name.decode(errors="ignore").strip("\x00"),
                "entropy": round(ent, 3),
                "raw_size": raw_size,
                "virtual_size": section.Misc_VirtualSize,
                "executable": bool(chars & IMAGE_SCN_MEM_EXECUTE),
                "writable": bool(chars & IMAGE_SCN_MEM_WRITE),
                "flagged": ent > SECTION_ENTROPY_THRESHOLD and len(data) >= SECTION_MIN_BYTES,
            })
        except Exception:
            continue
    return sections
