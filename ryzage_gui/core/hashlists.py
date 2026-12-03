"""Known-good hash lists: plain text or CSV files of file hashes (NSRL extracts, vendor lists, your own
golden-image inventory). Hashes are pulled out with a regular expression, so any layout works: one per line,
CSV columns, `sha256sum` output, JSON. The file is streamed and never loaded whole."""

import os
import re

MAX_HASHES = 5_000_000
MAX_FILE_BYTES = 2 * 1024 ** 3
ALGOS = {32: "md5", 40: "sha1", 64: "sha256"}
_TOKEN = re.compile(rb"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")


class HashListError(Exception):
    pass


def iter_hashes(path, limit=MAX_HASHES, cancel=None):
    """Yield (algorithm, lowercase hex) for every hash token in the file, up to `limit` (duplicates are dropped by the database)."""
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise HashListError("The list could not be read ({})".format(exc))
    if size > MAX_FILE_BYTES:
        raise HashListError("That file is over 2 GB; split it into smaller lists.")
    count = 0
    try:
        with open(path, "rb") as fh:
            tail = b""
            while True:
                if cancel is not None and cancel():
                    return
                block = fh.read(1 << 20)
                data = tail + block
                if not block:
                    final = True
                else:
                    final = False
                    cut = max(data.rfind(b"\n"), data.rfind(b","), data.rfind(b" "), data.rfind(b";"), data.rfind(b"\t"))
                    if cut < 0:
                        cut = max(len(data) - 128, 0)
                    tail, data = data[cut:], data[:cut]
                for match in _TOKEN.finditer(data):
                    token = match.group().decode("ascii").lower()
                    yield ALGOS[len(token)], token
                    count += 1
                    if count >= limit:
                        return
                if final:
                    return
    except OSError as exc:
        raise HashListError("The list could not be read ({})".format(exc))


VT_OVERRIDE_DETECTIONS = 3      # engines that call the file malicious override a known-good match


def apply_known_good(store, report):
    """Annotate report["known_good"] and, for a SHA-256 match, trust the file (so it stops alerting and leaves
    Needs attention). Only SHA-256 auto-trusts: MD5 and SHA-1 can be forged by an attacker, so a match on
    those alone is shown as "weak" and the file stays in Needs attention for the user to decide.
    A VirusTotal consensus overrides the list. Returns the annotation or None. Never raises."""
    try:
        hashes = report.get("hashes") or {}
        malicious = (report.get("virustotal") or {}).get("malicious") or 0
        sha = hashes.get("sha256")
        source = store.known_good_match(hashes, algos=("sha256",)) if sha else None
        if source:
            note = {"source": source, "ignored": False}
            if malicious >= VT_OVERRIDE_DETECTIONS:
                note.update(ignored=True, reason="VirusTotal reports {} detections, so the list was overridden".format(malicious))
            elif not store.is_trusted(sha):
                from ryzage_gui.core.history import KNOWN_GOOD_NOTE
                store.trust(sha, os.path.basename(str(report.get("file") or "")), KNOWN_GOOD_NOTE + source)
            report["known_good"] = note
            return note
        weak = store.known_good_match(hashes, algos=("md5", "sha1"))
        if weak:
            note = {"source": weak, "ignored": True, "weak": True,
                    "reason": "it matched only by MD5/SHA-1, which can be forged, so it was not trusted automatically. "
                              "Check the file yourself, then use Trust if you agree"}
            report["known_good"] = note
            return note
        return None
    except Exception:  # noqa: BLE001 - an annotation must never break recording a scan
        return None
