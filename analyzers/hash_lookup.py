"""
Hash Calculator + VirusTotal Lookup

Computes file hashes and optionally checks the SHA-256 against VirusTotal.
Only the hash is sent; the file itself is never uploaded.

VirusTotal is an external reputation signal (AV-engine consensus), not ground
truth: engines disagree and lag behind new samples. A hash VT has never seen
is reported as "not found", which is different from "clean".

API key: set the VT_API_KEY environment variable (never hard-code it).
Free tier limits: 4 requests/minute, 500/day.
"""

import hashlib
import os

try:
    import requests
    HAS_REQUESTS = True
except ImportError:  # optional dependency
    requests = None
    HAS_REQUESTS = False

VT_URL = "https://www.virustotal.com/api/v3/files/{}"
VT_GUI_URL = "https://www.virustotal.com/gui/file/{}"
CHUNK_SIZE = 1024 * 1024


def get_api_key():
    """Read at call time so the key can be set after import."""
    return os.environ.get("VT_API_KEY", "").strip()


def calculate_hashes(filepath):
    result = {"md5": None, "sha1": None, "sha256": None}
    if not os.path.exists(filepath):
        return result

    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(filepath, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK_SIZE), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    result["md5"] = md5.hexdigest()
    result["sha1"] = sha1.hexdigest()
    result["sha256"] = sha256.hexdigest()
    return result


def virustotal_lookup(sha256_hash):
    """Return VT detection stats, or a result explaining why the check was
    skipped. Never raises: a failed lookup must not abort the scan."""
    result = {
        "checked": False,
        "not_found": False,
        "malicious": None,
        "suspicious": None,
        "total_engines": None,
        "threat_label": None,
        "last_analysis_date": None,
        "permalink": None,
        "note": "",
    }

    if not sha256_hash:
        result["note"] = "No SHA-256 available - skipping VT lookup"
        return result
    if not HAS_REQUESTS:
        result["note"] = "requests library not installed - skipping VT lookup"
        return result
    api_key = get_api_key()
    if not api_key:
        result["note"] = "No VT_API_KEY environment variable set - skipping VT lookup"
        return result

    try:
        resp = requests.get(
            VT_URL.format(sha256_hash), headers={"x-apikey": api_key}, timeout=10
        )
    except Exception as exc:
        result["note"] = "VT lookup failed: {}".format(exc)
        return result

    if resp.status_code == 200:
        try:
            attrs = resp.json()["data"]["attributes"]
            stats = attrs["last_analysis_stats"]
        except (ValueError, KeyError, TypeError):
            result["note"] = "VT returned an unexpected response format"
            return result
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        # Count only engines that produced a verdict. Timeouts, failures and
        # "type-unsupported" are not votes and would dilute the ratio.
        voting = malicious + suspicious + stats.get("undetected", 0) + stats.get("harmless", 0)
        classification = attrs.get("popular_threat_classification") or {}
        result.update({
            "checked": True,
            "malicious": malicious,
            "suspicious": suspicious,
            "total_engines": voting,
            "threat_label": classification.get("suggested_threat_label"),
            "last_analysis_date": attrs.get("last_analysis_date"),
            "permalink": VT_GUI_URL.format(sha256_hash),
        })
    elif resp.status_code == 404:
        result["not_found"] = True
        result["note"] = "Hash not found in VirusTotal (never submitted). This is not the same as clean."
    elif resp.status_code in (401, 403):
        result["note"] = "VT rejected the API key (HTTP {})".format(resp.status_code)
    elif resp.status_code == 429:
        result["note"] = "VT rate limit exceeded (free tier: 4/min, 500/day)"
    else:
        result["note"] = "VT API returned HTTP {}".format(resp.status_code)
    return result
