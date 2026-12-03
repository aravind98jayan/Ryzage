"""
YARA Rule Scanner

Runs the ruleset in rules/suspicious.yar against a file and returns matches
with their metadata (severity, family, MITRE ATT&CK id).

* yara-python is optional: if it is missing the scan reports an error instead
  of crashing the whole tool.
* Compiled rules are cached (keyed on path + mtime), so watch mode does not
  recompile the ruleset for every file.
"""

import os
import threading

try:
    import yara
except ImportError:  # optional dependency
    yara = None

RULES_PATH = os.path.abspath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rules", "suspicious.yar")
)
MATCH_TIMEOUT_SECONDS = 60

_RULES_CACHE = {}
_RULES_LOCK = threading.Lock()


def load_rules(rules_path=RULES_PATH):
    if yara is None:
        raise RuntimeError("yara-python is not installed (pip install yara-python)")
    path = os.path.abspath(rules_path)
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        raise RuntimeError("Rules file not found: {}".format(path))

    key = (path, mtime)
    with _RULES_LOCK:
        if key not in _RULES_CACHE:
            try:
                _RULES_CACHE.clear()
                _RULES_CACHE[key] = yara.compile(filepath=path)
            except yara.SyntaxError as exc:
                raise RuntimeError("YARA rule syntax error: {}".format(exc))
            except Exception as exc:
                raise RuntimeError("Could not load YARA rules: {}".format(exc))
        return _RULES_CACHE[key]


def _windows_short_path(path):
    """Return an ASCII 8.3 path when Windows provides one, otherwise None."""
    if os.name != "nt":
        return None
    try:
        import ctypes

        get_short_path = ctypes.windll.kernel32.GetShortPathNameW
        get_short_path.argtypes = (ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint)
        get_short_path.restype = ctypes.c_uint
        buffer = ctypes.create_unicode_buffer(32768)
        length = get_short_path(path, buffer, len(buffer))
        if length and length < len(buffer) and buffer.value.isascii():
            return buffer.value
    except (AttributeError, OSError, TypeError, ValueError):
        pass
    return None


def scan_file(filepath, rules_path=RULES_PATH):
    result = {"matches": [], "error": None}

    if not os.path.exists(filepath):
        result["error"] = "File not found"
        return result

    try:
        rules = load_rules(rules_path)
        path = os.fsdecode(os.fspath(filepath))
        if os.name == "nt" and not path.isascii():
            # yara-python's Windows file-path scan can fail on Unicode paths.
            # Prefer the short ASCII alias to retain YARA's file-backed scan;
            # if 8.3 names are unavailable, Python opens the path with the
            # Unicode Windows API and YARA scans the resulting bytes.
            short_path = _windows_short_path(path)
            if short_path:
                matches = rules.match(short_path, timeout=MATCH_TIMEOUT_SECONDS)
            else:
                with open(path, "rb") as source:
                    matches = rules.match(data=source.read(), timeout=MATCH_TIMEOUT_SECONDS)
        else:
            matches = rules.match(path, timeout=MATCH_TIMEOUT_SECONDS)

        for match in matches:
            meta = match.meta or {}
            identifiers = sorted({s.identifier for s in getattr(match, "strings", [])})
            result["matches"].append({
                "rule": match.rule,
                "severity": str(meta.get("severity", "unknown")).lower(),
                "family": meta.get("family"),
                "attack": meta.get("attack"),
                "description": meta.get("description", ""),
                "matched_strings": identifiers,
            })
    except Exception as exc:
        result["error"] = str(exc)
    return result
