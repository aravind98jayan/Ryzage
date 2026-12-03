"""MITRE ATT&CK helpers for the dashboard (names come from the engine's mapping module)."""

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from analyzers.attack_map import TECHNIQUES as _ENGINE_TECHNIQUES, technique_info  # noqa: E402

TECHNIQUES = {tid: name for tid, (name, _tactics) in _ENGINE_TECHNIQUES.items()}


def technique_name(technique_id):
    return technique_info(technique_id)[0]


def technique_tactics(technique_id):
    return technique_info(technique_id)[1]


def extract_techniques(report):
    """Unique ATT&CK ids of a report: the engine's derived list when present, else the YARA ids
    (reports saved by older versions, and test fixtures, only have the latter)."""
    ids = []
    derived = report.get("attack")
    if isinstance(derived, list) and derived:
        for item in derived:
            tid = item.get("id") if isinstance(item, dict) else None
            if isinstance(tid, str) and tid and tid not in ids:
                ids.append(tid)
        return ids
    for match in (report.get("yara_analysis") or {}).get("matches", []) or []:
        tid = match.get("attack")
        if isinstance(tid, str) and tid and tid not in ids:
            ids.append(tid)
    return ids
