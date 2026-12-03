"""Hold-first protection: when real-time protection finds a file at or above the alert score, move it into the vault
straight away and let the user decide (keep it there, restore and trust it, or delete it).

A static scanner cannot stop a file being opened during the second or two a scan takes; this removes the file from
its folder right after, so it cannot be launched by accident while the user decides. Off by default.
"""

import os

from ryzage_gui.core import quarantine


def skip_reason(store, settings, report, no_hold=()):
    """Why this file must NOT be held, or None when it should be."""
    if not settings.hold_flagged:
        return "hold is switched off"
    risk = report.get("risk_assessment") or {}
    if int(risk.get("score", 0)) < settings.alert_threshold:
        return "below the alert score"
    sha = (report.get("hashes") or {}).get("sha256")
    if not sha:
        return "no file hash"
    if store.is_trusted(sha):
        return "trusted"
    if store.is_restored(sha):
        return "restored by the user, waiting for a decision"
    if sha in no_hold:
        return "just restored by the user"
    if quarantine.is_protected_location(report.get("file", "")):
        return "inside a system or program folder"
    return None


def hold(store, settings, report, no_hold=()):
    """Hold the file if the rules say so. Returns {"status": "held"|"skipped"|"failed", "message", "qid"}; never raises."""
    reason = skip_reason(store, settings, report, no_hold)
    name = os.path.basename(str(report.get("file", "")))
    if reason:
        return {"status": "skipped", "message": reason, "qid": None, "name": name,
                "unusual": reason == "inside a system or program folder"}
    try:
        qid = quarantine.quarantine_file(store, report, held=True)
    except quarantine.QuarantineError as exc:
        return {"status": "failed", "message": str(exc), "qid": None, "name": name}
    except Exception as exc:  # noqa: BLE001 - a background hold must never crash the app
        return {"status": "failed", "message": str(exc), "qid": None, "name": name}
    return {"status": "held", "message": "moved to the vault", "qid": qid, "name": name}
