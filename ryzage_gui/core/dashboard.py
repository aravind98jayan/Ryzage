"""Data for the Scan-page dashboard. Pure functions over the history store and
settings, so every number shown can be unit-tested."""

import datetime

from ryzage_gui.core import attack, drives, quarantine, safefs
from ryzage_gui.core.monitor import REALTIME_MODES, SCHEDULED_MODES

BUCKETS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN", "TEST")
BUCKET_LABELS = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low",
                 "CLEAN": "No indicators", "TEST": "Test file"}
VT_DAILY_LIMIT = 500                    # public API free tier
STATS_DAYS = 30


def verdict_bucket(verdict):
    text = str(verdict).upper()
    for prefix, bucket in (("CRITICAL", "CRITICAL"), ("HIGH", "HIGH"), ("MEDIUM", "MEDIUM"), ("LOW", "LOW"),
                           ("NO INDICATORS", "CLEAN"), ("TEST", "TEST")):
        if text.startswith(prefix):
            return bucket
    return "LOW"


# Filter choices for the History page: (label, verdict prefix understood by HistoryStore.list)
FILTER_BUCKET = {None: None, "CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW",
                 "NO INDICATORS": "CLEAN", "TEST": "TEST"}
VERDICT_FILTERS = (("All verdicts", None), ("Critical", "CRITICAL"), ("High", "HIGH"), ("Medium", "MEDIUM"),
                   ("Low", "LOW"), ("No indicators", "NO INDICATORS"), ("Test file", "TEST"))


BUCKET_PREFIX = {b: ("NO INDICATORS" if b == "CLEAN" else b) for b in BUCKETS}   # chart bucket -> History filter prefix


def protection_summary(settings, statuses, last_scan_iso, now):
    """State of the protection plan. `statuses` is MonitorManager.statuses()."""
    locations = settings.locations
    realtime = [l for l in locations if l["mode"] in REALTIME_MODES]
    scheduled = [l for l in locations if l["mode"] in SCHEDULED_MODES]
    watching = sum(1 for s in statuses.values() if s[0] == "watching")
    if not locations:
        state = "none"
    elif not settings.protection_enabled:
        state = "paused"
    elif watching or any(s[0] == "scheduled" for s in statuses.values()):
        state = "partial" if any(s[0] in ("missing", "error", "paused") for s in statuses.values()) else "on"
    else:
        state = "paused"

    next_due = None
    if settings.protection_enabled:
        for loc in scheduled:
            if loc.get("paused"):
                continue
            last = settings.last_runs.get(loc["path"])
            due = now if last is None else last + settings.schedule_interval_seconds
            next_due = due if next_due is None else min(next_due, due)
    return {
        "state": state, "locations": len(locations), "realtime": len(realtime), "scheduled": len(scheduled),
        "watching": watching, "paused": sum(1 for l in locations if l.get("paused")),
        "problems": [p for p, s in statuses.items() if s[0] in ("missing", "error")],
        "last_scan_iso": last_scan_iso, "next_scheduled": next_due, "next_is_due": next_due is not None and next_due <= now,
    }


def build(store, settings, statuses, now=None, check_files=True):
    now = now if now is not None else datetime.datetime.now().timestamp()
    now_dt = datetime.datetime.fromtimestamp(now).astimezone()
    since = now_dt - datetime.timedelta(days=STATS_DAYS)

    recent = store.list(limit=8)
    retention = getattr(settings, "vault_retention_days", quarantine.DEFAULT_RETENTION_DAYS)
    attention, attention_total = [], 0
    for held in store.held_list():              # files real-time protection moved aside; they wait for a decision first
        attention_total += 1
        if len(attention) < 6:
            attention.append({"held": True, "qid": held["id"], "id": store.latest_scan_id(held["sha256"]),
                              "filename": held["filename"], "path": held["original_path"], "sha256": held["sha256"],
                              "verdict": held["verdict"] or "", "score": held["score"],
                              "days_left": quarantine.days_left(held, retention)})
    for row in store.attention_candidates(limit=50, min_score=getattr(settings, "alert_threshold", None)):
        if check_files and not safefs.exists(row["path"]):
            continue          # file was deleted or the drive is gone: nothing to act on
        attention_total += 1
        if len(attention) < 6:
            attention.append(row)

    techniques = [{"id": tid, "name": attack.technique_name(tid), "count": n}
                  for tid, n in store.top_techniques(since=since, limit=6)]
    return {
        "protection": protection_summary(settings, statuses, recent[0]["scanned_at"] if recent else None, now),
        "counts": store.verdict_counts(since=since),
        "counts_days": STATS_DAYS,
        "trend": store.daily_counts(days=7, today=now_dt.date()),
        "attention": attention,
        "attention_total": attention_total,
        "recent": recent,
        "techniques": techniques,
        "yara_available": _yara_available(),
        "vt": {"used": store.vt_today(), "limit": VT_DAILY_LIMIT},
        "quarantine_count": len(store.quarantine_list()),
        "trusted_count": len(store.trusted_list()),
        "quick": quick_actions(settings),
    }


def quick_actions(settings):
    """What the one-click scan buttons can act on right now."""
    downloads = next((f["path"] for f in drives.quick_folders() if f["label"] == "Downloads"), None)
    return {
        "downloads": downloads,
        "removable": [d["path"] for d in drives.removable_drives()],
        "protected": [l["path"] for l in settings.locations if not l.get("paused") and safefs.isdir(l["path"])],
    }


def _yara_available():
    try:
        from analyzers import yara_scan
        return yara_scan.yara is not None
    except Exception:
        return False
