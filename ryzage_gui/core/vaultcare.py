"""Housekeeping for the quarantine vault: retire files past their time limit and keep the sidebar banners up to date.

One function, `run`, used both by the running app (every minute) and by the headless clean-up that the operating
system's scheduler starts when the app is closed, so the vault is cleaned on time even if the app is never opened.
"""

from ryzage_gui.core import messages, quarantine


def reminder_text(count):
    if count == 1:
        return "1 quarantined file will be deleted within {} days. Restore it from the Quarantine page if you still need it.".format(
            quarantine.REMINDER_DAYS)
    return "{} quarantined files will be deleted within {} days. Restore any you still need from the Quarantine page.".format(
        count, quarantine.REMINDER_DAYS)


def retired_text(binned, deleted, retention_days, windows):
    bin_name = messages.bin_name(windows)
    parts = []
    if binned:
        n = len(binned)
        parts.append("{} quarantined file{} moved to the {} after {} day{}. Empty the {} to delete {} for good.".format(
            n, " was" if n == 1 else "s were", bin_name, retention_days, "" if retention_days == 1 else "s", bin_name,
            "it" if n == 1 else "them"))
    if deleted:
        n = len(deleted)
        parts.append("{} quarantined file{} deleted after {} day{} (the {} was not available).".format(
            n, " was" if n == 1 else "s were", retention_days, "" if retention_days == 1 else "s", bin_name))
    return " ".join(parts)


def run(store, retention_days, now=None, send=None, windows=None):
    """Retire expired vault files, then refresh the banners. Returns {"binned", "deleted", "reminded"}."""
    import os
    windows = (os.name == "nt") if windows is None else windows
    result = quarantine.retire_expired(store, retention_days, now, send)
    if result["binned"] or result["deleted"]:
        store.set_notice("expired", retired_text(result["binned"], result["deleted"], retention_days, windows))
    soon = quarantine.expiring_soon(store, retention_days, now=now)
    if soon:
        store.set_notice("reminder", reminder_text(len(soon)), sig=",".join(str(r["id"]) for r in sorted(soon, key=lambda r: r["id"])))
    else:
        store.clear_notices("reminder")
    result["reminded"] = len(soon)
    return result
