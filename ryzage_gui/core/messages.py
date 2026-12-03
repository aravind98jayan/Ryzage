"""The wording of the confirmation and follow-up pop-ups for Trust, Quarantine and Delete, and the Basic / Pro
explanation. Plain functions with no Qt, so the exact text is unit-tested and shared by every place that asks."""


def bin_name(windows):
    return "Recycle Bin" if windows else "Trash"


def _days(n):
    return "{} day{}".format(n, "" if n == 1 else "s")


# ---- Delete (to the Recycle Bin / Trash) ------------------------------------------------------------------------
def delete_confirm(name):
    return {"title": "Delete this file?", "text": "Are you sure you want to delete '{}'?".format(name),
            "detail": "", "yes": "Yes, delete it"}


def delete_done(name, windows):
    b = bin_name(windows)
    return {"title": "File deleted",
            "text": "'{}' is now in the {}. Empty the {} to remove it for good.".format(name, b, b)}


# ---- Quarantine --------------------------------------------------------------------------------------------------
def quarantine_confirm(name):
    return {"title": "Quarantine this file?", "text": "Are you sure? '{}' will be moved to the quarantine vault!".format(name),
            "detail": "", "yes": "Quarantine"}


def quarantine_done(name, retention_days):
    tail = ("or it will be deleted after {}.".format(_days(retention_days)) if retention_days
            else "whenever you need it.")
    return {"title": "Moved to quarantine",
            "text": "'{}' was moved out of its folder and made read-only. Restore it from the Quarantine page, {}".format(name, tail)}


# ---- Trust -------------------------------------------------------------------------------------------------------
def trust_confirm(name, extra=""):
    detail = "Only trust it if you're sure it's safe!" + ((" " + extra) if extra else "")
    return {"title": "Trust this file?", "text": "Do you want to trust this file, '{}'?".format(name),
            "detail": detail, "yes": "Yes, trust it"}


def trust_done(name):
    return {"title": "File trusted",
            "text": "'{}' is now trusted. It no longer appears under Needs attention or raises alerts. "
                    "If the file is changed, it is checked again.".format(name)}


# ---- Basic / Pro -------------------------------------------------------------------------------------------------
_BASIC_INFO = (
    "Basic shows a plain-language summary of each file and the actions you can take: Trust, Quarantine, Delete and "
    "Open folder.\n\n"
    "For every file you see the verdict and the risk score, one sentence on how likely it is to be harmful, the main "
    "reasons it was flagged in everyday words, and a suggested next step.\n\n"
    "Technical detail is kept out of the way: no file hashes, signature information, score breakdown, ATT&CK "
    "techniques or raw data. Nothing is switched off. Scanning, real-time protection and alerts work exactly the same "
    "in both views.\n\n"
    "Choose Basic when you only want to know whether a file is a problem and what to do with it. Switch to Pro when "
    "you want the full evidence.")

_PRO_INFO = (
    "Pro adds the technical detail: file hashes, signature information, the full score breakdown and evidence, the "
    "Explain and ATT&CK tabs, and report exports.\n\n"
    "Score breakdown: points per category (packing, capabilities, network, provenance, VirusTotal) with the evidence "
    "behind each point. Signature and known-good details appear under the file name.\n\n"
    "Extra tabs: Explain (what each signal means, innocent causes and how to verify it), ATT&CK (techniques, with a "
    "Navigator layer export), File & hashes (MD5, SHA-1, SHA-256), PE structure with a per-section entropy chart, "
    "Strings & IOCs, YARA matches and the raw JSON report.\n\n"
    "Export buttons: JSON, HTML report and Copy SHA-256. Dashboard rows also get a Copy hash button.\n\n"
    "Choose Pro to investigate why a file was flagged, or to check a result yourself.")


def view_info(mode):
    """Title and text for the (i) button; describes the mode that is switched on right now."""
    if mode == "pro":
        return {"title": "Pro view", "text": _PRO_INFO}
    return {"title": "Basic view", "text": _BASIC_INFO}


# ---- Background clean-up task (asked once on first run, always changeable in Settings) ---------------------------
def cleanup_consent(windows):
    where = "Windows Task Scheduler" if windows else "a systemd user timer"
    return {"title": "Clean the quarantine vault when Ryzage is closed?",
            "text": "Ryzage can create one small daily task ({}) that moves expired quarantine files to the {} "
                    "even when the app is closed. It needs no administrator rights and does nothing else. "
                    "Allow it?".format(where, bin_name(windows)),
            "yes": "Yes, allow it", "no": "No, don't create it",
            "later": "You can change this any time in Settings."}
