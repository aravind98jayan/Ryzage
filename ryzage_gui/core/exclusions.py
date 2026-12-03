"""Scan exclusions: folders, file extensions and name patterns the user never wants scanned.

An entry is one string and its kind is worked out from its shape:

    C:\\Games\\Steam, /home/me/VMs, ~/Projects   folder (the folder and everything below it)
    .iso, .vmdk                                  extension
    *.tmp, backup_*, node_modules                name pattern (fnmatch, case-insensitive, against the file name)

Ryzage's own data folder (the quarantine vault and history database) is always excluded, whatever the
user lists, so a watched home folder can never re-scan or re-flag quarantined files.
Files the user picks one by one are always scanned; exclusions apply to folder expansion and monitoring.
"""

import fnmatch
import os

from ryzage_gui.core import paths

MAX_ENTRIES = 200
MAX_LENGTH = 500
FOLDER, EXTENSION, PATTERN = "folder", "extension", "pattern"
KIND_LABELS = {FOLDER: "Folder", EXTENSION: "Extension", PATTERN: "Pattern"}


def classify(entry):
    text = entry.strip()
    if text.startswith("~") or os.path.isabs(text) or "/" in text or "\\" in text:
        return FOLDER
    if text.startswith(".") and not any(c in text for c in "*?[") and len(text) > 1:
        return EXTENSION
    return PATTERN


def _norm_dir(text):
    return os.path.normcase(os.path.abspath(os.path.expanduser(text)))


def clean_exclusions(value):
    """Keep well-formed, de-duplicated entries (case-insensitive), at most MAX_ENTRIES."""
    cleaned, seen = [], set()
    if not isinstance(value, list):
        return cleaned
    for item in value:
        if not isinstance(item, str):
            continue
        text = item.strip()
        if not text or len(text) > MAX_LENGTH or "\x00" in text:
            continue
        key = _norm_dir(text) if classify(text) == FOLDER else text.lower()
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(text)
        if len(cleaned) >= MAX_ENTRIES:
            break
    return cleaned


def describe(entry):
    kind = classify(entry)
    return KIND_LABELS[kind], entry


class ExclusionMatcher:
    def __init__(self, entries=(), builtin_dirs=None):
        self._folders, self._extensions, self._patterns = [], set(), []
        if builtin_dirs is None:
            builtin_dirs = [paths.data_dir()]
        for folder in builtin_dirs:
            self._folders.append(_norm_dir(folder))
        for entry in clean_exclusions(list(entries or [])):
            kind = classify(entry)
            if kind == FOLDER:
                self._folders.append(_norm_dir(entry))
            elif kind == EXTENSION:
                self._extensions.add(entry.lower())
            else:
                self._patterns.append(entry.lower())

    def is_excluded(self, path):
        full = os.path.normcase(os.path.abspath(path))
        for folder in self._folders:
            if full == folder or full.startswith(folder.rstrip(os.sep) + os.sep):
                return True
        lowered = full.lower()
        if os.path.splitext(lowered)[1] in self._extensions:
            return True
        # also match each parent folder name, so "node_modules" excludes everything beneath it
        parts = lowered.split(os.sep)
        return any(fnmatch.fnmatchcase(part, pat) for pat in self._patterns for part in parts[-12:] if part)

    __call__ = is_excluded
