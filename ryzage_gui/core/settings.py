"""User settings, stored as JSON. Invalid or unknown values fall back to defaults."""

import json
import os
from dataclasses import asdict, dataclass, field, fields

from ryzage_gui.core import exclusions as exclusions_mod, paths


MODES = ("realtime", "scheduled", "both")
VIEW_MODES = ("basic", "pro")
THEMES = ("violet_eclipse", "arctic_light")
DEFAULT_THEME = "violet_eclipse"


STREAM_MODES = ("gpu", "balanced", "saver", "off")


# Allowed range for each scan-interval unit. The number box, the unit menu and validate() all use this, so a
# stored interval can never be outside what the controls can show.
SCHEDULE_UNITS = {"minutes": (5, 1440), "hours": (1, 168), "days": (1, 30)}
SCHEDULE_MULTIPLIERS = {"minutes": 60, "hours": 3600, "days": 86400}

# The size limit is stored in MB, but the person may type it in KB, MB or GB. 1 GB = 1024 MB, 1 MB = 1024 KB.
SIZE_UNITS = ("KB", "MB", "GB")
SIZE_MB = {"KB": 1.0 / 1024.0, "MB": 1.0, "GB": 1024.0}
SIZE_RANGES = {"KB": (0, 4194304), "MB": (0, 4096), "GB": (0, 4)}


@dataclass
class Settings:
    theme: str = DEFAULT_THEME        # "violet_eclipse" (dark) | "arctic_light" (light)
    alert_threshold: int = 45          # alert at HIGH or worse
    max_size_mb: float = 100           # skip files larger than this (0 = no limit); MB, may be fractional for KB values
    max_size_unit: str = "MB"          # how the limit is shown in Settings: "KB" | "MB" | "GB"
    use_vt: bool = False
    watch_vt: bool = False
    notifications: bool = True
    recursive: bool = True
    history_limit: int = 2000
    # first-run profile and protection plan
    user_name: str = ""
    onboarded: bool = False
    protection_enabled: bool = True
    schedule_hours: int = 24
    schedule_value: int = 24
    schedule_unit: str = "hours"
    schedule_rev: int = 0
    locations: list = field(default_factory=list)      # [{"path", "mode": realtime|scheduled|both, "paused": bool}]
    last_runs: dict = field(default_factory=dict)      # path -> epoch seconds of last scheduled scan
    splitter_sizes: list = field(default_factory=list)  # old [middle, right] pixel widths (no longer used; middle_width is)
    middle_width: int = 640                             # no longer used: the panels now share the width equally (kept so old settings files still load)
    exclusions: list = field(default_factory=list)      # folders, ".ext" extensions and name patterns never scanned
    verify_signature_trust: bool = True                 # ask Windows whether signatures are trusted (Windows only)
    hold_flagged: bool = False                          # real-time protection moves files at/above the alert score into the vault
    vault_retention_days: int = 5                       # vault files are deleted after this many days (0 = never)
    background_cleanup: bool = False                    # an OS scheduled task cleans the vault when the app is closed (opt-in)
    background_asked: bool = False                      # the user has been shown the consent question (first run or Settings)
    background_registered: str = ""                     # the command that was last registered (re-register if it changes)
    stream_mode: str = "gpu"                            # saved compatibility value for Smooth's refresh-matched renderer
    stream_rev: int = 3                                 # Smooth is the default mode
    last_update_check: float = 0.0                      # epoch seconds of the last time the user pressed Check for updates (0 = never)
    first_run_at: float = 0.0                           # epoch seconds of the first start: the 30-day update reminder counts from here until a check
    update_remind: bool = False                         # remind the user after 30 days without a check (off until the user turns it on)
    update_snooze_until: float = 0.0                    # the reminder was dismissed until this time
    update_available: str = ""                          # newer version found by the last check ("" = none known)
    update_page: str = ""                               # release page of that version
    view_mode: str = "basic"                            # "basic" (plain summary) | "pro" (hashes, signatures, ATT&CK, evidence)
    context_menu: bool = False                          # "Scan with Ryzage" in Explorer's right-click menu (opt-in, off by default)

    def validate(self):
        defaults = Settings()
        if isinstance(self.theme, str):
            self.theme = {
                "teal": "violet_eclipse", "daylight": "arctic_light",
                "dark": "violet_eclipse", "graphite": "violet_eclipse", "indigo": "violet_eclipse",
                "light": "arctic_light", "midnight": "violet_eclipse", "midnight_signal": "violet_eclipse",
                "obsidian_ember": "violet_eclipse", "crimson_noir": "violet_eclipse",
            }.get(self.theme, self.theme)
        if self.theme not in THEMES:
            self.theme = DEFAULT_THEME
        self.alert_threshold = _clamp_int(self.alert_threshold, 1, 100, defaults.alert_threshold)
        self.max_size_mb = _clamp_number(self.max_size_mb, 0, 4096, defaults.max_size_mb)
        if self.max_size_unit not in SIZE_UNITS:
            self.max_size_unit = defaults.max_size_unit
        self.history_limit = _clamp_int(self.history_limit, 50, 100000, defaults.history_limit)
        if not isinstance(self.schedule_rev, int) or isinstance(self.schedule_rev, bool) or self.schedule_rev < 0:
            self.schedule_rev = 0
        if self.schedule_rev < 1:
            self.schedule_value = _clamp_int(self.schedule_hours, 1, 168, defaults.schedule_hours)
            self.schedule_unit = "hours"
        else:
            if self.schedule_unit not in SCHEDULE_UNITS:
                self.schedule_unit = "hours"
            low, high = SCHEDULE_UNITS[self.schedule_unit]
            self.schedule_value = _clamp_int(self.schedule_value, low, high, defaults.schedule_value)
        self.schedule_rev = 1
        self.schedule_hours = max(1, min(168, int(round(self.schedule_interval_seconds / 3600))))
        days = self.vault_retention_days
        self.vault_retention_days = days if (isinstance(days, int) and not isinstance(days, bool) and 0 <= days <= 365) \
            else defaults.vault_retention_days
        if not isinstance(self.background_registered, str):
            self.background_registered = ""
        if self.view_mode not in VIEW_MODES:
            self.view_mode = defaults.view_mode
        for name in ("last_update_check", "first_run_at", "update_snooze_until"):
            value = getattr(self, name)
            setattr(self, name, float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0 else 0.0)
        for name in ("update_available", "update_page"):
            value = getattr(self, name)
            setattr(self, name, value[:300] if isinstance(value, str) else "")
        self.user_name = self.user_name.strip()[:60] if isinstance(self.user_name, str) else ""
        self.locations = clean_locations(self.locations)
        self.exclusions = exclusions_mod.clean_exclusions(self.exclusions)
        self.last_runs = {k: float(v) for k, v in self.last_runs.items()
                          if isinstance(k, str) and isinstance(v, (int, float))} if isinstance(self.last_runs, dict) else {}
        self.middle_width = _clamp_int(self.middle_width, 340, 1600, defaults.middle_width)
        sizes = self.splitter_sizes
        self.splitter_sizes = list(sizes) if (isinstance(sizes, list) and len(sizes) == 2 and all(
            isinstance(x, int) and not isinstance(x, bool) and 150 <= x <= 10000 for x in sizes)) else []
        for name in ("use_vt", "watch_vt", "notifications", "recursive", "onboarded", "protection_enabled",
                     "verify_signature_trust", "hold_flagged", "update_remind", "background_cleanup", "background_asked",
                     "context_menu"):
            if not isinstance(getattr(self, name), bool):
                setattr(self, name, getattr(defaults, name))
        if not isinstance(self.stream_rev, int) or isinstance(self.stream_rev, bool) or self.stream_rev < 0:
            self.stream_rev = 0
        if self.stream_rev < 1:
            self.stream_mode = "gpu"
        elif self.stream_mode == "video":
            self.stream_mode = "gpu"
        if self.stream_mode not in STREAM_MODES:
            self.stream_mode = defaults.stream_mode
        self.stream_rev = 3
        if not self.background_asked:                   # consent only counts once the question was actually shown
            self.background_cleanup = False
        return self

    @property
    def schedule_interval_seconds(self):
        if self.schedule_rev < 1:
            hours = _clamp_int(self.schedule_hours, 1, 168, 24)
            return hours * 3600
        multipliers = SCHEDULE_MULTIPLIERS
        unit = self.schedule_unit if self.schedule_unit in SCHEDULE_UNITS else "hours"
        low, high = SCHEDULE_UNITS[unit]
        return _clamp_int(self.schedule_value, low, high, 24) * multipliers[unit]


def clean_locations(value):
    """Keep well-formed, de-duplicated {"path", "mode"} entries only."""
    cleaned, seen = [], set()
    if not isinstance(value, list):
        return cleaned
    for item in value:
        if not isinstance(item, dict):
            continue
        path, mode = item.get("path"), item.get("mode", "realtime")
        if not isinstance(path, str) or not path.strip():
            continue
        key = os.path.normcase(os.path.abspath(path))
        if key in seen:
            continue
        seen.add(key)
        paused = item.get("paused", False)
        hold_new = item.get("hold_new", False)
        cleaned.append({"path": path, "mode": mode if mode in MODES else "realtime",
                        "paused": paused if isinstance(paused, bool) else False,
                        "hold_new": hold_new if isinstance(hold_new, bool) else False})   # move new runnable files aside while they are scanned
    return cleaned


def _clamp_int(value, low, high, default):
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return max(low, min(high, value))


def _clamp_number(value, low, high, default):
    """Clamp an int or float. Whole numbers stay ints so saved files stay readable."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        return default
    if value in (float("inf"), float("-inf")):
        return default
    value = max(low, min(high, float(value)))
    return int(value) if value.is_integer() else value


def load(path=None):
    path = path or paths.settings_file()
    settings = Settings()
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        known = {f.name for f in fields(Settings)}
        for key, value in raw.items():
            if key in known:
                setattr(settings, key, value)
    except (OSError, ValueError, AttributeError, RecursionError):   # RecursionError: absurdly nested JSON
        pass
    return settings.validate()


def save(settings, path=None):
    path = path or paths.settings_file()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(asdict(settings.validate()), fh, indent=2)
    os.replace(tmp, path)
