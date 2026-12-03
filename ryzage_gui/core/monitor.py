"""Protection plan runtime: real-time watchers per location and the schedule."""


from ryzage_gui.core import safefs
from ryzage_gui.core.watcher import FolderWatcher

REALTIME_MODES = ("realtime", "both")
SCHEDULED_MODES = ("scheduled", "both")


class MonitorManager:
    """Keeps one FolderWatcher per real-time location, in sync with the settings."""

    def __init__(self, processor_factory):
        self._factory = processor_factory      # callable(location) -> processor with .handle(path)
        self._watchers = {}                    # path -> FolderWatcher
        self._errors = {}                      # path -> message

    def apply(self, locations, enabled=True):
        wanted = {loc["path"] for loc in locations
                  if loc["mode"] in REALTIME_MODES and not loc.get("paused")} if enabled else set()
        for path in list(self._watchers):
            if path not in wanted or not self._watchers[path].healthy():     # dead watches are rebuilt below
                self._watchers.pop(path).stop(wait=False)
        self._errors = {p: m for p, m in self._errors.items() if p in wanted}
        for loc in locations:
            path = loc["path"]
            if path not in wanted or path in self._watchers:
                continue
            if not safefs.isdir(path):
                self._errors[path] = ("Folder not found or not responding (disconnected network drive?)"
                                      if safefs.is_unresponsive(path) else "Folder not found (drive disconnected?)")
                continue
            watcher = FolderWatcher(path, self._factory(loc), recursive=True)
            try:
                watcher.start()
            except (RuntimeError, OSError) as exc:
                self._errors[path] = str(exc)
                continue
            self._watchers[path] = watcher
            self._errors.pop(path, None)
        return self.statuses(locations, enabled)

    def statuses(self, locations, enabled=True):
        """{path: (state, message)} with state in watching|paused|scheduled|missing|error."""
        result = {}
        for loc in locations:
            path = loc["path"]
            if not enabled:
                result[path] = ("paused", "All protection is paused")
            elif loc.get("paused"):
                result[path] = ("paused", "Paused for this location")
            elif loc["mode"] not in REALTIME_MODES:
                result[path] = ("scheduled", "") if safefs.isdir(path) else ("missing", "Folder not found or not responding")
            elif path in self._watchers:
                result[path] = ("watching", "")
            elif path in self._errors:
                state = "missing" if "not found" in self._errors[path].lower() else "error"
                result[path] = (state, self._errors[path])
            else:
                result[path] = ("paused", "")
        return result

    def stop_all(self):
        for watcher in self._watchers.values():
            watcher.stop(wait=False)
        self._watchers.clear()


def due_locations(locations, last_runs, now, interval_seconds):
    """Scheduled locations whose last scan is older than the interval (or never ran)."""
    due = []
    for loc in locations:
        if loc["mode"] not in SCHEDULED_MODES or loc.get("paused"):
            continue
        last = last_runs.get(loc["path"])
        if last is None or now - last >= interval_seconds:
            due.append(loc)
    return due
