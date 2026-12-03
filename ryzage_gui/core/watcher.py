"""Non-blocking folder watcher for the GUI (start/stop on demand)."""

import os
import threading
import time


from ryzage_gui.core import safefs, service  # noqa: E402  (service puts the engine on sys.path)

PathQueue = service.engine.PathQueue


class FolderWatcher:
    """Watches a folder (recursively) and hands new/moved-in files to
    `processor.handle(path)` on a single worker thread."""

    def __init__(self, folder, processor, recursive=True, workers=4):
        self.folder = folder
        self.processor = processor
        self.recursive = recursive
        self.workers = max(1, workers)
        self._observer = None
        self._threads = []
        self._queue = PathQueue()
        self._started_identity = None
        self._stop_flag = None             # one Event per start(), so a restarted watcher cannot revive old workers

    @property
    def running(self):
        return self._observer is not None

    def _identity(self):
        return safefs.identity(self.folder)      # never blocks on a disconnected network share

    def healthy(self):
        """False when the watch has silently died: the observer thread ended, or the folder was deleted and
        recreated / the drive was replugged (the old OS watch handle then reports nothing)."""
        observer = self._observer
        if observer is None or not observer.is_alive():
            return False
        return self._identity() == self._started_identity

    def start(self):
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
        except ImportError:
            raise RuntimeError("The 'watchdog' package is not installed (pip install watchdog)")
        if not os.path.isdir(self.folder):
            raise RuntimeError("Not a valid folder: {}".format(self.folder))
        if self.running:
            return

        work = self._queue = PathQueue()

        class Handler(FileSystemEventHandler):
            # Downloads arrive as a rename of a partial file, so both
            # creation and move destinations are queued.
            def on_created(self, event):
                if not event.is_directory:
                    work.put(event.src_path)

            def on_moved(self, event):
                if not event.is_directory:
                    work.put(event.dest_path)

            def on_modified(self, event):       # a file overwritten in place must be scanned again
                if not event.is_directory:
                    work.put(event.src_path)

        self._stop_flag = stop_flag = threading.Event()
        self._threads = [threading.Thread(target=self._worker, args=(stop_flag, work), name="ryzage-watch-%d" % i, daemon=True)
                         for i in range(self.workers)]
        for thread in self._threads:
            thread.start()
        self._started_identity = self._identity()
        self._observer = Observer()
        self._observer.schedule(Handler(), self.folder, recursive=self.recursive)
        self._observer.start()

    def _worker(self, stop_flag, work):
        while True:
            item = work.get()
            if item is None or stop_flag.is_set():
                return
            try:
                self.processor.handle(item)
            except Exception:  # keep watching; the processor already reports its own errors
                pass
            finally:
                work.done(item)

    STOP_WAIT = 0.4     # maximum join time for the observer and workers

    def stop(self, wait=True):
        """Stop accepting work; optionally wait for the OS observer and workers to exit."""
        if self._stop_flag is not None:
            self._stop_flag.set()
        observer, self._observer = self._observer, None
        threads, self._threads = self._threads, []
        work = self._queue
        work.clear()
        work.stop(len(threads))
        if observer is not None:
            try:
                observer.stop()
            except (OSError, RuntimeError):
                pass

        if wait:
            if observer is not None:
                try:
                    observer.join(timeout=self.STOP_WAIT)
                except (OSError, RuntimeError):
                    pass
            deadline = time.monotonic() + self.STOP_WAIT
            for thread in threads:
                thread.join(timeout=max(deadline - time.monotonic(), 0.0))
