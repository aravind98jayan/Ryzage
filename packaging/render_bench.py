"""Rendering benchmark: how much processor does the window use with each background animation?

Run it with packaging\\render_bench.bat (it needs the build environment that build_windows.bat made). It opens a window
that looks like the app's (sidebar and cards on the real background), tries every animation mode for about 8 seconds
each, and writes bench-results.txt next to the application folder. Nothing is scanned and nothing leaves the computer.

What the numbers mean: "CPU" is the share of one processor core this program used. A calm window should be well under
20%. "window thread" is the part used by the thread that draws the window; "other" is everything else (graphics driver
threads, timers). "stream fps" is how many background frames were drawn per second."""

import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from PySide6.QtCore import QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication, QFrame, QHBoxLayout, QLabel, QMainWindow, QVBoxLayout  # noqa: E402

from ryzage_gui.ui import theme  # noqa: E402
from ryzage_gui.ui.streambg import StreamRoot  # noqa: E402

SETTLE_S = 2.0
MEASURE_S = 6.0
STEPS = (("gpu", "Smooth (display refresh, stable renderer)"), ("balanced", "Balanced (60 fps cap, CPU)"),
         ("saver", "Battery saver (30 fps, CPU)"), ("off", "No animation (baseline)"))


def build_window():
    win = QMainWindow()
    win.setWindowTitle("Ryzage render benchmark")
    win.resize(1380, 860)
    root = StreamRoot()
    row = QHBoxLayout(root)
    row.setContentsMargins(0, 0, 0, 0)
    side = QFrame()
    side.setObjectName("card")
    side.setFixedWidth(210)
    row.addWidget(side)
    column = QVBoxLayout()
    column.setContentsMargins(14, 16, 14, 16)
    status = QLabel("Starting ...")
    status.setObjectName("h1")
    column.addWidget(status)
    for i in range(6):
        card = QFrame()
        card.setObjectName("card")
        inner = QVBoxLayout(card)
        inner.addWidget(QLabel("Card {}: static text to be drawn over the background".format(i + 1)))
        column.addWidget(card)
    column.addStretch(1)
    row.addLayout(column, 1)
    win.setCentralWidget(root)
    return win, root, status


class Process:
    def __init__(self):
        try:
            import psutil
            self.ps = psutil.Process()
        except Exception:  # noqa: BLE001
            self.ps = None
        self.main_id = None
        try:
            import threading
            self.main_id = threading.main_thread().native_id
        except Exception:  # noqa: BLE001
            pass

    def snapshot(self):
        threads = {}
        if self.ps is not None:
            try:
                threads = {t.id: t.user_time + t.system_time for t in self.ps.threads()}
            except Exception:  # noqa: BLE001
                threads = {}
        return time.monotonic(), time.process_time(), threads

    def delta(self, a, b):
        wall = max(b[0] - a[0], 1e-6)
        total = (b[1] - a[1]) / wall * 100
        main = other = None
        if a[2] and b[2]:
            main = max(0.0, b[2].get(self.main_id, 0) - a[2].get(self.main_id, 0)) / wall * 100
            other = sum(max(0.0, v - a[2].get(k, 0)) for k, v in b[2].items() if k != self.main_id) / wall * 100
        return total, main, other


def main():
    app = QApplication(sys.argv)
    theme.set_theme("teal")
    app.setStyleSheet(theme.stylesheet())
    win, stream, status = build_window()
    win.show()
    win.raise_()
    win.activateWindow()
    proc = Process()
    results = []
    state = {"i": -1, "start": None}

    def next_step():
        state["i"] += 1
        if state["i"] >= len(STEPS):
            finish()
            return
        mode, label = STEPS[state["i"]]
        status.setText("Testing: " + label)
        stream.set_mode(mode)
        QTimer.singleShot(int(SETTLE_S * 1000), begin_measure)

    def begin_measure():
        stream.probe()                                   # reset the stream counters
        state["start"] = proc.snapshot()
        QTimer.singleShot(int(MEASURE_S * 1000), end_measure)

    def end_measure():
        mode, label = STEPS[state["i"]]
        total, main, other = proc.delta(state["start"], proc.snapshot())
        info = stream.probe() or {}
        note = ""
        target_fps, actual_fps = info.get("target"), info.get("fps")
        if mode != "off" and target_fps and actual_fps < target_fps * 0.8:
            note = "MEASUREMENT UNRELIABLE: {} of {} fps; keep the benchmark window active".format(
                round(actual_fps), round(target_fps))
        results.append((label, total, main, other, info.get("fps"), info.get("cost_pct"), note))
        next_step()

    def finish():
        lines = ["Ryzage render benchmark", time.strftime("%Y-%m-%d %H:%M:%S"),
                 "screen: {} Hz".format(round(win.screen().refreshRate(), 1)), "",
                 "{:<34}{:>8}{:>15}{:>10}{:>12}  {}".format("mode", "CPU %", "window thread", "other", "stream fps", "")]
        for label, total, main, other, fps, cost, note in results:
            lines.append("{:<34}{:>8.0f}{:>15}{:>10}{:>12}  {}".format(
                label, total, "-" if main is None else "{:.0f}".format(main), "-" if other is None else "{:.0f}".format(other),
                "-" if fps is None else fps, note))
        text = "\n".join(lines)
        print(text)
        out = os.path.join(ROOT, "bench-results.txt")
        try:
            with open(out, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
        except OSError:
            out = "(could not write the file)"
        status.setText("Done. Results saved to " + out)
        QTimer.singleShot(4000, app.quit)

    QTimer.singleShot(1500, next_step)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
