"""Scan-page "command center": KPI strip with a protection hero tile, quick
actions, the needs-attention incident queue, then charts and activity."""

import datetime

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtCore import QRectF
from PySide6.QtGui import QBrush, QColor, QPainter, QPen
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QProgressBar, QPushButton, QVBoxLayout, QWidget

from ryzage_gui.core import viewmodel
from ryzage_gui.core.dashboard import BUCKET_LABELS, BUCKET_PREFIX, BUCKETS, VT_DAILY_LIMIT
from ryzage_gui.core.exporters import verdict_color
from ryzage_gui.ui import theme
from ryzage_gui.ui.widgets import DonutChart, FlowLayout, TileRow, TrendBars, VerdictBadge


def _clear(layout):
    while layout.count():
        item = layout.takeAt(0)
        if item.widget() is not None:
            item.widget().deleteLater()
        elif item.layout() is not None:
            _clear(item.layout())


def _breakable(text):
    """Lets a long path wrap at its folder separators (a path has no spaces, so it otherwise forces the panel wider)."""
    return text.replace("\\", "\\\u200b").replace("/", "/\u200b")


def _esc(text):
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class ClickLabel(QLabel):
    """A label that behaves like a row button."""

    clicked = Signal()

    def __init__(self, text="", tooltip="", parent=None):
        super().__init__(text, parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setTextFormat(Qt.TextFormat.RichText)
        self.setContentsMargins(5, 2, 5, 2)
        self._hover = False
        if tooltip:
            self.setToolTip(tooltip)

    def enterEvent(self, event):  # noqa: N802 - Qt name
        self._hover = True
        self.update()
        super().enterEvent(event)

    def leaveEvent(self, event):  # noqa: N802 - Qt name
        self._hover = False
        self.update()
        super().leaveEvent(event)

    def paintEvent(self, event):  # noqa: N802 - Qt name
        if self._hover:                                    # painted here rather than with a style sheet: it showed too faintly
            accent = QColor(theme.colors()["accent"])
            p = QPainter(self)
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            fill = QColor(accent)
            fill.setAlpha(80)
            edge = QColor(accent)
            edge.setAlpha(170)
            p.setPen(QPen(edge, 1))
            p.setBrush(QBrush(fill))
            p.drawRoundedRect(QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5), 6, 6)
            p.end()
        super().paintEvent(event)

    def mousePressEvent(self, event):
        self.clicked.emit()


class Card(QFrame):
    clicked = Signal()

    def __init__(self, title, parent=None, clickable=False, tooltip=""):
        super().__init__(parent)
        self.setObjectName("card")
        self._clickable = clickable
        if clickable:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            if tooltip:
                self.setToolTip(tooltip)
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(12, 9, 12, 10)
        self.body.setSpacing(6)
        self.header = QHBoxLayout()
        self.header.setContentsMargins(0, 0, 0, 0)
        self.header.setSpacing(8)
        heading = QLabel(title)
        heading.setObjectName("h2")
        self.header.addWidget(heading)
        self.header.addStretch(1)
        self.body.addLayout(self.header)

    def add_header_widget(self, widget):
        """A small control at the right of the card title (for example Clear all)."""
        self.header.addWidget(widget)

    def mousePressEvent(self, event):
        if self._clickable:
            self.clicked.emit()
        else:
            super().mousePressEvent(event)

    def reset(self):
        """Remove everything except the title."""
        while self.body.count() > 1:
            item = self.body.takeAt(1)
            if item.widget() is not None:
                item.widget().deleteLater()
            elif item.layout() is not None:
                _clear(item.layout())


class Kpi(QFrame):
    """One tile of the KPI strip. Clickable when it has somewhere to go."""

    clicked = Signal()

    def __init__(self, title, clickable=False, parent=None):
        super().__init__(parent)
        self.setObjectName("kpi")
        if clickable:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(1)
        self._title = QLabel(title)
        self._title.setObjectName("muted")
        self._value = QLabel("-")
        self._value.setObjectName("statValue")
        self._sub = QLabel("")
        self._sub.setObjectName("muted")
        self._sub.setWordWrap(True)
        for widget in (self._title, self._value, self._sub):
            layout.addWidget(widget)

    def set(self, value, sub="", color=None):
        self._value.setText(str(value))
        self._value.setStyleSheet("color:{};".format(color) if color else "")
        self._sub.setText(sub)

    def mousePressEvent(self, event):
        self.clicked.emit()


def _muted(text, wrap=True):
    label = QLabel(text)
    label.setObjectName("muted")
    label.setWordWrap(wrap)
    return label


class DashboardPanel(QObject):
    """Owns the dashboard widgets. ScanPage places `top`, `queue` and `rest` in its layout."""

    details_requested = Signal(int)            # scan id
    open_folder_requested = Signal(str)
    copy_hash_requested = Signal(str)
    trust_requested = Signal(str, str)         # sha256, filename
    quarantine_requested = Signal(int)         # scan id
    delete_requested = Signal(int)             # scan id: move the file to the Recycle Bin
    held_requested = Signal(str, int)          # "keep" | "trust" | "delete", vault id of a file held by real-time protection
    scan_requested = Signal(list, bool)        # paths, incremental
    scan_folder_requested = Signal()
    manage_protection = Signal()
    open_vault = Signal()
    attention_focus = Signal()                 # show the Needs attention queue
    history_requested = Signal(object, object)  # verdict prefix or None, datetime.date or None
    technique_requested = Signal(str)          # ATT&CK id
    trusted_requested = Signal()
    vt_requested = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._signature = None
        self.view_mode = "basic"                  # "basic" hides analyst details such as hashes (Settings > View)
        self.top, self.queue_widget, self.rest = QWidget(), QWidget(), QWidget()

        # ---- KPI strip + quick actions (the "command center" header)
        top = QVBoxLayout(self.top)
        top.setContentsMargins(0, 0, 0, 0)
        top.setSpacing(8)
        strip = TileRow(spacing=8, min_tile=124, max_cols=4)     # 4 across, then 2 x 2, then stacked: never cut off
        self.kpi_protection = Kpi("Protection", clickable=True)
        self.kpi_attention = Kpi("Needs attention", clickable=True)
        self.kpi_scans = Kpi("Scans (30 days)", clickable=True)
        self.kpi_attention.setToolTip("Jump to the files that need your attention")
        self.kpi_scans.setToolTip("Open the scan history")
        self.kpi_attention.clicked.connect(self.attention_focus)
        self.kpi_scans.clicked.connect(lambda: self.history_requested.emit(None, None))
        self.kpi_vault = Kpi("In quarantine", clickable=True)
        self.kpi_protection.clicked.connect(self.manage_protection)
        self.kpi_vault.clicked.connect(self.open_vault)
        for kpi in (self.kpi_protection, self.kpi_attention, self.kpi_scans, self.kpi_vault):
            strip.addWidget(kpi)
        top.addLayout(strip)
        self.actions = FlowLayout(spacing=8)
        top.addLayout(self.actions)

        # ---- incident queue
        queue_layout = QVBoxLayout(self.queue_widget)
        queue_layout.setContentsMargins(0, 0, 0, 0)
        self.attention = Card("Needs attention")
        queue_layout.addWidget(self.attention)

        # ---- charts and activity
        grid = TileRow(self.rest, spacing=10, min_tile=280, max_cols=2)    # two columns when wide, one when narrow
        self.verdicts, self.trend = Card("Verdicts (last 30 days)"), Card("Scans per day (last 7 days)")
        self.recent, self.techniques = Card("Recent activity"), Card("Top ATT&CK techniques (30 days)")
        self.trusted = Card("Trusted files", clickable=True, tooltip="Open your trusted files")
        self.vt = Card("VirusTotal lookups today", clickable=True, tooltip="Manage your VirusTotal key in Settings")
        self.trusted.clicked.connect(self.trusted_requested)
        self.vt.clicked.connect(self.vt_requested)
        for card in (self.verdicts, self.trend, self.recent, self.techniques, self.trusted, self.vt):
            grid.addWidget(card)

        self.donut = DonutChart()
        self.legend = QVBoxLayout()
        self.legend.setSpacing(2)
        self.bars = TrendBars()
        self.bars.day_clicked.connect(lambda day: self.history_requested.emit(None, day))
        self.bars.setToolTip("Click a day to see that day's scans")
        row = QHBoxLayout()
        row.addWidget(self.donut)
        row.addLayout(self.legend, 1)
        self.verdicts.body.addLayout(row)
        self.trend.body.addWidget(self.bars, 1)

    # ------------------------------------------------------------------
    def refresh(self, data, now=None):
        now = now if now is not None else datetime.datetime.now().timestamp()
        signature = (repr(data), int(now // 60), theme.current_name(), self.view_mode)     # unchanged data: skip the rebuild
        if signature == self._signature:
            return False
        self._signature = signature
        self._kpis(data, now)
        self._quick(data["quick"])
        self.donut.set_counts(data["counts"])
        self._legend(data["counts"])
        self.bars.set_data(data["trend"])
        self._attention(data["attention"], data["attention_total"])
        self._recent(data["recent"])
        self._techniques(data["techniques"], data["yara_available"])
        self._small_cards(data)
        return True

    def cards(self):
        """The widgets that animate in when the Scan page is shown."""
        return [self.kpi_protection, self.kpi_attention, self.kpi_scans, self.kpi_vault, self.attention,
                self.verdicts, self.trend, self.recent, self.techniques, self.trusted, self.vt]

    def _legend(self, counts):
        _clear(self.legend)
        for bucket in BUCKETS:
            label = ClickLabel("<span style='color:{}'>&#9679;</span> {} <b>{}</b>".format(
                DonutChart.COLORS[bucket], BUCKET_LABELS[bucket], counts.get(bucket, 0)),
                "Show these scans in History")
            label.clicked.connect(lambda prefix=BUCKET_PREFIX[bucket]: self.history_requested.emit(prefix, None))
            self.legend.addWidget(label)
        self.legend.addStretch(1)

    def _kpis(self, data, now):
        p = data["protection"]
        text, color = {"on": ("ON", "#22c55e"), "partial": ("PARTLY ON", "#eab308"), "paused": ("PAUSED", "#eab308"),
                       "none": ("NOT SET UP", "#94a3b8")}[p["state"]]
        color = theme.ink(color)
        if p["locations"]:
            active = 0 if p["state"] == "paused" else max(p["locations"] - p["paused"] - len(p["problems"]), 0)
            sub = "{} of {} location(s) active".format(active, p["locations"])
            if p["next_scheduled"] is not None:
                sub += " - next scan {}".format(viewmodel.relative_future(p["next_scheduled"], now))
            if p["problems"]:
                sub += " - not found: {}".format(", ".join(p["problems"][:2]))
        else:
            sub = "Add folders or drives under Watch folders"
        self.kpi_protection.set(text, sub, color)
        total = data["attention_total"]
        self.kpi_attention.set("{}{}".format(total, "+" if total >= 50 else ""),
                               "high-risk files to review" if total else "nothing to review",
                               theme.ink("#ef4444" if total else "#22c55e"))
        scans = sum(data["counts"].values())
        last = viewmodel.relative_time(p["last_scan_iso"]) if p["last_scan_iso"] else "never"
        self.kpi_scans.set(scans, "last scan: {}".format(last))
        self.kpi_vault.set(data["quarantine_count"], "file(s) in the vault")

    def _quick(self, quick):
        _clear(self.actions)
        downloads = QPushButton("Scan Downloads")
        downloads.setEnabled(bool(quick["downloads"]))
        downloads.clicked.connect(lambda: self.scan_requested.emit([quick["downloads"]], False))
        usb = QPushButton("Scan USB drive" + ("s ({})".format(len(quick["removable"])) if len(quick["removable"]) > 1 else ""))
        usb.setEnabled(bool(quick["removable"]))
        usb.setToolTip("" if quick["removable"] else "No removable drive is connected")
        usb.clicked.connect(lambda: self.scan_requested.emit(list(quick["removable"]), False))
        full = QPushButton("Scan protected locations")
        full.setEnabled(bool(quick["protected"]))
        full.setToolTip("Unchanged files are skipped")
        full.clicked.connect(lambda: self.scan_requested.emit(list(quick["protected"]), True))
        folder = QPushButton("Scan a folder...")
        folder.clicked.connect(self.scan_folder_requested)
        for button in (downloads, usb, full, folder):
            self.actions.addWidget(button)
        self.actions.addStretch(1)

    def _attention(self, rows, total):
        card = self.attention
        card.reset()
        if not rows:
            card.body.addWidget(_muted("Files at or above your alert score that are not trusted or quarantined "
                                       "will appear here."))
            return
        muted = theme.colors()["muted"]
        for row in rows:
            if row.get("held"):
                self._held_row(card, row, muted)
                continue
            frame = QFrame()
            frame.setObjectName("row")
            outer = QVBoxLayout(frame)
            outer.setContentsMargins(0, 6, 0, 6)
            outer.setSpacing(6)
            line = QHBoxLayout()
            outer.addLayout(line)
            badge = VerdictBadge(frame, compact=True)
            badge.set_verdict(row["verdict"])
            name = QLabel("<b>{}</b><br><span style='color:{}'>{}</span>".format(_esc(viewmodel.display_text(row["filename"])), muted, _esc(_breakable(viewmodel.display_text(row["path"])))))
            name.setTextFormat(Qt.TextFormat.RichText)
            name.setWordWrap(True)
            name.setMinimumWidth(60)
            name.setToolTip(row["path"])
            score = QLabel("{}".format(row["score"]))
            score.setStyleSheet("font-weight:700;color:{};".format(theme.ink(verdict_color(row["verdict"]))))
            line.addWidget(badge)
            line.addWidget(name, 1)
            line.addWidget(score)
            buttons_row = FlowLayout(spacing=8, justify=True)
            outer.addLayout(buttons_row)
            for text, handler in (
                ("Details", lambda _=False, i=row["id"]: self.details_requested.emit(i)),
                ("Open folder", lambda _=False, p=row["path"]: self.open_folder_requested.emit(p)),
                ("Copy hash", lambda _=False, h=row["sha256"] or "": self.copy_hash_requested.emit(h)),
                ("Trust", lambda _=False, h=row["sha256"] or "", n=row["filename"]: self.trust_requested.emit(h, n)),
                ("Quarantine", lambda _=False, i=row["id"]: self.quarantine_requested.emit(i)),
                ("Delete", lambda _=False, i=row["id"]: self.delete_requested.emit(i)),
            ):
                if text == "Copy hash" and self.view_mode == "basic":
                    continue                      # hashes are for analysts; the simple view keeps to decisions
                button = QPushButton(text)
                if text in ("Quarantine", "Delete"):
                    button.setObjectName("danger")
                if text in ("Trust", "Copy hash") and not row["sha256"]:
                    button.setEnabled(False)
                button.clicked.connect(handler)
                buttons_row.addWidget(button)
            card.body.addWidget(frame)
        if total > len(rows):
            card.body.addWidget(_muted("Showing {} of {}{} files. Handle these to see the rest.".format(
                len(rows), total, "+" if total >= 50 else "")))

    def _held_row(self, card, row, muted):
        """A file real-time protection already moved into the vault: the user still has to decide what happens to it."""
        frame = QFrame()
        frame.setObjectName("row")
        outer = QVBoxLayout(frame)
        outer.setContentsMargins(0, 6, 0, 6)
        outer.setSpacing(6)
        line = QHBoxLayout()
        outer.addLayout(line)
        badge = VerdictBadge(frame, compact=True)
        badge.set_verdict(row["verdict"])
        left = row.get("days_left")
        when = "never deleted automatically" if left is None else (
            "deleted today unless you act" if left <= 0 else "deleted in {} day{} unless you act".format(left, "" if left == 1 else "s"))
        name = QLabel("<b>{}</b>  <span style='color:{}'>HELD</span><br><span style='color:{}'>Moved to the vault from {} &middot; {}</span>".format(
            _esc(viewmodel.display_text(row["filename"])), theme.ink(verdict_color("HIGH")),
            muted, _esc(_breakable(viewmodel.display_text(row["path"]))), when))
        name.setTextFormat(Qt.TextFormat.RichText)
        name.setWordWrap(True)
        name.setMinimumWidth(60)
        name.setToolTip(row["path"])
        score = QLabel("{}".format(row["score"]))
        score.setStyleSheet("font-weight:700;color:{};".format(theme.ink(verdict_color(row["verdict"]))))
        line.addWidget(badge)
        line.addWidget(name, 1)
        line.addWidget(score)
        buttons_row = FlowLayout(spacing=8, justify=True)
        outer.addLayout(buttons_row)
        buttons = []
        if row.get("id") is not None:
            buttons.append(("Details", lambda _=False, i=row["id"]: self.details_requested.emit(i), ""))
        buttons += [("Keep quarantined", lambda _=False, q=row["qid"]: self.held_requested.emit("keep", q), ""),
                    ("Restore and trust", lambda _=False, q=row["qid"]: self.held_requested.emit("trust", q), ""),
                    ("Delete", lambda _=False, q=row["qid"]: self.held_requested.emit("delete", q), "danger")]
        for text, handler, style in buttons:
            button = QPushButton(text)
            if style:
                button.setObjectName(style)
            button.clicked.connect(handler)
            buttons_row.addWidget(button)
        card.body.addWidget(frame)

    def _recent(self, rows):
        card = self.recent
        card.reset()
        if not rows:
            card.body.addWidget(_muted("No scans yet."))
            return
        muted = theme.colors()["muted"]
        for row in rows:
            label = ClickLabel("<span style='color:{}'>&#9679;</span> {} &nbsp;<b>{}</b> &nbsp;<span style='color:{}'>{} &middot; {}</span>".format(
                theme.ink(verdict_color(row["verdict"])), _esc(viewmodel.display_text(row["filename"])), row["score"], muted,
                viewmodel.short_verdict(row["verdict"]).title(), viewmodel.relative_time(row["scanned_at"])),
                "Open the full analysis")
            label.clicked.connect(lambda i=row["id"]: self.details_requested.emit(i))
            card.body.addWidget(label)

    def _techniques(self, rows, yara_available):
        card = self.techniques
        card.reset()
        if not rows:
            card.body.addWidget(_muted("No techniques detected in the last 30 days."))
            return
        peak = max(r["count"] for r in rows)
        muted = theme.colors()["muted"]
        for row in rows:
            line = QHBoxLayout()
            name = ClickLabel("{}  <span style='color:{}'>{}</span>".format(_esc(row["name"]), muted, row["id"]),
                              "Show the files that map to this technique")
            name.clicked.connect(lambda t=row["id"]: self.technique_requested.emit(t))
            bar = QProgressBar()
            bar.setRange(0, peak)
            bar.setValue(row["count"])
            bar.setTextVisible(False)
            bar.setFixedWidth(90)
            line.addWidget(name, 1)
            line.addWidget(bar)
            line.addWidget(QLabel(str(row["count"])))
            card.body.addLayout(line)

    def _small_cards(self, data):
        self.trusted.reset()
        number = QLabel(str(data["trusted_count"]))
        number.setObjectName("statValue")
        self.trusted.body.addWidget(number)
        self.trusted.body.addWidget(_muted("trusted file(s): never listed under Needs attention, no alerts"))
        manage = QPushButton("Manage")
        manage.clicked.connect(self.trusted_requested)
        self.trusted.body.addWidget(manage)
        self.vt.reset()
        vt = data["vt"]
        number = QLabel("{} / {}".format(vt["used"], vt["limit"]))
        number.setObjectName("statValue")
        bar = QProgressBar()
        bar.setRange(0, vt["limit"])
        bar.setValue(min(vt["used"], vt["limit"]))
        bar.setTextVisible(False)
        self.vt.body.addWidget(number)
        self.vt.body.addWidget(bar)
        self.vt.body.addWidget(_muted("Lookups made by Ryzage today. Free tier: {}/day, 4/minute.".format(VT_DAILY_LIMIT)))
