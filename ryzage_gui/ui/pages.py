"""The four main pages: Scan, Watch, History and Settings."""

import os

from PySide6.QtCore import QTimer, QUrl, Signal, Qt
from PySide6.QtGui import QBrush, QColor, QDesktopServices, QFont, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView, QButtonGroup, QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog, QFrame, QGridLayout,
    QHBoxLayout, QHeaderView, QInputDialog,
    QLabel, QLineEdit, QListWidget, QMenu, QMessageBox, QProgressBar, QPushButton, QScrollArea, QSizePolicy, QSpinBox,
    QStyle,
    QStyledItemDelegate, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from ryzage_gui import __version__
from ryzage_gui.core import shellmenu
from ryzage_gui.core import drives, exclusions, exporters, paths, quarantine, secrets, viewmodel
from ryzage_gui.core.dashboard import FILTER_BUCKET, VERDICT_FILTERS
from ryzage_gui.core.history import KNOWN_GOOD_NOTE
from ryzage_gui.ui import motion
from ryzage_gui.ui import theme as theme_mod
from ryzage_gui.ui.dashboard import DashboardPanel
from ryzage_gui.ui.widgets import (
    Combo, DropZone, FlowLayout, NoWheelSpinBox, StatCard, TileRow, WrapTabs, build_schedule_editor, build_size_editor,
    hide_spin_buttons, set_schedule_editor, set_size_editor,
)
from ryzage_gui.ui.workers import CsvExportThread


def _heading(text, subtitle=None):
    box = QVBoxLayout()
    title = QLabel(text)
    title.setObjectName("h1")
    box.addWidget(title)
    if subtitle:
        sub = QLabel(subtitle)
        sub.setObjectName("muted")
        sub.setWordWrap(True)
        box.addWidget(sub)
    return box


class _NoFocusFrameDelegate(QStyledItemDelegate):
    """Keeps the selected-row tint but drops the focus rectangle around the clicked cell.

    Fusion draws a thin frame around the current item when the table has focus. The owner found it looked like an
    accidental box around the file name. Clearing only State_HasFocus leaves State_Selected alone, so the row is
    still highlighted exactly as before.
    """

    def initStyleOption(self, option, index):
        super().initStyleOption(option, index)
        option.state &= ~QStyle.StateFlag.State_HasFocus


class ResultsTable(QTableWidget):
    """Sortable results list shared by the Scan, Watch and History pages."""

    key_selected = Signal(object)
    key_activated = Signal(object)          # double-click
    HEADERS = ["Verdict", "Score", "File", "Type", "SHA-256", "Time"]

    def __init__(self, parent=None):
        super().__init__(0, len(self.HEADERS), parent)
        self.setHorizontalHeaderLabels(self.HEADERS)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setAlternatingRowColors(True)
        self.setShowGrid(False)
        self.verticalHeader().setVisible(False)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)     # never sideways: columns adapt instead
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)      # rows glide instead of jumping a whole row
        self.setItemDelegate(_NoFocusFrameDelegate(self))                            # highlight the row, but no box around the cell
        self._wheel = motion.SmoothWheel(self)
        motion.fast_scrolling(self)                                                  # a scroll step then blits instead of redrawing every row
        header = self.horizontalHeader()
        header.setMinimumSectionSize(48)
        header.setStretchLastSection(False)
        header.setResizeContentsPrecision(60)                # size the columns from 60 rows, not all of them: a long list stayed slow
        for col in (0, 1, 3, 4, 5):
            header.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)           # the file name takes what is left
        self.setTextElideMode(Qt.TextElideMode.ElideMiddle)                      # a long name keeps its start and its extension
        self.setSortingEnabled(True)
        self.sortByColumn(5, Qt.SortOrder.DescendingOrder)
        self.itemSelectionChanged.connect(self._emit_selection)
        self.itemDoubleClicked.connect(lambda item: self.key_activated.emit(self.item(item.row(), 0).data(Qt.ItemDataRole.UserRole)))

    # Columns that can go when the table is narrow, least important first: (column, hide below this width)
    NARROW_RULES = ((4, 1100), (3, 900), (5, 560))

    def resizeEvent(self, event):  # noqa: N802 - Qt name
        super().resizeEvent(event)
        self._apply_narrow()

    def showEvent(self, event):  # noqa: N802 - Qt name
        super().showEvent(event)
        self._apply_narrow()

    def _apply_narrow(self):
        if not self.isVisible():                          # a hidden page is re-measured when it is shown (a style swap resizes it for a moment)
            return
        width = self.viewport().width()
        for column, below in self.NARROW_RULES:
            hidden = width < below
            if self.isColumnHidden(column) != hidden:
                self.setColumnHidden(column, hidden)

    def _append(self, info, key):
        row = self.rowCount()
        self.insertRow(row)
        color = theme_mod.ink(exporters.verdict_color(info["verdict_full"]))
        verdict = QTableWidgetItem(info["verdict"])
        verdict.setForeground(QBrush(QColor(color)))
        font = QFont(verdict.font())
        font.setBold(True)
        verdict.setFont(font)
        verdict.setData(Qt.ItemDataRole.UserRole, key)
        score = QTableWidgetItem()
        score.setData(Qt.ItemDataRole.DisplayRole, int(info["score"]))
        name = QTableWidgetItem(info["filename"])
        name.setToolTip(info["path"])
        sha = QTableWidgetItem(info["sha256"][:16] + ("..." if info["sha256"] else ""))
        sha.setToolTip(info["sha256"])
        for col, item in enumerate((verdict, score, name, QTableWidgetItem(info["kind"]), sha,
                                    QTableWidgetItem(info["when"]))):
            self.setItem(row, col, item)

    def recolor(self):
        """Verdict text colours depend on the theme (bright on dark, deeper shades on light)."""
        for row in range(self.rowCount()):
            item = self.item(row, 0)
            if item is not None:
                item.setForeground(QBrush(QColor(theme_mod.ink(exporters.verdict_color(item.text())))))

    def add_rows(self, items):
        """Insert many rows with ONE re-sort and ONE repaint (per-row sorting is quadratic)."""
        if not items:
            return
        self.setUpdatesEnabled(False)
        self.setSortingEnabled(False)
        try:
            for info, key in items:
                self._append(info, key)
        finally:
            self.setSortingEnabled(True)
            self.setUpdatesEnabled(True)

    def add_row(self, info, key):
        self.add_rows([(info, key)])

    def remove_keys(self, keys):
        keys = set(keys)
        self.setUpdatesEnabled(False)
        try:
            for row in range(self.rowCount() - 1, -1, -1):
                if self.item(row, 0).data(Qt.ItemDataRole.UserRole) in keys:
                    self.removeRow(row)
        finally:
            self.setUpdatesEnabled(True)

    def selected_keys(self):
        rows = {i.row() for i in self.selectedIndexes()}
        return [self.item(r, 0).data(Qt.ItemDataRole.UserRole) for r in sorted(rows)]

    def clear_rows(self):
        self.setRowCount(0)

    def _emit_selection(self):
        keys = self.selected_keys()
        if keys:
            self.key_selected.emit(keys[0])


class ScanPage(QWidget):
    scan_requested = Signal(list, bool, bool)   # paths, recursive, use_vt
    cancel_requested = Signal()
    pause_requested = Signal(bool)              # True = pause, False = resume
    report_selected = Signal(object)
    cleared = Signal()                          # the session results were wiped: the detail panel goes back to empty

    MAX_SESSION_ROWS = 500       # reports are large; a 10,000-file scan must not keep them all in memory

    def recolor(self):
        self.table.recolor()

    def scroll_to(self, widget):
        self.area.ensureWidgetVisible(widget, 0, 24)

    def reset_scroll(self):
        """Show the top of the page again when Scan is opened; details and results stay as they were."""
        self._wheel.reset()

    def __init__(self, settings, parent=None):
        super().__init__(parent)
        self.setObjectName("scanpage")                 # the slimmer buttons and cards below are styled by this name
        self._reports, self._next_id = {}, 0
        self._pending = []
        self._buckets = {}                            # report key -> severity bucket, for the tile filters
        self._filter = None
        self._counts = {"total": 0, "critical": 0, "high": 0, "medium": 0}
        self.dashboard = DashboardPanel(self)
        self._flush_timer = QTimer(self)
        self._flush_timer.setSingleShot(True)
        self._flush_timer.setInterval(120)
        self._flush_timer.timeout.connect(self._flush)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        area = self.area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.Shape.NoFrame)
        area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        area.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)     # no scroll bar to see: the wheel scrolls the panel under the cursor
        area.viewport().setAutoFillBackground(False)         # let the background stream show between the cards
        self._wheel = motion.SmoothWheel(area)               # the wheel glides instead of jumping
        content = QWidget()
        area.setWidget(content)
        outer.addWidget(area)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(14, 16, 14, 16)
        layout.setSpacing(9)
        layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        layout.addLayout(_heading("Scan files", "Static analysis only: files are read, never executed."))
        layout.addWidget(self.dashboard.top)                   # KPI strip + quick actions

        self.drop = DropZone()
        self.drop.paths_dropped.connect(self._request)
        self.drop.clicked.connect(self._browse_files)
        layout.addWidget(self.drop)

        add_files, add_folder = QPushButton("Add files..."), QPushButton("Add folder...")
        add_files.clicked.connect(self._browse_files)
        add_folder.clicked.connect(self._browse_folder)
        self.recursive = QCheckBox("Include subfolders")
        self.recursive.setChecked(settings.recursive)
        self.use_vt = QCheckBox("Check VirusTotal (hash only)")
        self.use_vt.setChecked(settings.use_vt)
        options = FlowLayout(spacing=8)
        for widget in (add_files, add_folder, self.recursive, self.use_vt):
            options.addWidget(widget)
        self.options = options
        layout.addLayout(options)

        # progress row: bar, Pause / Resume, Stop (shown only while a scan runs)
        self.run_row = QWidget()
        run = QHBoxLayout(self.run_row)
        run.setContentsMargins(0, 0, 0, 0)
        run.setSpacing(8)
        self.progress = QProgressBar()
        self.progress.setMinimumWidth(60)
        self.pause = QPushButton("Pause")
        self.pause.setToolTip("Hold the scan before the next file. The file being analysed finishes first.")
        self.pause.clicked.connect(lambda: self.pause_requested.emit(not self._paused))
        self.cancel = QPushButton("Stop")
        self.cancel.setObjectName("danger")
        self.cancel.setToolTip("End the scan. Results found so far are kept.")
        self.cancel.clicked.connect(self.cancel_requested)
        run.addWidget(self.progress, 1)
        run.addWidget(self.pause)
        run.addWidget(self.cancel)
        self.run_row.hide()
        self._paused = False
        self.status = QLabel("")
        self.status.setObjectName("muted")
        self.status.setWordWrap(True)
        self.status.hide()                      # no empty line between the action row and Needs attention
        layout.addWidget(self.run_row)
        layout.addWidget(self.status)

        self.clear_attention_button = QPushButton("Clear all")
        self.clear_attention_button.setToolTip("Hide this queue from the Scan page. Reopen it from the Needs attention card above.")
        self.clear_attention_button.clicked.connect(self.dashboard.queue_widget.hide)
        self.dashboard.attention.add_header_widget(self.clear_attention_button)
        layout.addWidget(self.dashboard.queue_widget)          # incident queue

        # results of this session: only shown once something has been scanned
        self.session = QWidget()
        session = QVBoxLayout(self.session)
        session.setContentsMargins(0, 0, 0, 0)
        session.setSpacing(10)
        self.session_title = QLabel("This session")
        self.session_title.setObjectName("h2")
        session.addWidget(self.session_title)
        stats = TileRow(spacing=8, min_tile=96, max_cols=5)
        self.stat_total = StatCard("Scanned", tooltip="Show every file scanned in this session")
        self.stat_critical = StatCard("Critical", tooltip="Show only critical files")
        self.stat_high = StatCard("High", tooltip="Show only high-risk files")
        self.stat_medium = StatCard("Medium", tooltip="Show only medium-risk files")
        self.stat_clear = StatCard("Low / None", tooltip="Show only low-risk files and files with no indicators")
        self._stat_cards = (self.stat_total, self.stat_critical, self.stat_high, self.stat_medium, self.stat_clear)
        for bucket, card in zip((None, "CRITICAL", "HIGH", "MEDIUM", "CLEAN"), self._stat_cards):
            stats.addWidget(card)
            card.clicked.connect(lambda b=bucket: self.set_filter(b))
        session.addLayout(stats)
        self.table = ResultsTable()
        self.table.setFixedHeight(220)          # replaced by the height of the rows on show (see _fit_table_height)
        self.table.key_selected.connect(self._select)
        self.table.horizontalHeader().sortIndicatorChanged.connect(lambda *_: self._apply_filter())
        session.addWidget(self.table)
        clear = QPushButton("Clear session results")
        clear.clicked.connect(self.clear)
        session.addWidget(clear, 0, Qt.AlignmentFlag.AlignRight)
        layout.addWidget(self.session)
        self.session.hide()

        layout.addWidget(self.dashboard.rest)

    def _select(self, key):
        report = self._reports.get(key)
        if report is not None:
            self.report_selected.emit(report)

    def _browse_files(self):
        files, _ = QFileDialog.getOpenFileNames(self, "Select files to analyze")
        if files:
            self._request(files)

    def _browse_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Select a folder to analyze")
        if folder:
            self._request([folder])

    def _request(self, paths_):
        self.scan_requested.emit(list(paths_), self.recursive.isChecked(), self.use_vt.isChecked())

    def set_running(self, running):
        self.run_row.setVisible(running)
        self.drop.setEnabled(not running)
        self.set_paused(False)
        if not running:
            self._flush()

    def set_paused(self, paused):
        self._paused = bool(paused)
        self.pause.setText("Resume" if self._paused else "Pause")

    def set_progress(self, path, index, total):   # argument order matches ScanThread.file_started
        self.progress.setMaximum(total)
        self.progress.setValue(index - 1)
        self.status.setText("Analyzing {} of {}: {}".format(index, total, viewmodel.display_text(os.path.basename(path)).replace("<", "\u2039")))
        self.status.show()

    def set_message(self, text):
        self.status.setText(text)
        self.status.setVisible(bool(text))

    def add_report(self, report):
        """Buffered: a big scan delivers results faster than a table can sensibly repaint."""
        self._pending.append(report)
        bucket = self._bucket_for(report["risk_assessment"]["verdict"])
        self._counts["total"] += 1
        if bucket != "CLEAN":
            self._counts[bucket.lower()] += 1
        if not self._flush_timer.isActive():
            self._flush_timer.start()

    @staticmethod
    def _bucket_for(verdict):
        """Severity bucket used by the session tiles: CRITICAL, HIGH, MEDIUM or CLEAN (low / no indicators)."""
        for name in ("CRITICAL", "HIGH", "MEDIUM"):
            if verdict.startswith(name):
                return name
        return "CLEAN"

    def set_filter(self, bucket):
        """Clicking a tile shows only that severity; clicking it again (or Scanned) shows everything."""
        self._filter = None if bucket is None or self._filter == bucket else bucket
        self._apply_filter()
        self._refresh_stats()

    def _apply_filter(self):
        table = self.table
        table.setUpdatesEnabled(False)
        try:
            for row in range(table.rowCount()):
                key = table.item(row, 0).data(Qt.ItemDataRole.UserRole)
                hide = self._filter is not None and self._buckets.get(key) != self._filter
                table.setRowHidden(row, hide)
        finally:
            table.setUpdatesEnabled(True)
        active = {None: self.stat_total, "CRITICAL": self.stat_critical, "HIGH": self.stat_high,
                  "MEDIUM": self.stat_medium, "CLEAN": self.stat_clear}[self._filter]
        for card in self._stat_cards:
            card.set_active(card is active)
        self._fit_table_height()

    TABLE_MAX_HEIGHT = 320

    def _fit_table_height(self):
        """Shrink the results box to the rows actually shown, so a short session leaves no empty void; once the
        list is long enough it keeps the usual size and scrolls. Filtering counts: hidden rows take no space."""
        table = self.table
        shown = sum(1 for row in range(table.rowCount()) if not table.isRowHidden(row))
        row_height = table.rowHeight(0) if table.rowCount() else 0
        if row_height <= 0:                     # a hidden first row reports 0; use the normal row height
            row_height = table.verticalHeader().defaultSectionSize()
        wanted = (table.horizontalHeader().height() + max(1, shown) * row_height
                  + 2 * table.frameWidth())
        table.setFixedHeight(min(self.TABLE_MAX_HEIGHT, wanted))

    def _flush(self):
        if not self._pending:
            self._refresh_stats()
            return
        batch, self._pending = self._pending, []
        items = []
        for report in batch:
            key = self._next_id
            self._reports[key] = report
            self._buckets[key] = self._bucket_for(report["risk_assessment"]["verdict"])
            items.append((viewmodel.row_info(report), key))
            self._next_id += 1
        self.table.add_rows(items)
        overflow = len(self._reports) - self.MAX_SESSION_ROWS
        if overflow > 0:
            old = sorted(self._reports)[:overflow]
            for key in old:
                del self._reports[key]
                self._buckets.pop(key, None)
            self.table.remove_keys(old)
        self._apply_filter()
        self._refresh_stats()

    def clear(self):
        self._reports.clear()
        self._pending.clear()
        self._buckets.clear()
        self._counts = {"total": 0, "critical": 0, "high": 0, "medium": 0}
        self._filter = None
        self.table.clear_rows()
        self._apply_filter()
        self._refresh_stats()
        self.cleared.emit()

    def _refresh_stats(self):
        c = self._counts
        self.session.setVisible(c["total"] > 0)
        shown = len(self._reports)
        title = ("This session" if shown >= c["total"] else
                 "This session (showing the latest {} of {})".format(shown, c["total"]))
        only = {None: "", "CRITICAL": "critical", "HIGH": "high-risk",
                "MEDIUM": "medium-risk", "CLEAN": "low-risk"}[self._filter]
        self.session_title.setText(title + (" — {} only".format(only) if only else ""))
        self.stat_total.set_value(c["total"])
        self.stat_critical.set_value(c["critical"], theme_mod.ink("#ef4444") if c["critical"] else None)
        self.stat_high.set_value(c["high"], theme_mod.ink("#f97316") if c["high"] else None)
        self.stat_medium.set_value(c["medium"], theme_mod.ink("#eab308") if c["medium"] else None)
        rest = c["total"] - c["critical"] - c["high"] - c["medium"]
        self.stat_clear.set_value(rest, theme_mod.ink("#22c55e") if c["total"] else None)


class _UntintedRowDelegate(QStyledItemDelegate):
    """Paints a selected row exactly like an unselected one.

    The Watch folders list is a list of controls, not a results list. Qt otherwise paints the selected row with the
    palette highlight (or, with a transparent highlight, with the darker table base) and switches every text colour
    to the highlight colour, which turned a scheduled row's blue status white. The row stays selected for
    "Remove selected" and "Scan now"; only the paint state is cleared.
    """

    def initStyleOption(self, option, index):
        super().initStyleOption(option, index)
        option.state &= ~(QStyle.StateFlag.State_Selected | QStyle.StateFlag.State_HasFocus)


class WatchPage(QWidget):
    locations_edited = Signal(list)         # full list of {"path", "mode", "paused"}
    location_pause_toggled = Signal(str)    # path
    protection_toggled = Signal(bool)       # master switch
    scan_now_requested = Signal(list)       # paths
    report_activated = Signal(object)
    exclusions_edited = Signal(list)        # full list of exclusion strings

    MODES = (("realtime", "Real-time"), ("scheduled", "Scheduled"), ("both", "Both"))
    STATE_TEXT = {"watching": ("Watching", "#22c55e"), "paused": ("Paused", "#eab308"),
                  "scheduled": ("Scheduled", "#38bdf8"), "missing": ("Not found", "#ef4444"),
                  "error": ("Error", "#ef4444")}

    def __init__(self, settings, parent=None):
        super().__init__(parent)
        self._reports, self._next_id, self._locs = {}, 0, []
        self._enabled = settings.protection_enabled
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)
        layout.addLayout(_heading("Watch folders",
                                  "Drives and folders Ryzage protects. Real-time locations are analyzed as soon "
                                  "as a file appears or finishes downloading. Pause any location on its own."))

        bar = QFrame()
        bar.setObjectName("card")
        bar_row = QHBoxLayout(bar)
        bar_row.setContentsMargins(16, 10, 16, 10)
        self.state = QLabel("")
        self.toggle = QPushButton("")
        self.toggle.clicked.connect(self._toggle)
        bar_row.addWidget(self.state, 1)
        bar_row.addWidget(self.toggle)
        layout.addWidget(bar)

        self.table = QTableWidget(0, 5)
        self.table.setObjectName("watchTable")
        self.table.setItemDelegate(_UntintedRowDelegate(self.table))    # no selection tint; see the delegate above
        self.table.setHorizontalHeaderLabels(["Location", "Protection", "Hold new files", "Status", ""])
        motion.fast_scrolling(self.table)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(46)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        head = self.table.horizontalHeader()
        head.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col, width in ((1, 140), (2, 128), (3, 104), (4, 100)):     # fixed: a combo box or button in a cell is not measured by "fit contents"
            head.setSectionResizeMode(col, QHeaderView.ResizeMode.Fixed)
            self.table.setColumnWidth(col, width)
        layout.addWidget(self.table, 1)

        buttons = QHBoxLayout()
        add_folder, self.add_drive, remove, scan_now = (
            QPushButton("Add folder..."), QPushButton("Add drive..."), QPushButton("Remove selected"), QPushButton("Scan now"))
        add_folder.clicked.connect(self._add_folder)
        self.add_drive.clicked.connect(self._add_drive)
        remove.setObjectName("danger")
        remove.clicked.connect(self._remove)
        scan_now.clicked.connect(self._scan_now)
        for button in (add_folder, self.add_drive, scan_now):
            buttons.addWidget(button)
        buttons.addStretch(1)
        buttons.addWidget(remove)
        layout.addLayout(buttons)

        layout.addWidget(self._build_exclusions_card(settings))

        feed_row = QHBoxLayout()
        feed_title = QLabel("Live activity")
        feed_title.setObjectName("h2")
        details = QPushButton("View details")
        details.clicked.connect(self._view_selected)
        feed_row.addWidget(feed_title)
        feed_row.addStretch(1)
        feed_row.addWidget(details)
        layout.addLayout(feed_row)
        self.feed = ResultsTable()
        self.feed.key_activated.connect(lambda key: self.report_activated.emit(self._reports[key]) if key in self._reports else None)
        layout.addWidget(self.feed, 1)
        self._refresh_header({})

    # ---- exclusions
    def _build_exclusions_card(self, settings):
        card = QFrame()
        card.setObjectName("card")
        outer = QVBoxLayout(card)
        outer.setContentsMargins(16, 10, 16, 10)
        outer.setSpacing(6)
        title = QLabel("Exclusions")
        title.setObjectName("h2")
        hint = QLabel("Never scan these. Ryzage's own quarantine and data folder are always excluded. A file you "
                      "choose by hand is still scanned.")
        hint.setObjectName("muted")
        hint.setWordWrap(True)
        self.exclusion_list = QListWidget()
        self.exclusion_list.setMaximumHeight(84)
        self.exclusion_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)   # long folder paths are shortened, not scrolled
        self.exclusion_list.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self.exclusion_list.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        row = QHBoxLayout()
        add_folder, add_pattern, remove = QPushButton("Add folder..."), QPushButton("Add pattern..."), QPushButton("Remove")
        add_folder.clicked.connect(self._add_exclusion_folder)
        add_pattern.clicked.connect(self._add_exclusion_pattern)
        remove.clicked.connect(self._remove_exclusions)
        for button in (add_folder, add_pattern):
            row.addWidget(button)
        row.addStretch(1)
        row.addWidget(remove)
        outer.addWidget(title)
        outer.addWidget(hint)
        outer.addWidget(self.exclusion_list)
        outer.addLayout(row)
        self.set_exclusions(settings.exclusions)
        return card

    def set_exclusions(self, entries):
        self._exclusions = list(entries)
        self.exclusion_list.clear()
        for entry in self._exclusions:
            kind, text = exclusions.describe(entry)
            self.exclusion_list.addItem("{}:  {}".format(kind, text))
        if not self._exclusions:
            self.exclusion_list.addItem("Nothing excluded")
            self.exclusion_list.item(0).setFlags(Qt.ItemFlag.NoItemFlags)

    def _add_exclusion(self, entry):
        self.exclusions_edited.emit(self._exclusions + [entry])

    def _add_exclusion_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Choose a folder to exclude", os.path.expanduser("~"))
        if folder:
            self._add_exclusion(folder)

    def _add_exclusion_pattern(self):
        text, ok = QInputDialog.getText(
            self, "Add exclusion", "A file extension (.iso), a name pattern (*.tmp, backup_*) or a folder name "
            "(node_modules):")
        if ok and text.strip():
            self._add_exclusion(text.strip())

    def _remove_exclusions(self):
        rows = {self.exclusion_list.row(i) for i in self.exclusion_list.selectedItems()}
        if rows and self._exclusions:
            self.exclusions_edited.emit([e for i, e in enumerate(self._exclusions) if i not in rows])

    @staticmethod
    def _padded(widget):
        """A widget placed in a table cell fills the whole cell and looked cut off; this leaves a margin around it."""
        holder = QWidget()
        box = QHBoxLayout(holder)
        box.setContentsMargins(6, 5, 6, 5)
        box.addWidget(widget)
        return holder

    # ---- rendering
    def set_locations(self, locations, statuses):
        self._locs = [dict(l) for l in locations]
        self.table.setRowCount(0)
        for loc in self._locs:
            row = self.table.rowCount()
            self.table.insertRow(row)
            item = QTableWidgetItem(loc["path"])
            item.setToolTip(loc["path"])
            self.table.setItem(row, 0, item)
            combo = Combo()
            for value, text in self.MODES:
                combo.addItem(text, value)
            combo.setCurrentIndex([m[0] for m in self.MODES].index(loc["mode"]))
            combo.currentIndexChanged.connect(lambda _=0: self._emit_edit())
            self.table.setCellWidget(row, 1, self._padded(combo))
            hold_box = QCheckBox()
            hold_box.setChecked(bool(loc.get("hold_new")))
            hold_box.setToolTip("Move new programs, installers, scripts, shortcuts, archives and macro documents out of this "
                                "folder the moment they arrive, scan them, and put them back when they are clean. Flagged files "
                                "stay in the vault until you decide.")
            hold_box.toggled.connect(lambda _=False: self._emit_edit())
            holder = QWidget()
            holder_layout = QHBoxLayout(holder)
            holder_layout.setContentsMargins(0, 0, 0, 0)
            holder_layout.addWidget(hold_box, 0, Qt.AlignmentFlag.AlignCenter)
            self.table.setCellWidget(row, 2, holder)
            state, message = statuses.get(loc["path"], ("paused", ""))
            text, color = self.STATE_TEXT.get(state, ("", "#94a3b8"))
            color = theme_mod.ink(color)
            status = QTableWidgetItem(text)
            status.setForeground(QBrush(QColor(color)))
            status.setToolTip(message)
            self.table.setItem(row, 3, status)
            pause = QPushButton("Resume" if loc.get("paused") else "Pause")
            pause.setToolTip("Resume protection for this location" if loc.get("paused") else "Pause protection for this location only")
            pause.setEnabled(self._enabled)
            pause.clicked.connect(lambda _=False, p=loc["path"]: self.location_pause_toggled.emit(p))
            self.table.setCellWidget(row, 4, self._padded(pause))
        self._refresh_header(statuses)

    def _refresh_header(self, statuses):
        active = sum(1 for s in statuses.values() if s[0] in ("watching", "scheduled"))
        paused = sum(1 for l in self._locs if l.get("paused"))
        if not self._enabled:
            self.state.setText("All protection is PAUSED: nothing is watched or scheduled")
        elif not self._locs:
            self.state.setText("No locations yet: add a folder or drive below")
        else:
            self.state.setText("Protection is ON: {} of {} location(s) active{}".format(
                active, len(self._locs), ", {} paused individually".format(paused) if paused else ""))
        self.toggle.setText("Pause all" if self._enabled else "Resume all")

    def recolor(self):
        """Refresh status colours without rebuilding rows or touching active folder watchers."""
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 3)
            if item is not None:
                _label, color = self.STATE_TEXT.get(item.text().lower().replace(" ", "_"), ("", "#94a3b8"))
                item.setForeground(QBrush(QColor(theme_mod.ink(color))))

    def set_protection(self, enabled):
        self._enabled = enabled

    # ---- editing
    def _emit_edit(self):
        for row, loc in enumerate(self._locs):
            loc["mode"] = self.table.cellWidget(row, 1).findChild(QComboBox).currentData()
            loc["hold_new"] = self.table.cellWidget(row, 2).findChild(QCheckBox).isChecked()
        self.locations_edited.emit([dict(l) for l in self._locs])

    def _add(self, path):
        key = os.path.normcase(os.path.abspath(path))
        if all(os.path.normcase(os.path.abspath(l["path"])) != key for l in self._locs):
            self.locations_edited.emit([dict(l) for l in self._locs] + [{"path": path, "mode": "realtime", "paused": False, "hold_new": False}])

    def _add_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Choose a folder to protect", os.path.expanduser("~"))
        if folder:
            self._add(folder)

    def _add_drive(self):
        menu = QMenu(self)
        for drive in drives.list_drives():
            menu.addAction("{}  ({})".format(drive["label"], drive["path"]), lambda p=drive["path"]: self._add(p))
        if not menu.actions():
            menu.addAction("No drives found").setEnabled(False)
        menu.exec(self.add_drive.mapToGlobal(self.add_drive.rect().bottomLeft()))

    def _remove(self):
        rows = {i.row() for i in self.table.selectedIndexes()}
        if rows:
            self.locations_edited.emit([dict(l) for r, l in enumerate(self._locs) if r not in rows])

    def _scan_now(self):
        rows = {i.row() for i in self.table.selectedIndexes()} or set(range(len(self._locs)))
        paths = [l["path"] for r, l in enumerate(self._locs) if r in rows]
        if paths:
            self.scan_now_requested.emit(paths)

    def _toggle(self):
        self._enabled = not self._enabled
        self.protection_toggled.emit(self._enabled)

    def _view_selected(self):
        keys = self.feed.selected_keys()
        if keys and keys[0] in self._reports:
            self.report_activated.emit(self._reports[keys[0]])

    MAX_FEED_ROWS = 300

    def add_report(self, report):
        self._reports[self._next_id] = report
        self.feed.add_row(viewmodel.row_info(report), self._next_id)
        self._next_id += 1
        overflow = len(self._reports) - self.MAX_FEED_ROWS
        if overflow > 0:
            old = sorted(self._reports)[:overflow]
            for key in old:
                del self._reports[key]
            self.feed.remove_keys(old)


class HistoryPage(QWidget):
    scan_activated = Signal(int)
    trust_requested = Signal(str, str)        # sha256, filename
    quarantine_requested = Signal(int)        # scan id
    open_folder_requested = Signal(str)
    copy_hash_requested = Signal(str)

    def __init__(self, store, parent=None):
        super().__init__(parent)
        self.store = store
        self._prefix = None
        self._day = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)
        layout.addLayout(_heading("History", "Every scan is saved locally on this computer. Triage with the filter chips and "
                                              "the keyboard shortcuts below."))

        self.search = QLineEdit()
        self.search.setPlaceholderText("Search file name, path or SHA-256...")
        layout.addWidget(self.search)

        chips = FlowLayout(spacing=6)
        self.chip_group = QButtonGroup(self)
        self.chip_group.setExclusive(True)
        self.chips = []
        for index, (label, prefix) in enumerate(VERDICT_FILTERS):
            chip = QPushButton(label)
            chip.setProperty("chip", True)
            chip.setCheckable(True)
            chip.setCursor(Qt.CursorShape.PointingHandCursor)
            self.chip_group.addButton(chip, index)
            self.chips.append((chip, label, prefix))
            chips.addWidget(chip)
        self.day_chip = QPushButton("")
        self.day_chip.setProperty("chip", True)
        self.day_chip.setToolTip("Click to show every day again")
        self.day_chip.clicked.connect(lambda: self.apply_filter(self._prefix, None))
        self.day_chip.hide()
        chips.addWidget(self.day_chip)
        chips.addStretch(1)
        self.chips[0][0].setChecked(True)
        layout.addLayout(chips)
        self.chip_group.idClicked.connect(self._chip_clicked)

        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(250)
        self._debounce.timeout.connect(self.refresh)
        self.search.textChanged.connect(lambda _: self._debounce.start())

        self.table = ResultsTable()
        self.table.key_activated.connect(lambda key: self.scan_activated.emit(int(key)))   # Signal(object) cannot connect straight to Signal(int)
        layout.addWidget(self.table, 1)
        for key, handler in (("Return", self._view), ("T", self._trust), ("Q", self._quarantine), ("O", self._open_folder),
                             ("C", self._copy_hash), ("Delete", self._delete)):
            shortcut = QShortcut(QKeySequence(key), self.table)
            shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            shortcut.activated.connect(handler)

        hint = QLabel("Shortcuts on the selected row:  Enter details  |  T trust  |  Q quarantine  |  O open folder  |  "
                      "C copy hash  |  Del delete")
        hint.setObjectName("muted")
        hint.setWordWrap(True)                     # at 960 px the one-line text ran past the page edge
        layout.addWidget(hint)

        buttons = QHBoxLayout()
        self.count = QLabel("")
        self.count.setObjectName("muted")
        details, delete, clear, export = (QPushButton("View details"), QPushButton("Delete selected"),
                                          QPushButton("Clear all"), QPushButton("Export CSV..."))
        self.export_button, self._export_thread = export, None
        clear.setObjectName("danger")
        details.clicked.connect(self._view)
        delete.clicked.connect(self._delete)
        clear.clicked.connect(self._clear)
        export.clicked.connect(self._export)
        buttons.addWidget(self.count)
        buttons.addStretch(1)
        for button in (details, export, delete, clear):
            buttons.addWidget(button)
        layout.addLayout(buttons)
        self.refresh()

    def _chip_clicked(self, index):
        self._prefix = VERDICT_FILTERS[index][1]
        self.refresh()

    def _verdict_filter(self):
        return self._prefix

    def apply_filter(self, prefix=None, day=None):
        """Jump here from a dashboard card: a verdict, a calendar day, or both. Clears the search box."""
        prefixes = [p for _label, p in VERDICT_FILTERS]
        index = prefixes.index(prefix) if prefix in prefixes else 0
        self._prefix = prefixes[index]
        self._day = day
        self.chips[index][0].setChecked(True)
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)
        self.refresh()

    def _update_chip_counts(self):
        counts = self.store.verdict_counts()
        total = self.store.count()
        for chip, label, prefix in self.chips:
            bucket = FILTER_BUCKET[prefix]
            chip.setText("{} {}".format(label, total if bucket is None else counts.get(bucket, 0)))

    def refresh(self):
        rows = self.store.list(search=self.search.text(), verdict=self._verdict_filter(), limit=1000, day=self._day)
        self.day_chip.setVisible(self._day is not None)
        if self._day is not None:
            self.day_chip.setText("{}  \u2715".format(self._day.strftime("%a %d %b")))
        self.table.clear_rows()
        self.table.add_rows([(viewmodel.history_row_info(row), row["id"]) for row in rows])
        self._update_chip_counts()
        self.count.setText("{} shown / {} saved".format(len(rows), self.store.count()))

    def _selected_id(self):
        keys = self.table.selected_keys()
        return keys[0] if keys else None

    def _selected_report(self):
        scan_id = self._selected_id()
        return (scan_id, self.store.get(scan_id)) if scan_id is not None else (None, None)

    def _view(self):
        scan_id = self._selected_id()
        if scan_id is not None:
            self.scan_activated.emit(scan_id)

    def _trust(self):
        _, report = self._selected_report()
        if report:
            self.trust_requested.emit((report.get("hashes") or {}).get("sha256") or "",
                                      os.path.basename(report.get("file", "")))

    def _quarantine(self):
        scan_id, report = self._selected_report()
        if report:
            self.quarantine_requested.emit(scan_id)

    def _open_folder(self):
        _, report = self._selected_report()
        if report:
            self.open_folder_requested.emit(report.get("file", ""))

    def _copy_hash(self):
        _, report = self._selected_report()
        if report:
            self.copy_hash_requested.emit((report.get("hashes") or {}).get("sha256") or "")

    def _delete(self):
        keys = self.table.selected_keys()
        if keys:
            self.store.delete(keys)
            self.refresh()

    def _clear(self):
        from ryzage_gui.ui import dialogs
        if dialogs.confirm(self, "Clear history", "Delete all saved scans? This cannot be undone.", "Clear history"):
            self.store.clear()
            self.refresh()

    def _export(self):
        if self._export_thread is not None:                    # the button reads "Cancel export" while one is running
            self._export_thread.cancel()
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export history", "ryzage-history.csv", "CSV (*.csv)")
        if not path:
            return
        rows = self.store.list(search=self.search.text(), verdict=self._verdict_filter(), limit=20000, day=self._day)
        self._export_thread = CsvExportThread(self.store, [row["id"] for row in rows], path, self)
        self._export_thread.progress.connect(lambda n, total: self.count.setText("Exporting {} of {} ...".format(n, total)))
        self._export_thread.done.connect(self._export_done)
        self._export_thread.finished.connect(self._export_thread.deleteLater)
        self.export_button.setText("Cancel export")
        self._export_thread.start()

    def _export_done(self, written, error):
        self._export_thread = None
        self.export_button.setText("Export CSV...")
        self.refresh()
        if error == "cancelled":
            self.count.setText("Export cancelled after {} rows (the file is incomplete).".format(written))
        elif error:
            QMessageBox.warning(self, "Export failed", error)
        else:
            self.count.setText("Exported {} rows.".format(written))


class VaultPage(QWidget):
    """Quarantined files (restore / delete) and the list of files you trust."""

    restore_requested = Signal(int)
    delete_requested = Signal(int)
    untrust_requested = Signal(str)
    import_requested = Signal(str)          # path of a hash list file
    remove_list_requested = Signal(str)     # list name

    def __init__(self, store, parent=None):
        super().__init__(parent)
        self.store = store
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)
        layout.addLayout(_heading("Quarantine & trusted files",
                                  "Quarantined files are moved out of their folder into a private vault and made read-only. "
                                  "They are not encrypted; the goal is to stop accidental execution."))
        self.tabs = WrapTabs()                           # the tab names wrap onto a second line instead of hiding behind arrows
        layout.addWidget(self.tabs, 1)

        q_page = QWidget()
        q = QVBoxLayout(q_page)
        self.q_table = self._table(["File", "Original location", "Verdict", "Quarantined", "Deleted in"], stretch=1)
        self.retention_days = 5
        q.addWidget(self.q_table)
        q_buttons = QHBoxLayout()
        restore, delete, open_vault = QPushButton("Restore"), QPushButton("Delete permanently"), QPushButton("Open vault folder")
        delete.setObjectName("danger")
        restore.clicked.connect(lambda: self._act(self.restore_requested))
        delete.clicked.connect(lambda: self._act(self.delete_requested))
        open_vault.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(paths.quarantine_dir())))
        q_buttons.addWidget(restore)
        q_buttons.addWidget(open_vault)
        q_buttons.addStretch(1)
        q_buttons.addWidget(delete)
        q.addLayout(q_buttons)
        self.tabs.addTab(q_page, "Quarantined files")

        t_page = QWidget()
        t = QVBoxLayout(t_page)
        t.addWidget(_muted_label("Trusted files never appear under Needs attention and do not raise alerts. "
                                 "Trust is tied to the exact file hash, so a modified file is not trusted."))
        self.t_table = self._table(["File", "SHA-256", "Source", "Added"], stretch=1)
        t.addWidget(self.t_table)
        remove = QPushButton("Remove from trusted")
        remove.clicked.connect(self._untrust)
        t.addWidget(remove, 0, Qt.AlignmentFlag.AlignLeft)
        self.tabs.addTab(t_page, "Trusted files")

        k_page = QWidget()
        k = QVBoxLayout(k_page)
        k.addWidget(_muted_label("Import a list of file hashes you know are good (a golden-image inventory, a vendor list, "
                                 "an NSRL extract). Files whose hash is on a list are trusted automatically, unless "
                                 "VirusTotal reports 3 or more detections. Any text or CSV layout works; MD5, SHA-1 and "
                                 "SHA-256 are recognised."))
        self.k_table = self._table(["List", "Hashes", "Imported"], stretch=0)
        k.addWidget(self.k_table)
        self.k_status = _muted_label("")
        k.addWidget(self.k_status)
        k_buttons = QHBoxLayout()
        self.import_button = QPushButton("Import list...")
        self.import_button.clicked.connect(self._import)
        remove_list = QPushButton("Remove list")
        remove_list.setObjectName("danger")
        remove_list.clicked.connect(self._remove_list)
        k_buttons.addWidget(self.import_button)
        k_buttons.addStretch(1)
        k_buttons.addWidget(remove_list)
        k.addLayout(k_buttons)
        self.tabs.addTab(k_page, "Known-good lists")
        self.refresh()

    @staticmethod
    def _table(headers, stretch):
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        motion.fast_scrolling(table)
        table.verticalHeader().setVisible(False)
        table.setShowGrid(False)
        table.setAlternatingRowColors(True)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.horizontalHeader().setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
        table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)       # never sideways
        table.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        return table

    def show_tab(self, index):
        self.tabs.setCurrentIndex(index)

    def refresh(self):
        quarantined = self.store.quarantine_list()
        self.q_table.setRowCount(0)
        for row in quarantined:
            r = self.q_table.rowCount()
            self.q_table.insertRow(r)
            first = QTableWidgetItem(viewmodel.display_text(row["filename"]))
            first.setData(Qt.ItemDataRole.UserRole, row["id"])
            self.q_table.setItem(r, 0, first)
            self.q_table.setItem(r, 1, QTableWidgetItem(row["original_path"]))
            verdict = QTableWidgetItem("{} ({})".format(viewmodel.short_verdict(row["verdict"] or ""), row["score"]))
            verdict.setForeground(QBrush(QColor(theme_mod.ink(exporters.verdict_color(row["verdict"] or "")))))
            self.q_table.setItem(r, 2, verdict)
            self.q_table.setItem(r, 3, QTableWidgetItem(viewmodel.relative_time(row["quarantined_at"])))
            left = quarantine.days_left(row, self.retention_days)
            text = "never" if left is None else ("today" if left <= 0 else "{} day{}".format(left, "" if left == 1 else "s"))
            if row.get("held"):
                text += "  (held, waiting for you)"
            when = QTableWidgetItem(text)
            if left is not None and left <= quarantine.REMINDER_DAYS:
                when.setForeground(QBrush(QColor(theme_mod.ink(exporters.verdict_color("HIGH")))))
            self.q_table.setItem(r, 4, when)
        trusted = self.store.trusted_list()
        self.t_table.setRowCount(0)
        for row in trusted:
            r = self.t_table.rowCount()
            self.t_table.insertRow(r)
            first = QTableWidgetItem(viewmodel.display_text(row["filename"]) or "(unnamed)")
            first.setData(Qt.ItemDataRole.UserRole, row["sha256"])
            self.t_table.setItem(r, 0, first)
            self.t_table.setItem(r, 1, QTableWidgetItem(row["sha256"]))
            note = row.get("note") or ""
            self.t_table.setItem(r, 2, QTableWidgetItem("List: " + note[len(KNOWN_GOOD_NOTE):] if note.startswith(KNOWN_GOOD_NOTE)
                                                        else "Added by you"))
            self.t_table.setItem(r, 3, QTableWidgetItem(viewmodel.relative_time(row["added_at"])))
        sources = self.store.known_good_sources()
        self.k_table.setRowCount(0)
        for row in sources:
            r = self.k_table.rowCount()
            self.k_table.insertRow(r)
            first = QTableWidgetItem(row["source"])
            first.setData(Qt.ItemDataRole.UserRole, row["source"])
            self.k_table.setItem(r, 0, first)
            self.k_table.setItem(r, 1, QTableWidgetItem("{:,}".format(row["hashes"])))
            self.k_table.setItem(r, 2, QTableWidgetItem(viewmodel.relative_time(row["added_at"])))
        self.tabs.setTabText(0, "Quarantined files ({})".format(len(quarantined)))
        self.tabs.setTabText(1, "Trusted files ({})".format(len(trusted)))
        self.tabs.setTabText(2, "Known-good lists ({})".format(len(sources)))

    def set_import_status(self, text, busy=False):
        self.k_status.setText(text)
        self.import_button.setEnabled(not busy)

    def _import(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import a known-good hash list", os.path.expanduser("~"),
                                              "Hash lists (*.txt *.csv *.tsv *.lst *.json *.sha256 *.md5);;All files (*)")
        if path:
            self.import_requested.emit(path)

    def _remove_list(self):
        rows = {i.row() for i in self.k_table.selectedIndexes()}
        if rows:
            self.remove_list_requested.emit(self.k_table.item(sorted(rows)[0], 0).data(Qt.ItemDataRole.UserRole))

    def _act(self, signal):
        rows = {i.row() for i in self.q_table.selectedIndexes()}
        if rows:
            signal.emit(self.q_table.item(sorted(rows)[0], 0).data(Qt.ItemDataRole.UserRole))

    def _untrust(self):
        rows = {i.row() for i in self.t_table.selectedIndexes()}
        if rows:
            self.untrust_requested.emit(self.t_table.item(sorted(rows)[0], 0).data(Qt.ItemDataRole.UserRole))


def _muted_label(text):
    label = QLabel(text)
    label.setObjectName("muted")
    label.setWordWrap(True)
    return label


class SettingsPage(QWidget):
    settings_changed = Signal(object)
    setup_requested = Signal()
    check_updates_requested = Signal()
    update_now_requested = Signal()
    release_page_requested = Signal()
    context_menu_requested = Signal(bool)        # applied only when Save settings is pressed

    def __init__(self, settings, parent=None):
        super().__init__(parent)
        self.settings = settings
        outer = QVBoxLayout(self)                    # the page is taller than the window: it scrolls instead of squashing its rows
        outer.setContentsMargins(0, 0, 0, 0)
        area = self.area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.Shape.NoFrame)
        area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        area.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)     # no scroll bar to see: the wheel scrolls
        area.viewport().setAutoFillBackground(False)         # let the background stream show between the cards
        self._wheel = motion.SmoothWheel(area)
        content = QWidget()
        area.setWidget(content)
        outer.addWidget(area)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)
        layout.addLayout(_heading("Settings"))

        card = QFrame()
        card.setObjectName("card")
        grid = QGridLayout(card)
        grid.setContentsMargins(20, 20, 20, 20)
        grid.setVerticalSpacing(14)

        self.name = QLineEdit(settings.user_name)
        self.threshold = Combo()
        for score in (30, 45, 60, 75, 90):
            self.threshold.addItem(str(score), score)
            self.threshold.setItemData(self.threshold.count() - 1,
                                       "Flag files at a risk score of {} or higher.".format(score),
                                       Qt.ItemDataRole.ToolTipRole)
        if settings.alert_threshold not in (30, 45, 60, 75, 90):
            self.threshold.addItem("Current: {}".format(settings.alert_threshold), settings.alert_threshold)
        self.threshold.setCurrentIndex(max(0, self.threshold.findData(settings.alert_threshold)))
        self.threshold.currentIndexChanged.connect(
            lambda index: self.threshold.setToolTip(self.threshold.itemData(index, Qt.ItemDataRole.ToolTipRole) or
                                                     "Flag files at a risk score of {} or higher.".format(
                                                         self.threshold.currentData())))
        self.threshold.setToolTip("Flag files at a risk score of {} or higher.".format(settings.alert_threshold))

        self.schedule_control, self.schedule_value, self.schedule_unit = build_schedule_editor(
            settings.schedule_value, settings.schedule_unit)
        self.max_size_control, self.max_size, self.max_size_unit = build_size_editor(
            settings.max_size_mb, settings.max_size_unit)
        self.stream_box = Combo()
        for label, value, tip in (("Smooth", "gpu", "Targets your display refresh rate, up to 240 FPS, using the stable renderer. "
                                                     "If the window cannot keep up, it automatically steps down."),
                                  ("Balanced", "balanced", "CPU hash stream, capped at 60 FPS."),
                                  ("Battery saver", "saver", "CPU hash stream, capped at 30 FPS."),
                                  ("Turn off Background", "off", "Stop the moving background completely.")):
            self.stream_box.addItem(label, value)
            self.stream_box.setItemData(self.stream_box.count() - 1, tip, Qt.ItemDataRole.ToolTipRole)
        self.stream_box.setCurrentIndex(max(0, self.stream_box.findData(settings.stream_mode)))
        self.stream_box.currentIndexChanged.connect(
            lambda index: self.stream_box.setToolTip(
                self.stream_box.itemData(index, Qt.ItemDataRole.ToolTipRole) or "Choose the background animation."))
        self.stream_box.setToolTip(self.stream_box.currentData(Qt.ItemDataRole.ToolTipRole) or
                                   "Choose the background animation.")
        self.notify = QCheckBox("Notify me about high-risk files")
        self.notify.setToolTip("A desktop notification appears when a file reaches the alert score.")
        self.notify.setChecked(settings.notifications)
        self.watch_vt = QCheckBox("VirusTotal for real-time findings")
        self.watch_vt.setToolTip("Also send the hashes of files found by real-time protection to VirusTotal. "
                                 "Requires an API key.")
        self.watch_vt.setChecked(settings.watch_vt)
        self.hold = QCheckBox("Hold files at the alert score for review")
        self.hold.setToolTip("The file is moved into the quarantine vault right after the scan and appears under Needs attention. "
                             "You can keep it there, restore and trust it, or delete it. Files in system and program folders are "
                             "never moved.")
        self.hold.setChecked(settings.hold_flagged)
        self.retention = NoWheelSpinBox()
        self.retention.setRange(0, 365)
        self.retention.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hide_spin_buttons(self.retention)
        self.retention.setMinimumWidth(90)
        self.retention.setValue(settings.vault_retention_days)
        retention_row = QWidget()
        retention_layout = QHBoxLayout(retention_row)
        retention_layout.setContentsMargins(0, 0, 0, 0)
        retention_layout.setSpacing(8)
        retention_days = QLabel("days")
        retention_days.setObjectName("muted")
        retention_hint = QLabel("(0 = keep until I delete them)")
        retention_hint.setObjectName("muted")
        retention_layout.addWidget(self.retention)
        retention_layout.addWidget(retention_days)
        retention_layout.addWidget(retention_hint)
        retention_layout.addStretch(1)
        self.background = QCheckBox("Clean the vault when Ryzage is closed")
        self.background.setToolTip("Windows: Task Scheduler. Linux: a systemd user timer. It only moves expired vault files "
                                   "to the Recycle Bin / Trash and does nothing else. It is off until you allow it (asked once on first run). "
                                   "Turning this off removes the task.")
        self.background.setChecked(settings.background_cleanup)
        self.sig_trust = QCheckBox("Check Windows signature trust")
        self.sig_trust.setToolTip("Ask Windows whether a suspicious file's signature is trusted. "
                                  "Windows only; runs only on suspicious files.")
        self.sig_trust.setChecked(settings.verify_signature_trust)
        self.key = QLineEdit()
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.key.setPlaceholderText("VirusTotal API key" + ("  (saved)" if secrets.load_key() else ""))
        self.key_status = QLabel("")
        self.key_status.setObjectName("muted")
        self.key_status.setWordWrap(True)

        rows = (("Your name", self.name), ("Alert at score >=", self.threshold),
                ("Scheduled scans every", self.schedule_control), ("Skip files larger than", self.max_size_control),
                ("Background animation", self.stream_box),
                ("Notifications", self.notify), ("Hold flagged files", self.hold),
                ("Delete vault files after", retention_row), ("Vault clean-up", self.background), ("Signatures", self.sig_trust), ("VirusTotal", self.watch_vt), ("VirusTotal key", self.key))
        for i, (label, widget) in enumerate(rows):
            grid.addWidget(QLabel(label), i, 0)
            grid.addWidget(widget, i, 1)
        # The drop-downs and number boxes used to stretch the full card width, which made a "45" menu a metre
        # long. A Maximum policy keeps each one at its own content width (with a little breathing room) instead
        # of a hard pixel cap that a scaled font can outgrow and clip.
        for control in (self.threshold, self.schedule_control, self.max_size_control, self.stream_box,
                        retention_row):
            control.setMinimumWidth(200)
            control.setSizePolicy(QSizePolicy.Policy.Maximum, control.sizePolicy().verticalPolicy())
        grid.addWidget(self.key_status, len(rows), 1)
        layout.addWidget(card)
        layout.addWidget(self._build_updates_card(settings))
        layout.addWidget(self._build_extras_card())

        buttons = QHBoxLayout()
        save = QPushButton("Save settings")
        save.setObjectName("primary")
        save.clicked.connect(self._save)
        setup = QPushButton("Run setup wizard again")
        setup.clicked.connect(self.setup_requested)
        folder = QPushButton("Open data folder")
        folder.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(paths.data_dir())))
        for button in (save, setup, folder):
            buttons.addWidget(button)
        buttons.addStretch(1)
        layout.addLayout(buttons)

        note = QLabel("The API key is kept in your system credential store (Windows Credential Manager / "
                      "Secret Service on Linux) when the 'keyring' package is available, never in a settings file. "
                      "Only file hashes are ever sent to VirusTotal.")
        note.setObjectName("muted")
        note.setWordWrap(True)
        layout.addWidget(note)
        layout.addStretch(1)
        for spin in self.findChildren(QSpinBox) + self.findChildren(QDoubleSpinBox):
            # The number's inner editor ignored the padding the text fields have (the text sat against the left edge).
            # It gets its own rule: no frame of its own, and the same left inset as the name field.
            editor = spin.lineEdit()
            editor.setTextMargins(0, 0, 0, 0)
            editor.setStyleSheet("QLineEdit { background: transparent; border: none; padding: 0px 0px 0px 11px; }")
            spin.setMinimumHeight(self.name.sizeHint().height())

    def _build_updates_card(self, settings):
        card = QFrame()
        card.setObjectName("card")
        outer = QVBoxLayout(card)
        outer.setContentsMargins(20, 14, 20, 14)
        outer.setSpacing(8)
        title = QLabel("Updates")
        title.setObjectName("h2")
        self.update_status = QLabel("")
        self.update_status.setWordWrap(True)
        row = QHBoxLayout()
        self.check_button = QPushButton("Check for updates")
        self.check_button.clicked.connect(self.check_updates_requested)
        self.update_now_button = QPushButton("Update now")
        self.update_now_button.setObjectName("primary")
        self.update_now_button.clicked.connect(self.update_now_requested)
        self.release_button = QPushButton("Open release page")
        self.release_button.clicked.connect(self.release_page_requested)
        for button in (self.check_button, self.update_now_button, self.release_button):
            row.addWidget(button)
        row.addStretch(1)
        self.update_remind = QCheckBox("Remind me if I have not checked for updates for 30 days")
        self.update_remind.setChecked(settings.update_remind)
        note = QLabel("Ryzage connects to the internet for this only when you press Check for updates or Update now. "
                      "Nothing is sent except a normal web request to GitHub.")
        note.setObjectName("muted")
        note.setWordWrap(True)
        for item in (title, self.update_status):
            outer.addWidget(item)
        outer.addLayout(row)
        outer.addWidget(self.update_remind)
        outer.addWidget(note)
        self.show_update_state()
        return card

    def _build_extras_card(self):
        card = QFrame()
        card.setObjectName("card")
        outer = QVBoxLayout(card)
        outer.setContentsMargins(20, 14, 20, 14)
        outer.setSpacing(8)
        title = QLabel("Explorer")
        title.setObjectName("h2")
        self.context_box = QCheckBox("Add \u201cScan with Ryzage\u201d to the right-click menu (Windows Explorer)")
        self.context_box.setToolTip("Right-click a file or folder and choose Scan with Ryzage. On Windows 11 it is under "
                                    "\u201cShow more options\u201d. It is added for this user only and needs no administrator rights.")
        self.set_context_menu_state(self.settings.context_menu)     # saved switch, off by default (not the registry state)
        if os.name != "nt":
            self.context_box.setEnabled(False)
            self.context_box.setText(self.context_box.text() + "  (Windows only for now)")
        outer.addWidget(title)
        outer.addWidget(self.context_box)
        return card

    def set_context_menu_state(self, on):
        self.context_box.blockSignals(True)
        self.context_box.setChecked(bool(on))
        self.context_box.blockSignals(False)

    def show_update_state(self):
        import time as _time
        s = self.settings
        when = "never" if not s.last_update_check else _time.strftime("%d %b %Y, %H:%M", _time.localtime(s.last_update_check))
        if s.update_available:
            self.update_status.setText("Update available: version {} (you have {}). Last checked: {}.".format(
                s.update_available, __version__, when))
        else:
            self.update_status.setText("You have version {}. Last checked: {}.".format(__version__, when))
        self.update_now_button.setVisible(bool(s.update_available))
        self.release_button.setVisible(bool(s.update_available))

    def set_update_busy(self, text):
        """Shown while a check or download is running (empty text = idle)."""
        self.check_button.setEnabled(not text)
        self.update_now_button.setEnabled(not text)
        if text:
            self.update_status.setText(text)
        else:
            self.show_update_state()

    def reset_scroll(self):
        """Show the top of Settings when the page is opened."""
        self._wheel.reset()

    def reload(self):
        s = self.settings
        self.name.setText(s.user_name)
        if self.threshold.findData(s.alert_threshold) < 0:
            self.threshold.addItem("Current: {}".format(s.alert_threshold), s.alert_threshold)
        self.threshold.setCurrentIndex(max(0, self.threshold.findData(s.alert_threshold)))
        self.threshold.setToolTip("Flag files at a risk score of {} or higher.".format(s.alert_threshold))
        set_schedule_editor(self.schedule_value, self.schedule_unit, s.schedule_value, s.schedule_unit)
        set_size_editor(self.max_size, self.max_size_unit, s.max_size_mb, s.max_size_unit)
        self.stream_box.setCurrentIndex(max(0, self.stream_box.findData(s.stream_mode)))
        self.stream_box.setToolTip(self.stream_box.currentData(Qt.ItemDataRole.ToolTipRole) or
                                   "Choose the background animation.")
        self.notify.setChecked(s.notifications)
        self.watch_vt.setChecked(s.watch_vt)
        self.hold.setChecked(s.hold_flagged)
        self.retention.setValue(s.vault_retention_days)
        self.background.setChecked(s.background_cleanup)
        self.sig_trust.setChecked(s.verify_signature_trust)
        self.key.clear()                                # an unsaved key must not come back
        self.update_remind.setChecked(s.update_remind)
        self.set_context_menu_state(s.context_menu)
        self.show_update_state()

    def _save(self):
        s = self.settings
        s.user_name = self.name.text().strip()
        s.alert_threshold = self.threshold.currentData() or s.alert_threshold
        s.stream_mode = self.stream_box.currentData() or "gpu"
        s.schedule_value = self.schedule_value.value()
        s.schedule_unit = self.schedule_unit.currentData() or "hours"
        s.schedule_rev = 1
        s.max_size_mb = self.max_size._size_mb()
        s.max_size_unit = self.max_size_unit.currentData() or "MB"
        s.notifications = self.notify.isChecked()
        s.watch_vt = self.watch_vt.isChecked()
        s.verify_signature_trust = self.sig_trust.isChecked()
        s.hold_flagged = self.hold.isChecked()
        s.vault_retention_days = self.retention.value()
        s.background_cleanup = self.background.isChecked()
        s.background_asked = True                           # the option was in front of the user
        s.update_remind = self.update_remind.isChecked()
        s.context_menu = self.context_box.isChecked()       # only saved here, when the user presses Save settings
        text = self.key.text().strip()
        if text:
            _, message = secrets.save_key(text)
            self.key_status.setText(message)
            self.key.clear()
            self.key.setPlaceholderText("VirusTotal API key  (saved)")
        self.settings_changed.emit(s)
        if self.context_box.isChecked() != shellmenu.is_registered():
            self.context_menu_requested.emit(self.context_box.isChecked())
