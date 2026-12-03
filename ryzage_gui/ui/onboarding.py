"""First-run wizard: who you are, and which drives/folders to protect and how."""

import os

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QDialog, QFileDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QPushButton,
    QRadioButton, QStackedWidget, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from ryzage_gui.core import drives, messages
from ryzage_gui.ui import intro as intro_mod
from ryzage_gui.ui import motion
from ryzage_gui.ui.wave import WaveLines
from ryzage_gui.ui.widgets import Combo, build_schedule_editor, make_app_icon

MODES = (
    ("realtime", "Real-time", "Analyze a file the moment it appears or finishes downloading"),
    ("scheduled", "Scheduled", "Re-scan everything on a timer and skip files that have not changed"),
    ("both", "Both", "Real-time for new files, plus a full scan on a timer"),
)
KIND_LABELS = {"folder": "Folder", "system": "System drive", "fixed": "Drive", "removable": "Removable drive",
               "network": "Network drive"}


def _norm(path):
    return os.path.normcase(os.path.abspath(path))


class OnboardingDialog(QDialog):
    def __init__(self, settings, parent=None, intro=False):
        super().__init__(parent)
        self.settings = settings
        self._intro = intro                      # first launch: the arc-reveal intro plays over the wizard
        self.setWindowTitle("Welcome to Ryzage")
        self.setWindowIcon(make_app_icon())
        self.setModal(True)
        self.setMinimumSize(640, 460)
        # Fit the wizard to the screen it opens on, the same way the main window does, so a 903x651
        # dialog cannot hang off a 1366x768 laptop or a scaled 1920x1080 desktop. The intro uses the same size.
        self.resize(intro_mod.stage_size(self.screen() or QGuiApplication.primaryScreen()))

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        # The Wave Lines field is the wizard's background only: the rest of the app keeps its hash stream. The lines
        # are a little quieter than the component's default so the wizard's text and table stay easy to read.
        self.wave = WaveLines(self, alpha_dark=0.32, alpha_light=0.42)
        root.addWidget(self.wave)
        frame = QVBoxLayout(self.wave)
        frame.setContentsMargins(28, 24, 28, 20)
        self.body = QWidget(self.wave)
        frame.addWidget(self.body)
        outer = QVBoxLayout(self.body)
        outer.setContentsMargins(0, 0, 0, 0)
        self.step_label = QLabel("")
        self.step_label.setObjectName("muted")
        outer.addWidget(self.step_label)
        self.stack = QStackedWidget()
        outer.addWidget(self.stack, 1)
        self.stack.addWidget(self._build_welcome())
        self.stack.addWidget(self._build_locations())
        self.stack.addWidget(self._build_summary())

        footer = QHBoxLayout()
        self.skip_btn = QPushButton("Skip for now")
        self.back_btn = QPushButton("Back")
        self.next_btn = QPushButton("Next")
        self.next_btn.setObjectName("primary")
        self.skip_btn.clicked.connect(self.reject)
        self.back_btn.clicked.connect(lambda: self._go(-1))
        self.next_btn.clicked.connect(lambda: self._go(1))
        footer.addWidget(self.skip_btn)
        footer.addStretch(1)
        footer.addWidget(self.back_btn)
        footer.addWidget(self.next_btn)
        outer.addLayout(footer)
        self._show_step(0)

    def showEvent(self, event):  # noqa: N802 - Qt name
        super().showEvent(event)
        self._size_how_column()                     # the app stylesheet is in place now: the combos know their real width
        if self._intro:
            cover = intro_mod.play_once(self)       # first launch: reveal the wizard with the arc curtain
            if cover is not None:
                self.wave.pause()                   # the field is hidden behind the intro: no frames until it is gone
                cover.finished.connect(self.wave.resume)

    def _size_how_column(self):
        """The "How" column holds combo boxes, and Qt sizes a column from its delegate/header, not from a cell
        widget, so the mode text was clipped by the arrow. Size it from the widest combo instead."""
        widest = max((self.table.cellWidget(r, 3).sizeHint().width()
                      for r in range(self.table.rowCount()) if self.table.cellWidget(r, 3) is not None), default=0)
        if widest:
            self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
            self.table.setColumnWidth(3, min(280, max(150, widest + 34)))

    # ---- pages -------------------------------------------------------
    def _build_welcome(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(10)
        layout.addStretch(1)
        title = QLabel("Welcome to Ryzage")
        title.setObjectName("h1")
        sub = QLabel("Let's set up your protection in two quick steps. Files are analyzed statically on this "
                     "computer and are never executed or uploaded.")
        sub.setObjectName("muted")
        sub.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(sub)
        layout.addSpacing(14)
        layout.addWidget(QLabel("What should we call you?"))
        self.name_edit = QLineEdit(self.settings.user_name)
        self.name_edit.setPlaceholderText("Your name")
        self.name_edit.setMaxLength(60)
        self.name_edit.textChanged.connect(lambda _: self._update_buttons())
        layout.addWidget(self.name_edit)
        layout.addStretch(2)
        return page

    def _build_locations(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        title = QLabel("What should Ryzage protect?")
        title.setObjectName("h1")
        hint = QLabel("Tick the folders and drives to watch. Real-time mode analyzes a file the moment it appears "
                      "or finishes downloading; scheduled mode re-scans everything on a timer and skips files that "
                      "have not changed.")
        hint.setObjectName("muted")
        hint.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(hint)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Protect", "Location", "Type", "How"])
        # Clicking the empty part of a cell used to paint a selection/focus bar next to the tick box, which read as
        # "this location is selected". The tick box is the only thing that should respond to a click here.
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        motion.fast_scrolling(self.table)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(42)      # a 34 px combo must not be clipped by the row
        self.table.setShowGrid(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        head = self.table.horizontalHeader()
        head.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        head.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table.itemChanged.connect(lambda _: self._update_warning())
        layout.addWidget(self.table, 1)
        row = QHBoxLayout()
        add = QPushButton("Add folder...")
        add.clicked.connect(self._add_folder)
        self.warning = QLabel("")
        self.warning.setWordWrap(True)
        from ryzage_gui.ui import theme as _theme
        self.warning.setStyleSheet("color:{};".format(_theme.ink("#eab308")))
        row.addWidget(add)
        row.addWidget(self.warning, 1)
        layout.addLayout(row)

        saved = {_norm(l["path"]): l["mode"] for l in self.settings.locations}
        for folder in drives.quick_folders():
            checked = _norm(folder["path"]) in saved or (not saved and folder["label"] in ("Downloads", "Desktop"))
            self._add_row(folder["path"], folder["label"], "folder", checked, saved.get(_norm(folder["path"]), "realtime"))
        for drive in drives.list_drives():
            mode = saved.get(_norm(drive["path"]), "scheduled" if drive["kind"] in ("system", "fixed") else "both")
            self._add_row(drive["path"], drive["label"], drive["kind"], _norm(drive["path"]) in saved, mode)
        known = {_norm(self.table.item(r, 1).data(Qt.ItemDataRole.UserRole)) for r in range(self.table.rowCount())}
        for path, mode in saved.items():
            if path not in known and os.path.isdir(path):
                self._add_row(path, os.path.basename(path) or path, "folder", True, mode)
        # The "How" column is sized in showEvent, once the app stylesheet has given the combos their real width.
        # A current cell draws a focus rectangle that reads as an empty white box next to the tick box.
        self.table.selectionModel().clearCurrentIndex()
        self._update_warning()
        return page

    def _build_summary(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        title = QLabel("You're all set")
        title.setObjectName("h1")
        self.summary = QLabel("")
        self.summary.setWordWrap(True)
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        row = QHBoxLayout()
        row.addWidget(QLabel("Run scheduled scans every"))
        self.schedule_control, self.schedule_value, self.schedule_unit = build_schedule_editor(
            self.settings.schedule_value, self.settings.schedule_unit)
        row.addWidget(self.schedule_control)
        row.addStretch(1)
        self.first_scan = QCheckBox("Scan these locations once now")
        self.first_scan.setChecked(False)               # nothing scans until the person says so
        # A QCheckBox cannot word-wrap, so its long explanation lives in a wrapped note underneath. Keeping it in
        # the tick text forced the whole dialog to 1454 px wide, which would not fit a 1366 px laptop.
        self.first_scan_hint = QLabel("Can take a while; you can pause or stop it. Unchanged files are skipped "
                                      "next time.")
        self.first_scan_hint.setObjectName("muted")
        self.first_scan_hint.setWordWrap(True)
        ask = messages.cleanup_consent(os.name == "nt")
        self.cleanup_title = QLabel(ask["title"])
        self.cleanup_title.setObjectName("h2")
        self.cleanup_text = QLabel(ask["text"])
        self.cleanup_text.setWordWrap(True)
        self.cleanup_yes = QRadioButton(ask["yes"])
        self.cleanup_no = QRadioButton(ask["no"])
        (self.cleanup_yes if self.settings.background_cleanup else self.cleanup_no).setChecked(True)   # No unless agreed
        self.cleanup_later = QLabel(ask["later"])
        self.cleanup_later.setObjectName("muted")
        privacy = QLabel("Everything stays on this computer. Only file hashes are sent to VirusTotal if you add "
                         "a key and turn it on")
        privacy.setObjectName("muted")
        privacy.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(self.summary)
        layout.addLayout(row)
        layout.addWidget(self.first_scan)
        layout.addWidget(self.first_scan_hint)
        layout.addSpacing(10)
        layout.addWidget(self.cleanup_title)
        layout.addWidget(self.cleanup_text)
        layout.addWidget(self.cleanup_yes)
        layout.addWidget(self.cleanup_no)
        layout.addWidget(self.cleanup_later)
        layout.addStretch(1)
        layout.addWidget(privacy)
        return page

    # ---- table helpers ----------------------------------------------
    def _add_row(self, path, label, kind, checked, mode):
        key = _norm(path)
        for r in range(self.table.rowCount()):
            if _norm(self.table.item(r, 1).data(Qt.ItemDataRole.UserRole)) == key:
                return
        self.table.blockSignals(True)
        row = self.table.rowCount()
        self.table.insertRow(row)
        check = QTableWidgetItem()
        check.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
        check.setCheckState(Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked)
        name = QTableWidgetItem("{}  -  {}".format(label, path) if label != path else path)
        name.setData(Qt.ItemDataRole.UserRole, path)
        name.setToolTip(path)
        self.table.setItem(row, 0, check)
        self.table.setItem(row, 1, name)
        self.table.setItem(row, 2, QTableWidgetItem(KIND_LABELS.get(kind, kind)))
        combo = Combo()
        for value, text, tip in MODES:
            combo.addItem(text, value)
            combo.setItemData(combo.count() - 1, tip, Qt.ItemDataRole.ToolTipRole)
        combo.setCurrentIndex([m[0] for m in MODES].index(mode if mode in {m[0] for m in MODES} else "realtime"))
        combo.currentIndexChanged.connect(lambda _: self._update_warning())
        self.table.setCellWidget(row, 3, combo)
        self.table.blockSignals(False)

    def _add_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Choose a folder to protect", os.path.expanduser("~"))
        if folder:
            self._add_row(folder, os.path.basename(folder) or folder, "folder", True, "realtime")
            self._update_warning()

    def _update_warning(self):
        heavy = [p for p, mode in ((l["path"], l["mode"]) for l in self.locations())
                 if mode in ("realtime", "both") and drives.is_drive_root(p)]
        self.warning.setText("Watching a whole drive in real time can be CPU-heavy. Scheduled is gentler for big drives."
                             if heavy else "")

    # ---- navigation --------------------------------------------------
    def _show_step(self, index):
        self.stack.setCurrentIndex(index)
        self.step_label.setText("Step {} of 3".format(index + 1))
        self.back_btn.setVisible(index > 0)
        self.next_btn.setText("Finish" if index == 2 else "Next")
        if index == 2:
            self.summary.setText(self._summary_text())
        self._update_buttons()

    def _go(self, delta):
        index = self.stack.currentIndex() + delta
        if index > 2:
            self.accept()
        elif index >= 0:
            self._show_step(index)

    def _update_buttons(self):
        if self.stack.currentIndex() == 0:
            self.next_btn.setEnabled(bool(self.name_edit.text().strip()))
        else:
            self.next_btn.setEnabled(True)

    def _summary_text(self):
        locations = self.locations()
        lines = ["Hi {}! Here is your protection plan:".format(self.name()), ""]
        labels = dict((m[0], m[1].split(":")[0]) for m in MODES)
        lines += ["  - {} ({})".format(l["path"], labels[l["mode"]]) for l in locations] or [
            "  No locations selected yet. You can add them later under Watch folders."]
        return "\n".join(lines)

    # ---- results -----------------------------------------------------
    def name(self):
        return self.name_edit.text().strip()

    def locations(self):
        result = []
        for r in range(self.table.rowCount()):
            if self.table.item(r, 0).checkState() == Qt.CheckState.Checked:
                path = self.table.item(r, 1).data(Qt.ItemDataRole.UserRole)
                result.append({"path": path, "mode": self.table.cellWidget(r, 3).currentData(),
                               "hold_new": os.path.basename(os.path.normpath(path)).lower() == "downloads"})   # new Downloads files wait while scanned
        return result

    def schedule_choice(self):
        """The interval as the user chose it: (number, unit)."""
        return self.schedule_value.value(), (self.schedule_unit.currentData() or "hours")

    def schedule_hours(self):
        value, unit = self.schedule_choice()
        hours = value * {"minutes": 1 / 60, "hours": 1, "days": 24}[unit]
        return max(1, min(168, int(round(hours))))

    def cleanup_allowed(self):
        return self.cleanup_yes.isChecked()

    def run_first_scan(self):
        return self.first_scan.isChecked()
