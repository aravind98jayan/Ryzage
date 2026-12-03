"""Right-hand panel showing the full analysis of one report."""

import json

from PySide6.QtCore import QEvent, Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QTextOption
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QBoxLayout, QFileDialog, QFrame, QHBoxLayout, QHeaderView, QLabel, QMenu, QMessageBox, QPlainTextEdit, QPushButton, QTextEdit,
    QScrollArea, QStackedWidget, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from ryzage_gui.core import attack, exporters, explain, viewmodel
from ryzage_gui.ui import motion
from ryzage_gui.ui.widgets import ElidedLabel, ExpandableBreakdown, ArrowTabs, ExplainView, FlowLayout, ScoreGauge, SectionChart, VerdictBadge


def _text_view():
    view = QPlainTextEdit()
    view.setObjectName("plainTextView")          # flat on the panel, like Raw JSON, not on a lighter block
    view.setReadOnly(True)
    view.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)     # long lines wrap: nothing scrolls sideways
    view.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
    view.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    view.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)      # no scroll bar to see: the mouse wheel scrolls it
    return view


def _raw_json_view():
    """A selectable plain-text JSON view whose scrollbar moves in pixels like Explain."""
    view = QTextEdit()
    view.setReadOnly(True)
    view.setAcceptRichText(False)
    view.setObjectName("rawJson")
    view.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
    view.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
    view.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    view.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
    return view


def _fit_table(table, stretch_all=True):
    """A table that always fits its panel: columns share the width, long text wraps, no horizontal scrollbar."""
    table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    table.setWordWrap(True)
    table.setTextElideMode(Qt.TextElideMode.ElideRight)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
    table.horizontalHeader().setMinimumSectionSize(40)


class DetailPanel(QWidget):
    trust_requested = Signal(str, str)      # sha256, filename
    quarantine_requested = Signal(object)   # report
    folder_requested = Signal(str)          # file path
    delete_requested = Signal(object)       # report: move the file to the Recycle Bin

    def __init__(self, parent=None):
        super().__init__(parent)
        self._report = None
        self._mode = "basic"
        self.similar_provider = None          # set by the main window: callable(report) -> list of matches
        self._similar_dirty = False
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.stack = QStackedWidget()
        outer.addWidget(self.stack)

        placeholder = QLabel("Select a scan result to see the full analysis here.")
        placeholder.setObjectName("muted")
        placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.stack.addWidget(placeholder)

        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        head = QHBoxLayout()
        self.title = ElidedLabel(mode=Qt.TextElideMode.ElideMiddle)   # file names are untrusted: plain text only, and never wider than the panel
        self.title.setObjectName("h1")
        self.badge = VerdictBadge(self)
        head.addWidget(self.title, 1)
        head.addWidget(self.badge)
        layout.addLayout(head)

        self.path_label = ElidedLabel(mode=Qt.TextElideMode.ElideMiddle)     # the full path is in its tooltip and "Open folder" shows it
        self.path_label.setObjectName("muted")
        layout.addWidget(self.path_label)

        # gauge beside the score bars when there is room, above them when the panel is narrow (see resizeEvent)
        self.summary = QBoxLayout(QBoxLayout.Direction.LeftToRight)
        self.summary.setSpacing(12)
        self.gauge = ScoreGauge()
        self.bars = ExpandableBreakdown()
        self.summary.addWidget(self.gauge, 0, Qt.AlignmentFlag.AlignHCenter)
        self.summary.addWidget(self.bars, 1)
        layout.addLayout(self.summary)

        self.tabs = ArrowTabs()                          # one line; « » move it sideways when the names do not all fit
        self.findings = _text_view()
        self.details = _text_view()
        self.pe_chart = SectionChart()
        self.pe_text = _text_view()
        pe_page = QWidget()
        pe_layout = QVBoxLayout(pe_page)
        pe_note = QLabel("Entropy per section (red = likely packed/encrypted)")
        pe_note.setWordWrap(True)            # unwrapped it needed 383 px and forced the analysis panel wider than its column
        pe_layout.addWidget(pe_note)
        pe_layout.addWidget(self.pe_chart)
        pe_layout.addWidget(self.pe_text, 1)
        self.iocs = _text_view()
        self.yara = QTableWidget(0, 4)
        self.yara.setHorizontalHeaderLabels(["Rule", "Severity", "ATT&CK", "Description"])
        _fit_table(self.yara)
        motion.fast_scrolling(self.yara)
        self.yara.verticalHeader().setVisible(False)
        self.yara.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.raw = _raw_json_view()
        self.similar_view = _text_view()
        self.explain_view = ExplainView()
        self.attack = QTableWidget(0, 5)
        self.attack.setHorizontalHeaderLabels(["ID", "Technique", "Tactic", "Source", "Evidence"])
        _fit_table(self.attack)
        self.attack.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.attack.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        motion.fast_scrolling(self.attack)
        self.attack.verticalHeader().setVisible(False)
        self.attack.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.attack_note = QLabel("Capabilities found in the file, not observed behaviour. Sources: yara (rule match), "
                                  "imports, strings, structure.")
        self.attack_note.setObjectName("muted")
        self.attack_note.setWordWrap(True)
        self.export_layer = QPushButton("Export ATT&&CK Navigator layer")
        self.export_layer.clicked.connect(self._export_layer)
        attack_page = QWidget()
        attack_layout = QVBoxLayout(attack_page)
        attack_layout.setContentsMargins(0, 4, 0, 0)
        attack_layout.addWidget(self.attack_note)
        attack_layout.addWidget(self.attack, 1)
        attack_layout.addWidget(self.export_layer, 0, Qt.AlignmentFlag.AlignLeft)
        self._raw_dirty = False
        self._explain_dirty = False
        # These controls own their wheel events, so the outer detail-panel smoother cannot
        # see them. Give every scrollable tab the same easing as the surrounding panel.
        self._tab_wheels = [motion.SmoothWheel(widget) for widget in (
            self.findings, self.details, self.pe_text, self.iocs, self.yara,
            self.raw, self.similar_view, self.explain_view, self.attack,
        )]
        for widget, name in ((self.findings, "Findings"), (self.explain_view, "Explain"), (attack_page, "ATT&CK"),
                             (self.details, "File & hashes"), (self.similar_view, "Similar files"),
                             (pe_page, "PE structure"), (self.iocs, "Strings & IOCs"), (self.yara, "YARA"),
                             (self.raw, "Raw JSON")):
            self.tabs.addTab(widget, name)
        self.tabs.currentChanged.connect(lambda _i: self._render_lazy_tabs())
        layout.addWidget(self.tabs, 1)

        # act on the file where you are looking at it
        actions = FlowLayout(spacing=8)
        self.btn_trust, self.btn_quarantine, self.btn_folder = QPushButton("Trust"), QPushButton("Quarantine"), QPushButton("Open folder")
        self.btn_delete = QPushButton("Delete")
        self.btn_quarantine.setObjectName("danger")
        self.btn_delete.setObjectName("danger")
        self.btn_delete.clicked.connect(lambda: self._report and self.delete_requested.emit(self._report))
        self.btn_trust.clicked.connect(self._trust)
        self.btn_quarantine.clicked.connect(lambda: self._report and self.quarantine_requested.emit(self._report))
        self.btn_folder.clicked.connect(lambda: self._report and self.folder_requested.emit(self._report.get("file", "")))
        for button in (self.btn_trust, self.btn_quarantine, self.btn_delete, self.btn_folder):
            actions.addWidget(button)
        layout.addLayout(actions)

        self.export_row = QWidget()
        buttons = FlowLayout(self.export_row, spacing=8)
        for text, handler in (("Export JSON", lambda: self._export("json")), ("Export HTML report", lambda: self._export("html")),
                              ("Copy SHA-256", self._copy_hash)):
            button = QPushButton(text)
            button.clicked.connect(handler)
            buttons.addWidget(button)
        more = QPushButton("More exports")
        menu = QMenu(more)
        for text, kind in (("PDF report", "pdf"), ("IOC list (CSV)", "csv"), ("STIX 2.1 bundle", "stix")):
            menu.addAction(text).triggered.connect(lambda _checked=False, k=kind: self._export_more(k))
        more.setMenu(menu)
        buttons.addWidget(more)
        layout.addWidget(self.export_row)

        self._action_buttons = [self.btn_trust, self.btn_quarantine, self.btn_delete, self.btn_folder]
        self._actions_on = True
        self.tabs.setMinimumHeight(360)                  # the page scrolls, so the tabs keep a readable height instead of being squeezed
        scroll = self.scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)      # a thin bar shows when the analysis is taller than the panel
        scroll.viewport().setAutoFillBackground(False)
        scroll.setWidget(page)
        self._wheel = motion.SmoothWheel(scroll)
        self.stack.addWidget(scroll)
        self._apply_mode()

    def resizeEvent(self, event):  # noqa: N802 - Qt name
        super().resizeEvent(event)
        wide = self.width() >= 560
        want = QBoxLayout.Direction.LeftToRight if wide else QBoxLayout.Direction.TopToBottom
        if self.summary.direction() != want:
            self.summary.setDirection(want)

    def set_actions_visible(self, visible):
        """Trust / Quarantine / Delete / Open folder and the export buttons. The Scan page shows them under its results,
        so its side panel leaves them out; the pop-up and the History page keep them."""
        self._actions_on = bool(visible)
        for button in self._action_buttons:
            button.setVisible(self._actions_on)
        self.export_row.setVisible(self._actions_on and self._mode == "pro")

    def set_mode(self, mode):
        """"basic": verdict, plain reasons, next steps and the actions. "pro": adds hashes, signature details,
        score breakdown, PE structure, strings, YARA, ATT&CK, Explain and raw JSON."""
        mode = mode if mode in ("basic", "pro") else "basic"
        if mode != self._mode:
            self._mode = mode
            self._apply_mode()
            if self._report is not None:
                self._refresh_mode_text()

    def _apply_mode(self):
        motion.cancel_page_transition(self.tabs._stack)
        pro = self._mode == "pro"
        self.bars.setVisible(pro)
        self.export_row.setVisible(pro and self._actions_on)
        self.tabs.set_bar_visible(pro)
        for index in range(1, self.tabs.count()):         # tab 0 is Findings, the only one the basic view shows
            self.tabs.setTabVisible(index, pro)
        if not pro:
            self.tabs.setCurrentIndex(0, animate=False)

    def _refresh_mode_text(self):
        info = viewmodel.row_info(self._report)
        context = viewmodel.context_lines(self._report)
        self.path_label.setText(info["path"] + ("\n" + "  \u00b7  ".join(context) if context and self._mode == "pro" else ""))
        self.findings.setPlainText(viewmodel.format_findings(self._report) if self._mode == "pro" else
                                   viewmodel.format_basic(self._report))

    def clear(self):
        self._report = None
        self.stack.setCurrentIndex(0)

    def show_report(self, report):
        self._report = report
        info = viewmodel.row_info(report)
        risk = report["risk_assessment"]
        self.title.setText(info["filename"])
        self.badge.set_verdict(risk["verdict"])
        context = viewmodel.context_lines(report)
        self.path_label.setText(info["path"] + ("\n" + "  \u00b7  ".join(context) if context and self._mode == "pro" else ""))
        self.gauge.set_value(risk["score"], risk["max_score"], risk["verdict"])
        self.bars.set_details(viewmodel.breakdown_details(report))
        self.findings.setPlainText(viewmodel.format_findings(report) if self._mode == "pro" else viewmodel.format_basic(report))
        self.details.setPlainText(viewmodel.format_file_details(report))
        self.pe_chart.set_sections((report.get("pe_analysis") or {}).get("sections"))
        self.pe_text.setPlainText(viewmodel.format_pe_text(report))
        self.iocs.setPlainText(viewmodel.format_ioc_text(report))
        rows = viewmodel.yara_rows(report)
        self.yara.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, value in enumerate(row):
                self.yara.setItem(r, c, QTableWidgetItem(str(value)))
        attack_rows = viewmodel.attack_rows(report)
        self.attack.setRowCount(len(attack_rows))
        for r, row in enumerate(attack_rows):
            for c, value in enumerate(row):
                self.attack.setItem(r, c, QTableWidgetItem(str(value)))
        self.attack.resizeRowsToContents()
        self.yara.resizeRowsToContents()
        self.export_layer.setEnabled(bool(attack_rows))
        self._raw_dirty = True                 # pretty-printing a big report is slow: only do it if the tab is open
        self._similar_dirty = True             # comparing against the history is done when the tab is opened
        self._explain_dirty = True             # likewise: the Explain cards are built when the tab is first opened
        self._render_lazy_tabs()
        self.btn_trust.setEnabled(bool((report.get("hashes") or {}).get("sha256")))
        self.stack.setCurrentIndex(1)

    def _trust(self):
        if self._report:
            self.trust_requested.emit(((self._report.get("hashes") or {}).get("sha256")) or "",
                                      viewmodel.row_info(self._report)["filename"])

    def _render_lazy_tabs(self):
        if self._explain_dirty and self._report is not None and self.tabs.currentWidget() is self.explain_view:
            self.explain_view.set_content(explain.explain_report(self._report))
            self._explain_dirty = False
        if self._similar_dirty and self._report is not None and self.tabs.currentWidget() is self.similar_view:
            self.similar_view.setPlainText(viewmodel.format_similar(self._similar(), self._report))
            self._similar_dirty = False
        self._render_raw_if_needed()

    def _similar(self):
        if not self._report or not self.similar_provider:
            return []
        try:
            return self.similar_provider(self._report) or []
        except Exception:                                   # a history problem must never break the details view
            return []

    def _export_layer(self):
        if not self._report:
            return
        stem = viewmodel.row_info(self._report)["filename"]
        path, _ = QFileDialog.getSaveFileName(self, "Export ATT&CK Navigator layer", "{}-attack-layer.json".format(stem),
                                              "JSON (*.json)")
        if not path:
            return
        try:
            count = exporters.export_navigator_layer(self._report, path)
        except OSError as exc:
            QMessageBox.warning(self, "Export failed", str(exc))
            return
        QMessageBox.information(self, "Layer saved", "{} technique(s) saved.\nOpen it at "
                                "mitre-attack.github.io/attack-navigator (Open Existing Layer > Upload).".format(count))

    def _render_raw_if_needed(self):
        if self._raw_dirty and self._report is not None and self.tabs.currentWidget() is self.raw:
            self.raw.setPlainText(json.dumps(self._report, indent=2, default=str))
            self._raw_dirty = False

    def _export(self, kind):
        if not self._report:
            return
        stem = viewmodel.row_info(self._report)["filename"]
        flt = "JSON (*.json)" if kind == "json" else "HTML (*.html)"
        path, _ = QFileDialog.getSaveFileName(self, "Export report", "{}.{}".format(stem, kind), flt)
        if not path:
            return
        try:
            if kind == "json":
                exporters.export_json(self._report, path)
            else:
                exporters.export_html(self._report, path, similar=self._similar())
        except OSError as exc:
            QMessageBox.warning(self, "Export failed", str(exc))

    def _export_more(self, kind):
        if not self._report:
            return
        stem = viewmodel.row_info(self._report)["filename"]
        titles = {"pdf": ("PDF report", "{}.pdf", "PDF (*.pdf)"), "csv": ("IOC list", "{}-iocs.csv", "CSV (*.csv)"),
                  "stix": ("STIX bundle", "{}-stix.json", "JSON (*.json)")}
        title, name, flt = titles[kind]
        path, _ = QFileDialog.getSaveFileName(self, "Export " + title, name.format(stem), flt)
        if not path:
            return
        try:
            if kind == "pdf":
                from ryzage_gui.core import pdfexport
                pdfexport.export_pdf(self._report, path, similar=self._similar())
                QMessageBox.information(self, "Report saved", "PDF report saved.")
            elif kind == "csv":
                count = exporters.export_iocs_csv(self._report, path)
                QMessageBox.information(self, "Saved", "{} indicator(s) saved.".format(count))
            else:
                count = exporters.export_stix(self._report, path)
                QMessageBox.information(self, "Saved", "STIX 2.1 bundle with {} indicator(s) saved.".format(count))
        except (OSError, RuntimeError) as exc:
            QMessageBox.warning(self, "Export failed", str(exc))

    def _copy_hash(self):
        sha = ((self._report or {}).get("hashes") or {}).get("sha256")
        if sha:
            QApplication.clipboard().setText(sha)


class DetailOverlay(QWidget):
    """Full analysis popup layered over the app instead of opening a separate window."""

    def __init__(self, host):
        super().__init__(host)
        self._host = host
        self.setObjectName("analysisOverlay")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 24, 24, 24)
        outer.addStretch(1)

        self.card = QFrame()
        self.card.setObjectName("analysisPopup")
        card_layout = QVBoxLayout(self.card)
        card_layout.setContentsMargins(14, 10, 14, 14)
        card_layout.setSpacing(8)

        header = QHBoxLayout()
        self.title = ElidedLabel(mode=Qt.TextElideMode.ElideMiddle)
        self.title.setObjectName("h2")
        close = QPushButton("Close")
        close.setObjectName("primary")
        close.clicked.connect(self.hide)
        header.addWidget(self.title, 1)
        header.addWidget(close)
        card_layout.addLayout(header)

        self.panel = DetailPanel(self.card)
        card_layout.addWidget(self.panel, 1)
        outer.addWidget(self.card, 0, Qt.AlignmentFlag.AlignHCenter)
        outer.addStretch(1)

        self._size_to_host()
        self._host.installEventFilter(self)
        self.hide()

    def show_report(self, report):
        stream = getattr(self._host.window(), "stream", None)
        if stream is not None:
            stream.set_overlay_active(True)
        self.title.setText("Analysis: {}".format(viewmodel.row_info(report)["filename"]))
        self.panel.show_report(report)
        self._size_to_host()
        self.show()
        self.raise_()
        self.setFocus(Qt.FocusReason.PopupFocusReason)

    def hideEvent(self, event):  # noqa: N802 - Qt name
        stream = getattr(self._host.window(), "stream", None)
        if stream is not None:
            stream.set_overlay_active(False)
        super().hideEvent(event)

    def _size_to_host(self):
        available = self._host.rect().adjusted(24, 24, -24, -24).size()
        width, height = max(1, available.width()), max(1, available.height())
        self.setGeometry(self._host.rect())
        self.card.setFixedSize(min(1160, width), min(860, height))

    def eventFilter(self, obj, event):  # noqa: N802 - Qt name
        if obj is self._host and event.type() == QEvent.Type.Resize:
            self._size_to_host()
        return False

    def mousePressEvent(self, event):  # noqa: N802 - Qt name
        if event.button() == Qt.MouseButton.LeftButton and not self.card.geometry().contains(event.position().toPoint()):
            self.hide()
            event.accept()
            return
        super().mousePressEvent(event)

    def keyPressEvent(self, event):  # noqa: N802 - Qt name
        if event.key() == Qt.Key.Key_Escape:
            self.hide()
            event.accept()
            return
        super().keyPressEvent(event)


class TechniqueDialog(QWidget):
    """In-window drill-down for one ATT&CK technique and its matching scan results."""
    scan_requested = Signal(int)

    def __init__(self, host):
        super().__init__(host)
        self._host = host
        self.setObjectName("techniqueOverlay")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 24, 24, 24)
        outer.addStretch(1)
        self.card = QFrame()
        self.card.setObjectName("analysisPopup")
        self.card.setMinimumSize(540, 360)
        self.card.setMaximumSize(900, 720)
        layout = QVBoxLayout(self.card)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)
        header = QHBoxLayout()
        self.title = QLabel("MITRE ATT&CK")
        self.title.setObjectName("h2")
        close = QPushButton("Close")
        close.clicked.connect(self.hide)
        header.addWidget(self.title, 1)
        header.addWidget(close)
        layout.addLayout(header)
        self.head = QLabel("")
        self.head.setObjectName("techniqueSummary")
        self.head.setWordWrap(True)
        layout.addWidget(self.head)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["File", "Verdict", "Score", "Scanned"])
        _fit_table(self.table)
        motion.fast_scrolling(self.table)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table, 1)
        buttons = QHBoxLayout()
        mitre = QPushButton("Open on attack.mitre.org")
        mitre.clicked.connect(self._open_mitre)
        self.mitre = mitre
        close_bottom = QPushButton("Close")
        close_bottom.clicked.connect(self.hide)
        buttons.addWidget(mitre)
        buttons.addStretch(1)
        buttons.addWidget(QLabel("Double-click a file for its analysis"))
        buttons.addWidget(close_bottom)
        layout.addLayout(buttons)
        outer.addWidget(self.card, 0, Qt.AlignmentFlag.AlignHCenter)
        outer.addStretch(1)
        self.table.cellDoubleClicked.connect(self._open_row)
        self._host.installEventFilter(self)
        self._technique_id = ""
        self.hide()

    def show_technique(self, technique_id, scans):
        stream = getattr(self._host.window(), "stream", None)
        if stream is not None:
            stream.set_overlay_active(True)
        self._technique_id = str(technique_id)
        tactics = ", ".join(attack.technique_tactics(technique_id)) or "unknown tactic"
        self.title.setText("{} - {}".format(technique_id, attack.technique_name(technique_id)))
        self.head.setText("<b>{}  {}</b><br>Tactic: {}<br>{} scanned file(s) in your history mapped to this technique. "
                          "A mapping is a lead to check, not proof of behaviour.".format(
                              technique_id, attack.technique_name(technique_id), tactics, len(scans)))
        self.table.setRowCount(len(scans))
        for row, scan in enumerate(scans):
            values = (viewmodel.display_text(scan.get("filename")), viewmodel.short_verdict(scan.get("verdict") or ""),
                      str(scan.get("score", "")), viewmodel.relative_time(scan.get("scanned_at")))
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col == 0:
                    item.setData(Qt.ItemDataRole.UserRole, scan.get("id"))
                    item.setToolTip(scan.get("path") or "")
                self.table.setItem(row, col, item)
        self.setGeometry(self._host.rect())
        available = self._host.rect().adjusted(24, 24, -24, -24).size()
        self.card.setFixedSize(min(760, max(1, available.width())), min(600, max(1, available.height())))
        self.show()
        self.raise_()
        self.setFocus(Qt.FocusReason.PopupFocusReason)

    def hideEvent(self, event):  # noqa: N802 - Qt name
        stream = getattr(self._host.window(), "stream", None)
        if stream is not None:
            stream.set_overlay_active(False)
        super().hideEvent(event)

    def _open_mitre(self):
        QDesktopServices.openUrl(QUrl("https://attack.mitre.org/techniques/{}/".format(
            self._technique_id.replace(".", "/"))))
    def eventFilter(self, obj, event):  # noqa: N802 - Qt name
        if obj is self._host and event.type() == QEvent.Type.Resize:
            self.setGeometry(self._host.rect())
        return False

    def mousePressEvent(self, event):  # noqa: N802 - Qt name
        if event.button() == Qt.MouseButton.LeftButton and not self.card.geometry().contains(event.position().toPoint()):
            self.hide()
            event.accept()
            return
        super().mousePressEvent(event)

    def keyPressEvent(self, event):  # noqa: N802 - Qt name
        if event.key() == Qt.Key.Key_Escape:
            self.hide()
            event.accept()
            return
        super().keyPressEvent(event)

    def _open_row(self, row, _col):
        item = self.table.item(row, 0)
        scan_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        if scan_id is not None:
            self.scan_requested.emit(int(scan_id))
