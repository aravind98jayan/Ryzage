"""Main window: sidebar navigation and pages. The three-panel layout (menu, scan,
analysis) is used on the Scan page only; every other page gets the full width."""

import copy
import math
import os
import time

from PySide6.QtCore import QEvent, QPointF, QSize, Qt, QThread, QTimer, QUrl, Signal
from PySide6.QtGui import (
    QAction, QColor, QDesktopServices, QFont, QFontMetricsF, QGuiApplication, QKeySequence, QLinearGradient, QPainter,
    QPainterPath, QPalette,
)
from PySide6.QtWidgets import (
    QApplication, QButtonGroup, QDialog, QFrame, QHBoxLayout, QLabel, QMainWindow, QMessageBox,
    QPushButton, QScrollBar, QSizePolicy, QSplitter, QStackedWidget, QSystemTrayIcon, QToolButton,
    QVBoxLayout,
)

from ryzage_gui import __version__
from ryzage_gui.core import arrival, ipc, shellmenu, exclusions, hashlists, hold, messages, quarantine, updates, vaultcare, reveal, safefs, secrets, service, settings as settings_mod, trash, viewmodel
from ryzage_gui.core import paths as paths_mod
from ryzage_gui.core.monitor import MonitorManager, due_locations
from ryzage_gui.ui import dialogs, fonts as fonts_mod, motion, theme
from ryzage_gui.ui.detail import DetailOverlay, DetailPanel, TechniqueDialog
from ryzage_gui.ui.onboarding import OnboardingDialog
from ryzage_gui.ui.overlay import AboutOverlay, MessageOverlay
from ryzage_gui.ui.streambg import StreamRoot
from ryzage_gui.ui.pages import HistoryPage, ScanPage, SettingsPage, VaultPage, WatchPage
from ryzage_gui.ui.widgets import NoticeBar, ToggleSwitch, make_app_icon
from ryzage_gui.ui.workers import is_running, BackgroundTaskThread, DashboardThread, HashImportThread, HoldThread, ScanThread, UpdateCheckThread, UpdateDownloadThread, WatchBridge

def _tell(parent, message):
    """The follow-up information pop-up that confirms what just happened."""
    dialogs.information(parent, message["title"], message["text"])


def _plain(text):
    """File names go into message boxes, which render anything that looks like HTML. Make them inert and visible."""
    return viewmodel.display_text(text).replace("<", "\u2039").replace(">", "\u203a")


NAV = ("Scan", "Watch folders", "History", "Quarantine", "Settings")
PAGE_SCAN, PAGE_WATCH, PAGE_HISTORY, PAGE_VAULT, PAGE_SETTINGS = range(5)
SIDEBAR_WIDTH = 160                       # fixed; every page takes the rest of the window


class ClickableLabel(QLabel):
    clicked = Signal()

    def __init__(self, text, parent=None):
        super().__init__(text, parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setToolTip("About Ryzage")

    def mousePressEvent(self, event):  # noqa: N802 - Qt name
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
            event.accept()
            return
        super().mousePressEvent(event)

    def keyPressEvent(self, event):  # noqa: N802 - Qt name
        if event.key() in (Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.clicked.emit()
            event.accept()
            return
        super().keyPressEvent(event)


class AnimatedWordmark(ClickableLabel):
    """The Ryzage wordmark with a slow 3D light flow.

    The letters stay perfectly still. A short extruded edge slides from side
    to side as if a light were moving around the word, the face takes a little
    more of the theme accent, and a soft diagonal band of light glides across
    the letters. The timer runs only while the wordmark is visible and its
    window is active, so an idle or minimised window costs nothing.
    """

    FPS = 30
    DEPTH = 3
    FLOW_HZ = 0.55
    SWEEP_SECONDS = 3.6

    def __init__(self, text, parent=None):
        super().__init__(text, parent)
        self._phase = 0.0
        self._sweep = 0.30
        self._window = None
        self._timer = QTimer(self)
        self._timer.setTimerType(Qt.TimerType.CoarseTimer)
        self._timer.setInterval(max(16, int(round(1000 / self.FPS))))
        self._timer.timeout.connect(self._tick)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    # ---- sizing ------------------------------------------------------
    def sizeHint(self):  # noqa: N802 - Qt name
        metrics = QFontMetricsF(self.font())
        width = metrics.horizontalAdvance(self.text()) + 6
        height = metrics.height() + self.DEPTH + 6
        return QSize(int(math.ceil(width)), int(math.ceil(height)))

    def minimumSizeHint(self):  # noqa: N802 - Qt name
        return self.sizeHint()

    # ---- animation ---------------------------------------------------
    def showEvent(self, event):  # noqa: N802 - Qt name
        super().showEvent(event)
        self._attach_window()
        self._sync_timer()

    def hideEvent(self, event):  # noqa: N802 - Qt name
        self._timer.stop()
        super().hideEvent(event)

    def eventFilter(self, obj, event):  # noqa: N802 - Qt name
        if obj is self._window:
            kind = event.type()
            if kind == QEvent.Type.WindowActivate:
                self._sync_timer()
            elif kind == QEvent.Type.WindowDeactivate:
                self._timer.stop()
        return super().eventFilter(obj, event)

    def _attach_window(self):
        window = self.window()
        if window is None or window is self or window is self._window:
            return
        if self._window is not None:
            try:
                self._window.removeEventFilter(self)
            except RuntimeError:
                pass
        self._window = window
        window.installEventFilter(self)

    def _sync_timer(self):
        if not self.isVisible():
            self._timer.stop()
        elif not self._timer.isActive():
            self._timer.start()

    def _tick(self):
        if not self.isVisible() or (self._window is not None and not self._window.isActiveWindow()):
            self._timer.stop()
            return
        self._phase = (self._phase + 2.0 * math.pi * self.FLOW_HZ / self.FPS) % (2.0 * math.pi)
        self._sweep = (self._sweep + 1.0 / (self.FPS * self.SWEEP_SECONDS)) % 1.0
        self.update()

    # ---- painting ----------------------------------------------------
    @staticmethod
    def _mix(first, second, amount):
        """`amount` of `second` blended into `first` (0..1)."""
        return QColor(
            int(round(first.red() * (1 - amount) + second.red() * amount)),
            int(round(first.green() * (1 - amount) + second.green() * amount)),
            int(round(first.blue() * (1 - amount) + second.blue() * amount)),
        )

    def paintEvent(self, event):  # noqa: N802 - Qt name
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        font = self.font()
        text = self.text()
        available = max(1.0, self.width() - 2.0)
        metrics = QFontMetricsF(font)
        if metrics.horizontalAdvance(text) > available:
            # Not every system has Segoe UI; a wider fallback must not clip the name in the narrower bar.
            share = available / metrics.horizontalAdvance(text)
            font = QFont(font)
            if font.pixelSize() > 0:
                font.setPixelSize(max(9, int(font.pixelSize() * share)))
            else:
                font.setPointSizeF(max(6.5, font.pointSizeF() * share))
            metrics = QFontMetricsF(font)
        painter.setFont(font)
        colors = theme.colors()
        base = QColor(colors["text"])
        accent = QColor(colors["accent"])
        background = QColor(colors["panel"])
        edge = self._mix(self._mix(base, accent, 0.30), background, 0.55)

        width = metrics.horizontalAdvance(text)
        left = max(0.0, (self.width() - width) / 2.0) + 1.0
        baseline = (self.height() + metrics.ascent() - metrics.descent()) / 2.0 - self.DEPTH / 2.0
        path = QPainterPath()
        x = left
        for char in text:
            path.addText(QPointF(x, baseline), font, char)
            x += metrics.horizontalAdvance(char)

        # The 3D edge sways left and right and gets slightly deeper and shallower,
        # so the word looks lit from a slowly moving source instead of bobbing.
        sway = math.sin(self._phase)
        depth = self.DEPTH + 0.9 * math.sin(self._phase * 0.8)
        for layer in range(max(1, int(round(depth))), 0, -1):
            painter.save()
            painter.translate(layer * 0.55 * sway, layer)
            painter.fillPath(path, edge)
            painter.restore()

        # The face keeps a fixed baseline; only its colour flows from the text
        # colour into the theme accent and back again.
        bounds = path.boundingRect()
        accent_share = 0.30 + 0.16 * (0.5 + 0.5 * math.sin(self._phase * 0.7))
        face = QLinearGradient(0.0, bounds.top(), 0.0, bounds.bottom())
        top = base.lighter(112) if not theme.is_light() else base
        face.setColorAt(0.0, top)
        face.setColorAt(1.0, self._mix(base, accent, accent_share))
        painter.fillPath(path, face)

        # A soft diagonal band of light glides across the letters; clipping to
        # the glyphs keeps the highlight inside the text.
        centre = -0.25 + 1.50 * self._sweep
        band = 0.20
        glow = QLinearGradient((centre - band) * self.width(), 0.0,
                               (centre + band) * self.width(), self.height() * 0.6)
        if theme.is_light():
            highlight = accent.lighter(150)
            highlight.setAlpha(200)
        else:
            highlight = QColor(255, 255, 255, 215)
        glow.setColorAt(0.0, QColor(highlight.red(), highlight.green(), highlight.blue(), 0))
        glow.setColorAt(0.5, highlight)
        glow.setColorAt(1.0, QColor(highlight.red(), highlight.green(), highlight.blue(), 0))
        painter.save()
        painter.setClipPath(path)
        painter.fillRect(self.rect(), glow)
        painter.restore()


class MainWindow(QMainWindow):
    def __init__(self, settings, store):
        super().__init__()
        self.settings, self.store = settings, store
        self._closing = False               # set when the window is closing: late scan results must not touch the closed database
        self._hooked_scrollbars = set()
        self._page_index = 0
        self._theme_initialized = False
        self._no_hold = {}                  # sha256 -> time until which real-time protection leaves a restored file alone
        self._hold_threads = []
        self.scan_thread = None
        self.detail_popup = None
        self._dash_thread, self._dash_again = None, False
        self._detail_pending = None
        self._dash_timer = QTimer(self)                 # coalesces bursts of refresh requests into one
        self._dash_timer.setSingleShot(True)
        self._dash_timer.setInterval(200)
        self._dash_timer.timeout.connect(self._start_dashboard_build)
        self._detail_cooldown = QTimer(self)            # at most one detail-panel repaint per 400 ms during a batch
        self._detail_cooldown.setSingleShot(True)
        self._detail_cooldown.setInterval(400)
        self._detail_cooldown.timeout.connect(self._detail_cooldown_done)
        self._restored_names = []           # files that were scanned clean and put back: announced together
        self._restored_timer = QTimer(self)
        self._restored_timer.setSingleShot(True)
        self._restored_timer.setInterval(2500)
        self._restored_timer.timeout.connect(self._flush_restored)
        self._update_thread = self._download_thread = None
        self._external_paths = []               # files sent by a right-click scan, gathered for a moment and then scanned together
        self._external_timer = QTimer(self)
        self._external_timer.setSingleShot(True)
        self._external_timer.setInterval(700)
        self._external_timer.timeout.connect(self._run_external)
        self._queued_paths = []                 # asked for while a scan was running
        self._reminded = False
        if not self.settings.first_run_at:                # the 30-day update reminder counts from the first start
            self.settings.first_run_at = time.time()
            self._persist()
        self._recovered = arrival.recover(store)          # files that were waiting to be scanned when the app last closed
        self.monitor = MonitorManager(self._make_processor)
        self.bridge = WatchBridge(self)
        self.bridge.report_ready.connect(self._on_watch_report)

        self.setWindowTitle("Ryzage")
        self.setWindowIcon(make_app_icon())
        self.setMinimumSize(960, 560)
        # Fit the first window to the screen it opens on. 1380x860 is the preferred size, but a 1366x768 laptop
        # or a 1920x1080 screen at 150% must not get a window larger than the desktop.
        screen = QGuiApplication.primaryScreen()
        if screen is not None:
            available = screen.availableGeometry()
            self.resize(min(1380, max(960, available.width() - 40)),
                        min(860, max(560, available.height() - 60)))
        else:
            self.resize(1380, 860)

        root = self.stream = StreamRoot()                       # animated background; same object name "root" as before
        row = QHBoxLayout(root)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        self.sidebar = self._build_sidebar()
        row.addWidget(self.sidebar)

        self.scan_page = ScanPage(settings)
        self.watch_page = WatchPage(settings)
        self.history_page = HistoryPage(store)
        self.vault_page = VaultPage(store)
        self.settings_page = SettingsPage(settings)
        self.detail = DetailPanel()
        self.detail.set_actions_visible(False)         # the Scan page keeps its side panel for reading; the actions are in the queue and the details window
        self.detail.similar_provider = lambda report: self.store.similar_to(report)

        # Scan page = middle panel + analysis panel with a thin draggable divider
        self.scan_split = QSplitter(Qt.Orientation.Horizontal)
        self.scan_page.setMinimumWidth(340)          # 160 sidebar + 340 + 1 + 340 fits the 960 px window minimum
        self.detail.setMinimumWidth(340)
        self.stream.below_smooth.connect(lambda fps: self.statusBar().showMessage(
            "The background animation slowed to {} fps because the computer is busy (about 40 fps is needed to look smooth). "
            "It speeds up again by itself.".format(fps), 12000))
        self.stream.set_dim_widget(self.detail)                 # the stream is a touch quieter behind the analysis text
        self.scan_split.addWidget(self.scan_page)
        self.scan_split.addWidget(self.detail)
        self.scan_split.setStretchFactor(0, 1)           # fixed ratio: middle panel and analysis panel share the width equally
        self.scan_split.setStretchFactor(1, 1)
        self.scan_split.setChildrenCollapsible(False)
        self.scan_split.setHandleWidth(1)                # a hairline only; it cannot be dragged (see _lock_splitter)
        self.scan_split.handle(1).setEnabled(False)       # no dragging: the ratio between the panels is fixed
        self.scan_split.handle(1).setCursor(Qt.CursorShape.ArrowCursor)

        self.pages = QStackedWidget()
        for page in (self.scan_split, self.watch_page, self.history_page, self.vault_page, self.settings_page):
            self.pages.addWidget(page)
        row.addWidget(self.pages, 1)
        self.setCentralWidget(root)
        self.overlay = MessageOverlay(root)             # pop-ups that stay inside this window (the (i) button and the yes / no questions)
        self.about_overlay = AboutOverlay(root, (self.sidebar, self.pages), __version__)
        dialogs.set_overlay(self.overlay)

        self._build_menu()
        self._build_tray()
        self._wire()
        self._apply_view_mode()
        QTimer.singleShot(3000, self._vault_housekeeping)       # expired vault files, and the reminder, right after start
        QTimer.singleShot(5000, self._sync_background_task)
        QTimer.singleShot(0, self._init_stream)
        self._refresh_notices()
        self._hook_scrollbars()
        self._refresh_update_ui()
        put_back, stuck = self._recovered
        if put_back or stuck:
            self.statusBar().showMessage("{} file(s) that were waiting to be scanned when Ryzage last closed {}.".format(
                put_back + stuck, "were put back in their folders" if not stuck else
                "could not all be put back: look in {}".format(paths_mod.arrival_dir())), 20000)
        else:
            self.statusBar().showMessage("Ready. Static analysis only: files are never executed.")

    # ---- construction -------------------------------------------------
    def _build_sidebar(self):
        bar = QFrame()
        bar.setObjectName("sidebar")
        bar.setFixedWidth(SIDEBAR_WIDTH)
        layout = QVBoxLayout(bar)
        layout.setContentsMargins(12, 16, 12, 12)
        layout.setSpacing(6)
        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(0, 0, 0, 0)
        brand_row.setSpacing(8)
        logo = AnimatedWordmark("Ryzage")
        logo.setObjectName("logo")
        logo.clicked.connect(self._show_about)
        logo_font = logo.font()
        logo_font.setFamily(fonts_mod.family())
        logo_font.setPixelSize(24)
        logo_font.setWeight(QFont.Weight.Bold)
        logo.setFont(logo_font)
        self.logo = logo
        tagline = QLabel("Static malware triage")
        tagline.setObjectName("tagline")
        tagline.setWordWrap(True)                     # the 160 px sidebar cannot show it on one line at every scale
        brand_row.addWidget(logo)
        brand_row.addStretch(1)
        layout.addLayout(brand_row)
        layout.addWidget(tagline)
        layout.addSpacing(14)
        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        for index, name in enumerate(NAV):
            button = QPushButton(name)
            button.setProperty("nav", True)
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            self.nav_group.addButton(button, index)
            layout.addWidget(button)
        self.nav_group.button(PAGE_SCAN).setChecked(True)
        layout.addSpacing(10)
        self.notice_bar = NoticeBar()
        self.notice_bar.dismissed.connect(self._dismiss_notice)
        self.notice_bar.setVisible(False)
        layout.addWidget(self.notice_bar)
        self.update_button = QPushButton("Update available")
        self.update_button.setObjectName("primary")
        self.update_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.update_button.setToolTip("A newer Ryzage version is on GitHub. Click to update or open the release page.")
        self.update_button.clicked.connect(self._offer_update)
        self.update_button.setVisible(False)
        layout.addWidget(self.update_button)
        layout.addStretch(1)
        view_row = QHBoxLayout()
        view_row.setSpacing(2)
        self.view_labels = {}
        self.view_switch = ToggleSwitch()
        self.view_switch.setToolTip("Switch between the Basic and Pro views")
        for mode, label in (("basic", "Basic"), ("pro", "Pro")):
            text = QPushButton(label)
            text.setObjectName("viewlabel")
            text.setFlat(True)
            text.setCursor(Qt.CursorShape.PointingHandCursor)
            text.clicked.connect(lambda _=False, m=mode: self._set_view_mode(m))
            self.view_labels[mode] = text
        self.view_switch.toggled.connect(lambda on: self._set_view_mode("pro" if on else "basic"))
        info = QToolButton()
        info.setText("i")
        info.setProperty("info", True)
        info.setCursor(Qt.CursorShape.PointingHandCursor)
        info.setToolTip("What the current view shows")
        info.clicked.connect(self._show_view_info)
        view_row.addWidget(self.view_labels["basic"])
        view_row.addWidget(self.view_switch)
        view_row.addWidget(self.view_labels["pro"])
        view_row.addStretch(1)
        view_row.addWidget(info)
        layout.addLayout(view_row)
        layout.addSpacing(8)
        self.theme_button = QPushButton("")
        self.theme_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.theme_button.setToolTip("Cycle through the available color themes (Ctrl+T)")
        self.theme_button.clicked.connect(self._toggle_theme)
        layout.addWidget(self.theme_button)
        layout.addSpacing(8)
        self.user_label = QLabel("")
        self.user_label.setObjectName("h2")
        self.user_label.setWordWrap(True)
        layout.addWidget(self.user_label)
        return bar

    def _build_menu(self):
        menu = self.menuBar()
        file_menu = menu.addMenu("&File")
        for text, shortcut, handler in (
            ("Open files...", QKeySequence.StandardKey.Open, self.scan_page._browse_files),
            ("Open folder...", "Ctrl+Shift+O", self.scan_page._browse_folder),
            ("Setup wizard...", "Ctrl+Shift+S", lambda: self.run_setup(first=False)),
            ("Quit", QKeySequence.StandardKey.Quit, self.close),
        ):
            action = QAction(text, self)
            action.setShortcut(shortcut)
            action.triggered.connect(handler)
            file_menu.addAction(action)
        view_menu = menu.addMenu("&View")
        toggle = QAction("Switch dark / light mode", self)
        toggle.setShortcut("Ctrl+T")
        toggle.triggered.connect(self._toggle_theme)
        view_menu.addAction(toggle)
        help_menu = menu.addMenu("&Help")
        about = QAction("About Ryzage", self)
        about.triggered.connect(self._show_about)
        help_menu.addAction(about)

    def _build_tray(self):
        self.tray = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(make_app_icon(), self)
            self.tray.setToolTip("Ryzage")
            self.tray.messageClicked.connect(self._bring_to_front)
            self.tray.show()

    def _wire(self):
        self.nav_group.idClicked.connect(self._switch_page)
        sp, dash = self.scan_page, self.scan_page.dashboard
        sp.drop.drag_active.connect(self.stream.set_drag_active)
        sp.scan_requested.connect(lambda paths, rec, vt: self._start_scan(paths, rec, vt, remember=True))
        sp.cancel_requested.connect(self._cancel_scan)
        sp.pause_requested.connect(self._pause_scan)
        sp.report_selected.connect(self.detail.show_report)
        sp.cleared.connect(self.detail.clear)          # clearing the session also clears the panel on the right
        dash.details_requested.connect(self._show_history_scan)
        dash.open_folder_requested.connect(self._open_folder)
        dash.copy_hash_requested.connect(lambda sha: QApplication.clipboard().setText(sha))
        dash.trust_requested.connect(self._trust)
        dash.quarantine_requested.connect(self._quarantine)
        dash.scan_requested.connect(lambda paths, inc: self._start_scan(paths, True, False, incremental=inc))
        dash.scan_folder_requested.connect(sp._browse_folder)
        dash.manage_protection.connect(lambda: self._go(PAGE_WATCH))
        dash.open_vault.connect(lambda: self._go(PAGE_VAULT))
        dash.attention_focus.connect(self._focus_attention)
        dash.history_requested.connect(self._show_history)
        dash.technique_requested.connect(self._show_technique)
        dash.trusted_requested.connect(lambda: (self._go(PAGE_VAULT), self.vault_page.show_tab(1)))
        dash.vt_requested.connect(lambda: self._go(PAGE_SETTINGS))
        dash.delete_requested.connect(self._delete_scan)
        dash.held_requested.connect(self._held_action)
        self.detail.delete_requested.connect(self._delete_report)
        self.detail.trust_requested.connect(self._trust)
        self.detail.quarantine_requested.connect(self._quarantine_report)
        self.detail.folder_requested.connect(self._open_folder)

        wp = self.watch_page
        wp.locations_edited.connect(self._locations_edited)
        wp.location_pause_toggled.connect(self._location_pause_toggled)
        wp.protection_toggled.connect(self._protection_toggled)
        wp.scan_now_requested.connect(lambda paths: self._start_scan(paths, True, False, incremental=True))
        wp.report_activated.connect(self._open_detail_dialog)
        wp.exclusions_edited.connect(self._exclusions_edited)
        service.configure(self.settings)

        hp = self.history_page
        hp.scan_activated.connect(lambda scan_id: self._open_detail_dialog(self.store.get(scan_id)))
        hp.trust_requested.connect(self._trust)
        hp.quarantine_requested.connect(self._quarantine)
        hp.open_folder_requested.connect(self._open_folder)
        hp.copy_hash_requested.connect(lambda sha: QApplication.clipboard().setText(sha) if sha else None)
        self.vault_page.restore_requested.connect(self._restore)
        self.vault_page.delete_requested.connect(self._delete_quarantined)
        self.vault_page.untrust_requested.connect(self._untrust)
        self.vault_page.import_requested.connect(self._import_hash_list)
        self.vault_page.remove_list_requested.connect(self._remove_hash_list)
        self.settings_page.settings_changed.connect(self._settings_changed)
        self.settings_page.setup_requested.connect(lambda: self.run_setup(first=False))
        self.settings_page.check_updates_requested.connect(lambda: self._check_updates(False))
        self.settings_page.update_now_requested.connect(self._update_now)
        self.settings_page.release_page_requested.connect(self._open_release_page)
        self.settings_page.context_menu_requested.connect(self._context_menu_toggled)

        self._opened_at = time.time()
        self.schedule_timer = QTimer(self)
        self.schedule_timer.setInterval(60_000)
        self.schedule_timer.timeout.connect(self._tick)
        self.schedule_timer.start()
        QTimer.singleShot(3000, self._tick)
        self._refresh_profile()
        self._apply_monitoring()
        self._refresh_dashboard()

    def _hook_scrollbars(self):
        """Scrolling repaints a whole page, so the stream waits while any scroll bar moves. Called again after page
        changes because some pages create their scroll bars only when first shown."""
        for bar in self.findChildren(QScrollBar):
            key = id(bar)
            if key not in self._hooked_scrollbars:
                self._hooked_scrollbars.add(key)
                bar.valueChanged.connect(lambda _=0: self.stream.soften(220))
                bar.destroyed.connect(lambda _=None, k=key: self._hooked_scrollbars.discard(k))

    # ---- navigation / theme ------------------------------------------
    def _go(self, index):
        self.nav_group.button(index).setChecked(True)
        self._switch_page(index)

    def _switch_page(self, index):
        previous = self._page_index
        changed = index != previous
        self._page_index = index
        if changed:
            motion.cancel_page_transition(self.pages)
            self._apply_page_theme(self.pages.widget(index))
        self.pages.setCurrentIndex(index)
        if changed:
            if index == PAGE_SCAN:
                self.scan_page.reset_scroll()      # opened from the menu: start at the top again
            elif index == PAGE_SETTINGS:
                self.settings_page.reload()        # discard unsaved edits: show what is actually saved
                self.settings_page.reset_scroll()
            motion.page_in(self.pages.widget(index), 1 if index > previous else -1)
        self.stream.invalidate_gaps()
        self._hook_scrollbars()
        if index == PAGE_SCAN:
            self._refresh_dashboard()
        elif index == PAGE_WATCH:
            self.watch_page.recolor()
        elif index == PAGE_HISTORY:
            self.history_page.refresh()
        elif index == PAGE_VAULT:
            self.vault_page.refresh()

    def apply_theme(self):
        from ryzage_gui.ui import indicators
        indicators.install()                           # tick boxes and radio rings survive every theme change
        theme.set_theme(self.settings.theme)
        motion.cancel_page_transition(self.pages)
        motion.cancel_page_transition(self.detail.tabs._stack)
        if self.detail_popup is not None:
            motion.cancel_page_transition(self.detail_popup.panel.tabs._stack)
        animations_enabled = motion.ENABLED
        motion.set_enabled(False)                      # skip motion filters while Qt repolishes every widget
        try:
            palette = QPalette(self.palette())
            palette.setColor(QPalette.ColorRole.Window, QColor(theme.colors()["bg"]))
            palette.setColor(QPalette.ColorRole.WindowText, QColor(theme.colors()["text"]))
            self.setPalette(palette)
            root = self.centralWidget()
            if root is not None:
                root.setPalette(palette)
                root.setAutoFillBackground(True)
            qss = theme.stylesheet()
            self.sidebar.setStyleSheet(qss)
            self._apply_page_theme(self.pages.currentWidget(), qss)
            for widget in (self.overlay, self.about_overlay, self.menuBar(), self.statusBar(),
                           getattr(self, "detail_popup", None), getattr(self, "technique_dialog", None)):
                if widget is not None:
                    widget.setStyleSheet(qss)
            self.theme_button.setText("Light mode" if not theme.is_light() else "Dark mode")
            if not self._theme_initialized:
                for index in range(self.pages.count()):
                    self._apply_page_theme(self.pages.widget(index), qss)
                self._theme_initialized = True
        finally:
            motion.set_enabled(animations_enabled)
            self.stream.invalidate_gaps()

    def _apply_page_theme(self, page, qss=None):
        """Apply styles to one page subtree so theme changes never repolish hidden pages."""
        if page is None:
            return
        qss = qss or theme.stylesheet()
        widgets = (self.scan_page, self.detail) if page is self.scan_split else (page,)
        for widget in widgets:
            if getattr(widget, "_ryzage_theme", None) != theme.current_name():
                widget.setStyleSheet(qss)
                widget._ryzage_theme = theme.current_name()

    def _toggle_theme(self):
        order = list(settings_mod.THEMES)
        self.settings.theme = order[(order.index(self.settings.theme) + 1) % len(order)] if self.settings.theme in order else order[0]
        self._persist()
        self.apply_theme()
        self._recolor()

    def _show_about(self):
        self.about_overlay.show()

    def _recolor(self):
        """Text colours are chosen when a row is built, so rebuild what is on screen for the new theme."""
        if self._page_index == PAGE_SCAN:
            self._refresh_dashboard()
            self.scan_page.recolor()
        elif self._page_index == PAGE_HISTORY:
            self.history_page.table.recolor()
        elif self._page_index == PAGE_WATCH:
            self.watch_page.recolor()
        elif self._page_index == PAGE_VAULT:
            self.vault_page.refresh()

    def _matcher(self):
        """The exclusion filter for the current settings (rebuilt only when the list changes)."""
        key = tuple(self.settings.exclusions)
        if getattr(self, "_matcher_key", None) != key:
            self._matcher_cache = exclusions.ExclusionMatcher(self.settings.exclusions)
            self._matcher_key = key
        return self._matcher_cache

    def _exclusions_edited(self, entries):
        self.settings.exclusions = exclusions.clean_exclusions(entries)
        self._persist()
        self.watch_page.set_exclusions(self.settings.exclusions)
        self._apply_monitoring(restart=True)         # running watchers pick up the new filter
        self.statusBar().showMessage("Exclusions updated: {} entries.".format(len(self.settings.exclusions)), 5000)

    def _stream_mode_wanted(self):
        """The background mode, unless RYZAGE_STREAM overrides it for this run."""
        forced = os.environ.get("RYZAGE_STREAM", "").strip().lower()
        return forced if forced in settings_mod.STREAM_MODES else self.settings.stream_mode

    def _init_stream(self):
        self.stream.set_mode(self._stream_mode_wanted())

    def _settings_changed(self, _settings):
        service.configure(self.settings)
        saved = self._persist()
        if self._stream_mode_wanted() != self.stream.mode:
            self.stream.set_mode(self._stream_mode_wanted())
        if theme.current_name() != self.settings.theme:          # saving must not swap the whole style sheet for nothing
            self.apply_theme()
        self._refresh_profile()
        self._apply_view_mode()
        self.vault_page.refresh()
        watch_settings = (self.settings.watch_vt, self.settings.max_size_mb, self.settings.alert_threshold)
        restart_watchers = watch_settings != getattr(self, "_watch_processor_settings", watch_settings)
        self._apply_monitoring(restart=restart_watchers)
        self._refresh_dashboard()
        self._sync_background_task()
        if saved:                      # a failed save keeps its own error message on screen
            self.statusBar().showMessage("Settings saved and applied.", 4000)

    def _persist(self):
        try:
            settings_mod.save(self.settings)
            return True
        except OSError as exc:
            self.statusBar().showMessage("Could not save settings: {}".format(exc), 8000)
            return False

    def _about(self):
        self._show_about()

    def _focus_attention(self):
        """Scroll the Scan page to the Needs attention queue."""
        queue = self.scan_page.dashboard.queue_widget
        queue.show()
        self._go(PAGE_SCAN)
        self.scan_page.scroll_to(queue)
        motion.fade_in(queue, 600)

    def _show_history(self, prefix, day):
        self._go(PAGE_HISTORY)
        self.history_page.apply_filter(prefix, day)

    def _show_technique(self, technique_id):
        if getattr(self, "technique_dialog", None) is None:
            self.technique_dialog = TechniqueDialog(self.stream)
            self.technique_dialog.setStyleSheet(theme.stylesheet())
            self.technique_dialog.scan_requested.connect(self._open_technique_scan)
        self.technique_dialog.show_technique(technique_id, self.store.scans_for_technique(technique_id))

    def _open_technique_scan(self, scan_id):
        self.technique_dialog.hide()
        self._open_detail_dialog(self.store.get(scan_id))

    def _open_detail_dialog(self, report):
        if not report:
            return
        if self.detail_popup is None:
            self.detail_popup = DetailOverlay(self.stream)
            self.detail_popup.setStyleSheet(theme.stylesheet())
            panel = self.detail_popup.panel
            panel.trust_requested.connect(self._trust)
            panel.quarantine_requested.connect(self._quarantine_report)
            panel.folder_requested.connect(self._open_folder)
            panel.delete_requested.connect(self._delete_report)
            panel.similar_provider = lambda r: self.store.similar_to(r)
            panel.set_mode(self.settings.view_mode)
        self.detail_popup.show_report(report)

    # ---- scanning ------------------------------------------------------
    def _start_scan(self, paths, recursive, use_vt, incremental=False, background=False, remember=False):
        """background: a scheduled scan must not pull the user away from the page they are on.
        remember: only a scan the user set up on the Scan page stores its checkbox choices; quick
        actions and scheduled scans pass fixed values and must not overwrite the saved preferences."""
        if is_running(self.scan_thread):
            self.statusBar().showMessage("A scan is already running.", 4000)
            return
        if use_vt:
            secrets.apply_to_environment()
            if not secrets.load_key():
                QMessageBox.information(self, "VirusTotal", "Add your VirusTotal API key in Settings first, "
                                        "or untick the VirusTotal option.")
                return
        if not background:
            self._go(PAGE_SCAN)
        if remember:
            self.settings.recursive, self.settings.use_vt = recursive, use_vt
            self._persist()
        self.scan_thread = ScanThread(paths, use_vt, self.settings.max_size_mb, recursive, self,
                                      skip=self._unchanged if incremental else None, is_excluded=self._matcher(),
                                      exclusions=self.settings.exclusions, incremental=incremental,
                                      os_trust=self.settings.verify_signature_trust)
        self.scan_thread.finished.connect(self._scan_thread_finished)
        self.scan_thread.file_started.connect(self.scan_page.set_progress)
        self.scan_thread.result.connect(self._on_result)
        self.scan_thread.file_failed.connect(self._on_failed)
        self.scan_thread.batch_done.connect(self._on_batch_done)
        self.scan_page.set_running(True)
        self.stream.set_busy(True)
        self.stream.invalidate_gaps()
        self.scan_thread.start(QThread.Priority.LowPriority)       # the window must always win over the scan

    def _scan_thread_finished(self):
        """Release the finished thread object (they were all kept alive as children of the window)."""
        thread = self.sender()
        self.stream.set_busy(False)
        if thread is not None and thread is self.scan_thread:
            self.scan_thread = None
        if thread is not None:
            thread.deleteLater()
        if self._queued_paths and not self._closing:
            QTimer.singleShot(300, self._run_queued)

    def _run_queued(self):
        if self._queued_paths and not is_running(self.scan_thread) and not self._closing:
            paths, self._queued_paths = self._queued_paths, []
            self._start_scan(paths, True, False)

    def external_request(self, paths, show=True):
        """A file or folder sent from Explorer's right-click menu (or a second start). Several arrive within a moment
        when many files are selected: they are gathered and scanned as one batch."""
        if self._closing:
            return
        if show:
            self._bring_to_front()
        paths = [p for p in ipc.decode(ipc.encode(paths))["paths"]]          # checked again: must exist and be absolute
        for path in paths:
            if path not in self._external_paths:
                self._external_paths.append(path)
        if self._external_paths:
            self._external_timer.start()

    def _run_external(self):
        paths, self._external_paths = self._external_paths, []
        if not paths:
            return
        self._bring_to_front()
        if is_running(self.scan_thread):
            self._queued_paths += [p for p in paths if p not in self._queued_paths]
            self.statusBar().showMessage("A scan is running. {} item(s) from the right-click menu will be scanned next.".format(len(paths)), 8000)
            return
        self.statusBar().showMessage("Scanning {} item(s) sent from the right-click menu ...".format(len(paths)), 6000)
        self._start_scan(paths, True, False)

    # ---- right-click menu --------------------------------------------------
    def _context_menu_toggled(self, on):
        ok, message = shellmenu.register() if on else shellmenu.unregister()
        actual = shellmenu.is_registered()
        self.settings.context_menu = bool(on) if ok else actual   # trust a successful apply; otherwise show reality
        self._persist()
        self.settings_page.set_context_menu_state(self.settings.context_menu)
        if ok:
            self.statusBar().showMessage(message, 8000)
        else:
            self.overlay.show_message("Right-click menu", message)

    def _cancel_scan(self):
        if is_running(self.scan_thread):
            self.scan_thread.pause(False)
            self.scan_thread.cancel()
            self.scan_page.set_message("Stopping after the current file...")
            self.scan_page.set_paused(False)

    def _pause_scan(self, paused):
        """Pause or resume the running scan. The file being analysed finishes first."""
        if not is_running(self.scan_thread):
            return
        self.scan_thread.pause(paused)
        self.stream.set_busy(not paused)
        self.scan_page.set_paused(paused)
        self.scan_page.set_message("Paused. The scan continues when you press Resume." if paused else "Resuming...")

    def _unchanged(self, path):
        stat = os.stat(path)
        return self.store.is_unchanged(path, stat.st_size, stat.st_mtime)

    def _remember(self, path):
        try:
            stat = os.stat(path)
            self.store.remember(path, stat.st_size, stat.st_mtime)
        except OSError:
            pass

    def _record(self, report):
        """Everything that must happen for every finished analysis."""
        hashlists.apply_known_good(self.store, report)       # may trust the file, so do it before alerts are decided
        self.store.add(report, limit=self.settings.history_limit)
        self._remember(report.get("file", ""))
        vt = report.get("virustotal") or {}
        if vt.get("checked") or vt.get("not_found"):      # a real API call was made
            self.store.record_vt_lookup()

    def _on_result(self, report):
        if self._closing:
            return                                              # the window is closing and the database is shut
        self.scan_page.add_report(report)
        self._record(report)
        self._show_latest(report)

    def _show_latest(self, report):
        """Leading-edge throttle: show the first result at once, then at most one repaint per cooldown."""
        if self._detail_cooldown.isActive():
            self._detail_pending = report
        else:
            self.detail.show_report(report)
            # rebuilding the panel takes ~0.4 s, so while a scan is running do it at most every 2 s
            self._detail_cooldown.setInterval(2000 if is_running(self.scan_thread) else 400)
            self._detail_cooldown.start()

    def _detail_cooldown_done(self):
        if self._detail_pending is not None:
            report, self._detail_pending = self._detail_pending, None
            self.detail.show_report(report)
            self._detail_cooldown.start()

    def _on_failed(self, path, message):
        self.statusBar().showMessage("Skipped {}: {}".format(os.path.basename(path), message), 8000)

    def _on_batch_done(self, summary):
        if self._closing:
            return
        self.stream.invalidate_gaps()
        self.scan_page.set_running(False)
        self.stream.set_busy(False)
        text = "Finished: {} analyzed, {} unchanged files skipped, {} failed{}.".format(
            summary["ok"], summary.get("skipped", 0), summary["failed"], " (cancelled)" if summary["cancelled"] else "")
        if summary.get("excluded"):
            text = text[:-1] + ", {} excluded.".format(summary["excluded"])
        if not summary["total"]:
            text = ("No files found to analyze ({} excluded).".format(summary["excluded"]) if summary.get("excluded")
                    else "No files found to analyze.")
        self.scan_page.set_message(text)
        self.statusBar().showMessage(text, 8000)
        self._refresh_dashboard()

    def _show_history_scan(self, scan_id):
        report = self.store.get(scan_id)
        if report:
            self.detail.show_report(report)

    # ---- dashboard actions --------------------------------------------
    def _refresh_dashboard(self):
        self._dash_timer.start()          # many triggers in a burst -> one build

    def _start_dashboard_build(self):
        if is_running(self._dash_thread):
            self._dash_again = True       # run once more when the current build ends
            return
        self._dash_thread = DashboardThread(self.store, copy.deepcopy(self.settings), self.monitor, self)
        self._dash_thread.ready.connect(self.scan_page.dashboard.refresh)
        self._dash_thread.finished.connect(self._dashboard_build_done)
        self._dash_thread.start()

    def _dashboard_build_done(self):
        thread = self.sender()
        if thread is not None and thread is self._dash_thread:
            self._dash_thread = None
        if thread is not None:
            thread.deleteLater()
        if self._dash_again:
            self._dash_again = False
            self._dash_timer.start()

    def _open_folder(self, path):
        ok, message = reveal.reveal(path)
        if not ok and path and os.path.isdir(os.path.dirname(os.path.abspath(path))):
            QDesktopServices.openUrl(QUrl.fromLocalFile(os.path.dirname(os.path.abspath(path))))      # fallback to Qt
            ok = True
        self.statusBar().showMessage(message, 6000 if ok else 9000)
        if not ok:
            QMessageBox.information(self, "Cannot open folder", message)

    def _trust(self, sha, filename):
        if not sha:
            return
        ask = messages.trust_confirm(_plain(filename))
        if dialogs.confirm(self, ask["title"], ask["text"], ask["yes"], ask["detail"]):          # No is the default button
            self.store.trust(sha, filename)
            self.vault_page.refresh()
            self._refresh_dashboard()
            _tell(self, messages.trust_done(_plain(filename)))
            self.statusBar().showMessage("Marked as trusted: {}".format(filename), 6000)

    # ---- delete (Recycle Bin / Trash) ---------------------------------
    def _delete_scan(self, scan_id):
        self._delete_report(self.store.get(scan_id))

    def _delete_report(self, report):
        if not report:
            return
        name = os.path.basename(report.get("file", ""))
        ask = messages.delete_confirm(_plain(name))
        if not dialogs.confirm(self, ask["title"], ask["text"], ask["yes"], ask["detail"]):
            return
        try:
            trash.move_to_bin(self.store, report)
        except trash.TrashError as exc:
            dialogs.warning(self, "Could not delete", str(exc))        # the file stays under Needs attention
            return
        self._refresh_dashboard()
        self.statusBar().showMessage("Deleted: {}".format(name), 6000)
        _tell(self, messages.delete_done(_plain(name), os.name == "nt"))

    # ---- files held by real-time protection ---------------------------
    def _held_action(self, action, qid):
        row = self.store.get_quarantine(qid)
        if not row:
            self._refresh_dashboard()
            return
        if action == "keep":
            self.store.set_held(qid, False)
            self.vault_page.refresh()
            self._refresh_dashboard()
            self.statusBar().showMessage("Kept in quarantine: {}".format(row["filename"]), 6000)
        elif action == "delete":
            self._delete_quarantined(qid)
        elif action == "trust":
            self._restore_and_trust(row)

    def _restore_and_trust(self, row):
        ask = messages.trust_confirm(_plain(row["filename"]), "It will be restored to {}.".format(
            _plain(os.path.dirname(row["original_path"]))))
        if not dialogs.confirm(self, ask["title"], ask["text"], ask["yes"], ask["detail"]):
            return
        was_trusted = self.store.is_trusted(row["sha256"])
        self.store.trust(row["sha256"], row["filename"])
        try:
            target = quarantine.restore(self.store, row["id"])
        except quarantine.QuarantineError as exc:
            if not was_trusted:
                self.store.untrust(row["sha256"])               # it could not be put back, so do not leave it trusted
            dialogs.warning(self, "Could not restore", str(exc))
            return
        self.vault_page.refresh()
        self._refresh_dashboard()
        self.statusBar().showMessage("Restored and trusted: {}".format(target), 8000)
        _tell(self, messages.trust_done(_plain(row["filename"])))

    def _import_hash_list(self, path):
        if is_running(getattr(self, "_import_thread", None)):
            self.statusBar().showMessage("A list is already being imported.", 4000)
            return
        self._import_thread = HashImportThread(self.store, path, self)
        self._import_thread.done.connect(self._hash_list_imported)
        self._import_thread.finished.connect(self._import_thread.deleteLater)
        self._import_thread.finished.connect(lambda t=self._import_thread: setattr(self, "_import_thread", None) if getattr(self, "_import_thread", None) is t else None)
        self.vault_page.set_import_status("Importing {} ...".format(os.path.basename(path)), busy=True)
        self._import_thread.start()

    def _hash_list_imported(self, source, added, error):
        self._import_thread = None
        if error:
            self.vault_page.set_import_status(error)
            QMessageBox.warning(self, "Import failed", error)
            return
        self.vault_page.set_import_status("Imported {:,} new hashes from {}. Files you scan from now on that match "
                                          "are trusted automatically.".format(added, source) if added else
                                          "{} contained no new hashes.".format(source))
        self.vault_page.refresh()
        self.statusBar().showMessage("Known-good list imported: {}".format(source), 6000)

    def _remove_hash_list(self, source):
        if dialogs.confirm(
                self, "Remove list?", "Remove the list '{}'?\n\nFiles it trusted automatically stop being trusted. "
                "Files you trusted yourself are not affected.".format(source), "Remove list"):
            removed = self.store.remove_known_good_source(source)
            self.vault_page.set_import_status("Removed {} ({:,} hashes).".format(source, removed))
            self.vault_page.refresh()
            self._refresh_dashboard()

    def _untrust(self, sha):
        for row in self.store.trusted_list():
            if row["sha256"] == sha and (row.get("note") or "").startswith("known-good: "):
                QMessageBox.information(
                    self, "Trusted by a list", "This file is trusted because it is on the known-good list '{}'.\n\n"
                    "Remove that list on the Known-good lists tab to stop trusting it.".format(row["note"][len("known-good: "):]))
                return
        self.store.untrust(sha)
        self.vault_page.refresh()
        self._refresh_dashboard()

    def _quarantine(self, scan_id):
        self._quarantine_report(self.store.get(scan_id))

    def _quarantine_report(self, report):
        if not report:
            return
        name = os.path.basename(report.get("file", ""))
        ask = messages.quarantine_confirm(_plain(name))
        if not dialogs.confirm(self, ask["title"], ask["text"], ask["yes"], ask["detail"]):
            return
        try:
            quarantine.quarantine_file(self.store, report)
        except quarantine.QuarantineError as exc:
            dialogs.warning(self, "Could not quarantine", str(exc))
            return
        self.vault_page.refresh()
        self._refresh_dashboard()
        self.statusBar().showMessage("Quarantined: {}".format(name), 6000)
        _tell(self, messages.quarantine_done(_plain(name), self.settings.vault_retention_days))

    def _restore(self, qid):
        row = self.store.get_quarantine(qid)
        if row:
            self._no_hold[row["sha256"]] = time.time() + 300      # real-time protection must not grab it straight back
        try:
            target = quarantine.restore(self.store, qid)
        except quarantine.QuarantineError as exc:
            dialogs.warning(self, "Could not restore", str(exc))
            return
        self.vault_page.refresh()
        self._refresh_dashboard()
        self.statusBar().showMessage("Restored to {}".format(target), 8000)
        _tell(self, {"title": "File restored", "text": "The file was restored to {}. It remains under Needs attention "
               "until you review it.".format(_plain(target))})

    def _delete_quarantined(self, qid):
        if not dialogs.confirm(self, "Delete permanently?",
                               "Permanently delete this quarantined file? This cannot be undone.", "Delete permanently"):
            return
        try:
            quarantine.delete_permanently(self.store, qid)
        except quarantine.QuarantineError as exc:
            dialogs.warning(self, "Could not delete", str(exc))
            return
        self.vault_page.refresh()
        self._refresh_dashboard()

    # ---- protection plan: real-time watchers, schedule, setup wizard ---
    def _make_processor(self, location):
        return service.engine.WatchProcessor(
            use_vt=self.settings.watch_vt, max_size_mb=self.settings.max_size_mb,
            alert_threshold=self.settings.alert_threshold, console_alerts=False, is_excluded=self._matcher(),
            on_report=lambda path, report: self.bridge.report_ready.emit(path, report),
            arrival=arrival.ArrivalGuard(self.store, no_hold=self._active_no_hold) if location.get("hold_new") else None)

    def _apply_monitoring(self, restart=False):
        if restart:
            self.monitor.stop_all()
        statuses = self.monitor.apply(self.settings.locations, self.settings.protection_enabled)
        self._watch_processor_settings = (self.settings.watch_vt, self.settings.max_size_mb,
                                          self.settings.alert_threshold)
        self.watch_page.set_protection(self.settings.protection_enabled)
        self.watch_page.set_locations(self.settings.locations, statuses)

    def _locations_edited(self, locations):
        before = {l["path"]: bool(l.get("hold_new")) for l in self.settings.locations}
        self.settings.locations = settings_mod.clean_locations(locations)
        self._persist()
        hold_changed = any(before.get(l["path"], False) != l["hold_new"] for l in self.settings.locations if l["path"] in before)
        self._apply_monitoring(restart=hold_changed)       # the hold switch is read when a watcher starts
        self._refresh_dashboard()

    def _location_pause_toggled(self, path):
        for loc in self.settings.locations:
            if loc["path"] == path:
                loc["paused"] = not loc.get("paused", False)
                self.statusBar().showMessage("{} {}".format("Paused" if loc["paused"] else "Resumed", path), 5000)
        self._persist()
        self._apply_monitoring()
        self._refresh_dashboard()

    def _protection_toggled(self, enabled):
        self.settings.protection_enabled = enabled
        self._persist()
        self._apply_monitoring()
        self._refresh_dashboard()
        self.statusBar().showMessage("All protection resumed." if enabled else "All protection paused.", 5000)

    SCHEDULE_GRACE_SECONDS = 600

    def _tick(self):
        if self._closing or self.store.closed:       # a window kept alive after its store closed must go quiet
            self.schedule_timer.stop()
            return
        self._apply_monitoring()            # revives watches that died (folder deleted, drive replugged)
        self._remind_about_updates()
        self._vault_housekeeping()
        self._refresh_dashboard()
        if not self.settings.protection_enabled or (is_running(self.scan_thread)):
            return
        now = time.time()
        fresh = False
        for loc in self.settings.locations:             # a location that was never scanned starts its timer now: the app
            if loc["path"] not in self.settings.last_runs:   # never begins scanning by itself the moment it opens
                self.settings.last_runs[loc["path"]] = now
                fresh = True
        if fresh:
            self._persist()
        if now - self._opened_at < self.SCHEDULE_GRACE_SECONDS:
            return                                       # and a scan that fell due while the app was closed waits a while too
        due = [loc for loc in due_locations(self.settings.locations, self.settings.last_runs, time.time(),
                                            self.settings.schedule_interval_seconds) if safefs.isdir(loc["path"])]
        if due:
            path = due[0]["path"]
            self.settings.last_runs[path] = time.time()
            self._persist()
            self.statusBar().showMessage("Scheduled scan: {}".format(path), 8000)
            self._start_scan([path], True, False, incremental=True, background=True)

    def run_setup(self, first=False):
        """Show the setup wizard. Returns True if the user finished it."""
        dialog = OnboardingDialog(self.settings, None if first else self, intro=first)
        dialog.setStyleSheet(theme.stylesheet())
        if dialog.exec() != QDialog.DialogCode.Accepted:
            dialog.deleteLater()                         # a finished dialog (and its ~100 widgets) must not stay behind
            return False
        s = self.settings
        old = {l["path"]: l for l in s.locations}
        s.user_name, s.locations = dialog.name(), settings_mod.clean_locations(dialog.locations())
        for loc in s.locations:
            before = old.get(loc["path"])
            loc["paused"] = before.get("paused", False) if before else False
            if before is not None:
                loc["hold_new"] = before.get("hold_new", False)         # a choice made on the Watch folders page is kept
        s.schedule_hours, s.onboarded = dialog.schedule_hours(), True
        value, unit = dialog.schedule_choice()
        s.schedule_value, s.schedule_unit, s.schedule_rev = value, unit, 1
        s.background_cleanup, s.background_asked = dialog.cleanup_allowed(), True      # the question was shown and answered
        paths = [loc["path"] for loc in s.locations if os.path.isdir(loc["path"])]
        if dialog.run_first_scan() and paths:
            for path in paths:                       # avoid an immediate duplicate scheduled scan
                s.last_runs[path] = time.time()
        self._persist()
        self._sync_background_task()                 # creates the task only if the user said yes in the wizard
        self._refresh_profile()
        self.settings_page.reload()
        self._apply_monitoring(restart=True)
        self._refresh_dashboard()
        if dialog.run_first_scan() and paths:
            QTimer.singleShot(400, lambda: self._start_scan(paths, True, False, incremental=True))
        dialog.deleteLater()
        return True

    def _refresh_profile(self):
        name = self.settings.user_name
        self.user_label.setText("Hello, {}".format(name) if name else "")

    def _active_no_hold(self):
        now = time.time()
        self._no_hold = {sha: until for sha, until in self._no_hold.items() if until > now}
        return set(self._no_hold)

    def _on_watch_report(self, path, report):
        if self._closing:
            return
        outcome = report.pop("_arrival", None)         # set when the file waited inside the app while it was scanned
        self.watch_page.add_report(report)
        self._record(report)
        if outcome is not None and self._arrival_outcome(path, report, outcome):
            self._refresh_dashboard()
            return
        risk = report["risk_assessment"]
        sha = (report.get("hashes") or {}).get("sha256")
        if risk["score"] >= self.settings.alert_threshold and not self.store.is_trusted(sha):
            if hold.skip_reason(self.store, self.settings, report, self._active_no_hold()) is None:
                self._start_hold(report)            # the alert is shown when the file has been moved
            else:
                self._alert(path, report)
        self._refresh_dashboard()

    def _arrival_outcome(self, path, report, outcome):
        """Announce what happened to a file that was held on arrival. Returns True when nothing more needs doing."""
        name = os.path.basename(path)
        if outcome["status"] == "restored":
            self._restored_names.append(name)
            self._restored_timer.start()
            return True
        if outcome["status"] == "held":
            QApplication.alert(self)
            verdict = viewmodel.short_verdict(report["risk_assessment"]["verdict"])
            self.statusBar().showMessage("Held: {} ({}) is in the vault. Choose what to do under Needs attention.".format(name, verdict), 15000)
            self._notify("Ryzage held a file", "{}  ({})\nIt was moved to the vault. Open Ryzage to keep it there, "
                         "restore and trust it, or delete it.".format(name, verdict), QSystemTrayIcon.MessageIcon.Warning, 15000)
            self.vault_page.refresh()
            return True
        self._alert(path, report, " - {}".format(outcome.get("message", "could not be put back")))      # failed
        return True

    def _flush_restored(self):
        names, self._restored_names = self._restored_names, []
        if not names or self._closing:
            return
        text = names[0] if len(names) == 1 else "{} files".format(len(names))
        self.statusBar().showMessage("Scanned clean and put back: {}".format(text), 8000)
        self._notify("Ryzage: scanned clean", "{}\nNo problems found. {} back in {}.".format(
            text, "It is" if len(names) == 1 else "They are", "its folder" if len(names) == 1 else "their folders"),
            QSystemTrayIcon.MessageIcon.Information, 6000)

    def _notify(self, title, text, icon=QSystemTrayIcon.MessageIcon.Information, ms=10000):
        """One place for desktop (tray) notifications; the 'notifications' setting switches them all off."""
        if self.settings.notifications and self.tray is not None and not self._closing:
            self.tray.showMessage(title, text, icon, ms)

    def _alert(self, path, report, extra=""):
        risk = report["risk_assessment"]
        self.statusBar().showMessage("ALERT: {} scored {} ({}){}".format(
            os.path.basename(path), risk["score"], viewmodel.short_verdict(risk["verdict"]), extra), 15000)
        QApplication.alert(self)
        if self.settings.notifications and self.tray is not None:
            self.tray.showMessage(
                "Ryzage: {} risk".format(viewmodel.short_verdict(risk["verdict"])),
                "{}\nScore {}/{}{}".format(os.path.basename(path), risk["score"], risk["max_score"], extra),
                QSystemTrayIcon.MessageIcon.Warning, 10000)

    def _start_hold(self, report):
        thread = HoldThread(self.store, copy.deepcopy(self.settings), report, self._active_no_hold(), self)
        thread.done.connect(self._hold_done)
        thread.finished.connect(lambda t=thread: self._hold_thread_finished(t))
        self._hold_threads.append(thread)
        thread.start()

    def _hold_thread_finished(self, thread):
        if thread in self._hold_threads:
            self._hold_threads.remove(thread)
        thread.deleteLater()

    def _hold_done(self, report, result):
        path = report.get("file", "")
        name = os.path.basename(path)
        if result["status"] == "held":
            QApplication.alert(self)
            self.statusBar().showMessage("Held: {} was moved to the vault. Choose what to do under Needs attention.".format(name), 15000)
            if self.settings.notifications and self.tray is not None:
                self.tray.showMessage("Ryzage held a file",
                                      "{}\nIt was moved to the vault. Open Ryzage to keep it there, restore and trust it, "
                                      "or delete it.".format(name), QSystemTrayIcon.MessageIcon.Warning, 15000)
        else:       # could not be moved (in use, changed, permissions): fall back to a normal alert, the user decides
            self._alert(path, report, " - could not be held: {}. Close it if it is open, then choose an action "
                                      "under Needs attention.".format(result["message"]))
        self.vault_page.refresh()
        self._refresh_dashboard()

    def _bring_to_front(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _vault_housekeeping(self):
        if self._closing or self.store.closed:       # a delayed start-up task must not touch a store that is already gone
            return
        """Move vault files past their time limit to the Recycle Bin and keep the sidebar banners up to date."""
        before = {n["id"] for n in self.store.notices()}
        result = vaultcare.run(self.store, self.settings.vault_retention_days)
        self._refresh_notices()
        fresh = [n for n in self.store.notices() if n["id"] not in before]
        if fresh and self.settings.notifications and self.tray is not None:
            self.tray.showMessage("Ryzage: quarantine", fresh[-1]["text"], QSystemTrayIcon.MessageIcon.Information, 12000)
        if result["binned"] or result["deleted"]:
            self.vault_page.refresh()
            self._refresh_dashboard()

    UPDATE_REMINDER_ID = -1

    def _refresh_notices(self):
        notices = list(self.store.notices())
        if updates.reminder_due(self.settings):
            notices.append({"id": self.UPDATE_REMINDER_ID, "text": "It has been over 30 days since you checked for updates. "
                            "Open Settings and press Check for updates."})
        self.notice_bar.set_notices(notices)

    def _dismiss_notice(self, notice_id):
        if notice_id == self.UPDATE_REMINDER_ID:
            self.settings.update_snooze_until = time.time() + updates.SNOOZE_DAYS * 86400      # ask again in a week
            self._persist()
        else:
            self.store.dismiss_notice(notice_id)
        self._refresh_notices()

    def _remind_about_updates(self):
        """Local clock only: no network. Once per run, a desktop notification as well as the sidebar notice."""
        if updates.reminder_due(self.settings):
            if not self._reminded:
                self._reminded = True
                self._notify("Ryzage: check for updates", "You have not checked for updates in over 30 days. "
                             "Open Settings > Updates to check.", QSystemTrayIcon.MessageIcon.Information, 12000)

    # ---- updates (the network is used only when the user presses a button) ----
    def _refresh_update_ui(self):
        found = self.settings.update_available
        if found and not updates.is_newer(found, __version__):       # the app was updated since the last check
            self.settings.update_available = self.settings.update_page = ""
            found = ""
            self._persist()
        self.update_button.setVisible(bool(found))
        self.update_button.setText("Update available: v{}".format(found) if found else "Update available")
        self.settings_page.show_update_state()

    def _check_updates(self, _unused=False):
        if is_running(self._update_thread) or is_running(self._download_thread):
            return
        self.settings_page.set_update_busy("Checking GitHub for a newer version ...")
        self._update_thread = UpdateCheckThread(__version__, self)
        self._update_thread.done.connect(self._update_checked)
        self._update_thread.finished.connect(self._update_thread.deleteLater)
        self._update_thread.start()

    def _update_checked(self, result):
        self._update_thread = None
        self.settings_page.set_update_busy("")
        if self._closing:
            return
        if not result.get("ok"):
            self.overlay.show_message("Could not check for updates", result.get("error", "Unknown problem."))
            return
        s = self.settings
        s.last_update_check, s.update_snooze_until = time.time(), 0.0
        s.update_available = result["version"] if result["newer"] else ""
        s.update_page = result["page"] if result["newer"] else ""
        self._latest = result
        self._persist()
        self._refresh_update_ui()
        self._refresh_notices()
        if result["newer"]:
            self._offer_update()
        else:
            if result.get("no_release"):
                self.overlay.show_message("No updates available", "No updates available at the moment.")
            else:
                self.overlay.show_message("You are up to date", "Ryzage {} is the latest version.".format(__version__))

    def _offer_update(self):
        s = self.settings
        if not s.update_available:
            return
        can_install = os.name == "nt"
        text = "Ryzage {} is available. You have {}.\n\n".format(s.update_available, __version__)
        if can_install:
            text += ("Update now downloads the installer from GitHub, checks it against the checksum published for it, and then "
                     "starts it. The app closes while it installs. Or open the release page to download it yourself.")
            labels = ["Update now", "Open release page", "Not now"]
        else:
            text += "Open the release page to download it. (One-click update is available on Windows.)"
            labels = ["Open release page", "Not now"]
        choice = self.overlay.choose("Update available", text, labels, default=len(labels) - 1)
        if choice < 0 or labels[choice] == "Not now":
            self.statusBar().showMessage("An update is available. Use \u201cUpdate available\u201d in the sidebar whenever you like.", 8000)
        elif labels[choice] == "Update now":
            self._update_now()
        else:
            self._open_release_page()

    def _open_release_page(self):
        page = self.settings.update_page or updates.PAGE_URL.format(updates.REPO)
        QDesktopServices.openUrl(QUrl(page))

    def _update_now(self):
        if is_running(self._update_thread) or is_running(self._download_thread):
            return
        latest = getattr(self, "_latest", None)
        if latest and latest.get("ok") and latest.get("newer") and latest.get("installer") and os.name == "nt":
            self._download_installer(latest["installer"])
            return
        if os.name != "nt":
            self._open_release_page()
            return
        # the installer details are not known yet (the update was found in an earlier session): ask GitHub once more, now
        self.settings_page.set_update_busy("Getting the update details from GitHub ...")
        self._update_thread = UpdateCheckThread(__version__, self)
        self._update_thread.done.connect(self._update_details)
        self._update_thread.finished.connect(self._update_thread.deleteLater)
        self._update_thread.start()

    def _update_details(self, result):
        self._update_thread = None
        self.settings_page.set_update_busy("")
        if not result.get("ok"):
            self.overlay.show_message("Could not start the update", result.get("error", "Unknown problem."))
        elif not result["newer"]:
            self._latest = result
            self.settings.update_available = self.settings.update_page = ""
            self._persist()
            self._refresh_update_ui()
            self.overlay.show_message("You are up to date", "Ryzage {} is the latest version.".format(__version__))
        elif not result.get("installer"):
            self.overlay.show_message("No installer on this release",
                                     "The release has no Windows installer the app can download. Use the release page instead.")
        else:
            self._latest = result
            self._download_installer(result["installer"])

    def _download_installer(self, installer):
        self.settings_page.set_update_busy("Downloading {} ...".format(installer["name"]))
        self._download_thread = UpdateDownloadThread(installer, self)
        self._download_thread.progress.connect(self._download_progress)
        self._download_thread.done.connect(self._download_done)
        self._download_thread.finished.connect(self._download_thread.deleteLater)
        self._download_thread.start()

    def _download_progress(self, got, total):
        text = "Downloading the update ... {}%".format(int(got * 100 / total)) if total else "Downloading the update ... {:.0f} MB".format(got / 1048576)
        self.statusBar().showMessage(text, 3000)

    def _download_done(self, path, error):
        self._download_thread = None
        self.settings_page.set_update_busy("")
        if self._closing:
            return
        if error:
            self.overlay.show_message("Update not installed", error)
            return
        choice = self.overlay.choose(
            "Ready to install", "The installer was downloaded and its checksum matches the one published on GitHub.\n\n"
            "Install now? Ryzage will close and the installer will start. Windows may show a warning because the "
            "installer is not code-signed.", ["Install now", "Later"], default=1)
        if choice == 0:
            try:
                os.startfile(path)                       # Windows only: this branch is never reached elsewhere
            except (OSError, AttributeError) as exc:
                self.overlay.show_message("Could not start the installer", "{}\n\nIt is saved here: {}".format(exc, path))
                return
            QTimer.singleShot(400, self.close)
        else:
            self.statusBar().showMessage("The verified installer is saved here: {}".format(path), 15000)

    def _sync_background_task(self):
        """Make the OS scheduled clean-up match Settings (off the window thread)."""
        if is_running(getattr(self, "_bg_thread", None)):
            return
        self._bg_thread = BackgroundTaskThread(self.settings.background_cleanup, self)
        self._bg_thread.done.connect(lambda ok, message: self.statusBar().showMessage(message, 6000) if not ok else None)
        self._bg_thread.finished.connect(self._bg_thread.deleteLater)
        self._bg_thread.finished.connect(lambda t=self._bg_thread: setattr(self, "_bg_thread", None) if getattr(self, "_bg_thread", None) is t else None)
        self._bg_thread.start()

    def _show_view_info(self):
        info = messages.view_info(self.settings.view_mode)
        # Both descriptions use the same width so switching between them never changes the card's shape; only the
        # height follows the amount of text, and the card stays wider than it is tall.
        self.overlay.show_message(info["title"], info["text"], preferred_width=560, max_width=620)

    def _set_view_mode(self, mode):
        if mode == self.settings.view_mode:
            self._apply_view_mode()                         # keeps the switch and labels in step with the setting
            return
        self.settings.view_mode = mode
        self._persist()
        self._apply_view_mode()
        self._refresh_dashboard()
        self.statusBar().showMessage("{} view".format("Pro" if mode == "pro" else "Basic"), 4000)

    def _apply_view_mode(self):
        mode = self.settings.view_mode
        self.view_switch.blockSignals(True)
        self.view_switch.setChecked(mode == "pro")
        self.view_switch.blockSignals(False)
        for key, label in self.view_labels.items():
            label.setProperty("active", key == mode)
            label.style().unpolish(label)
            label.style().polish(label)
        self.detail.set_mode(mode)
        if self.detail_popup is not None:
            self.detail_popup.panel.set_mode(mode)
        self.scan_page.dashboard.view_mode = mode
        self.vault_page.retention_days = self.settings.vault_retention_days

    def _apply_split_ratio(self):
        """Fixed ratio: the middle panel and the analysis panel share the width to the right of the sidebar equally.
        Nothing is saved or dragged; the ratio is re-applied whenever the window changes size."""
        total = self.scan_split.width() or max(0, self.width() - SIDEBAR_WIDTH - 4)
        if total <= 0:
            return
        middle = max(self.scan_page.minimumWidth(), min(total // 2, total - self.detail.minimumWidth()))
        self.scan_split.setSizes([middle, total - middle])

    def resizeEvent(self, event):  # noqa: N802 - Qt name
        super().resizeEvent(event)
        if getattr(self, "_split_applied", False):
            self._apply_split_ratio()

    def showEvent(self, event):  # noqa: N802 - Qt name
        super().showEvent(event)
        if not getattr(self, "_split_applied", False):
            self._split_applied = True
            QTimer.singleShot(0, self._apply_split_ratio)       # after the first layout pass, when the width is known

    # ---- lifecycle -----------------------------------------------------
    def closeEvent(self, event):
        self._closing = True
        self.hide()                          # the window disappears at once; cleanup happens behind it
        self.monitor.stop_all()
        if not self.store.closed:
            arrival.shutdown(self.store)        # files still waiting to be scanned go back to their folders now
        stuck = False
        for thread, limit in [(t, 5000) for t in list(self._hold_threads)] + [(self.scan_thread, 20000), (self._dash_thread, 3000), (getattr(self, "_import_thread", None), 3000),
                              (self.history_page._export_thread, 3000), (getattr(self, "_bg_thread", None), 5000),
                              (self._update_thread, 3000), (self._download_thread, 3000)]:
            if is_running(thread):
                if thread is self.scan_thread:
                    thread.pause(False)
                    thread.cancel()           # stops after the current file; a 100 MB file can take ~10 s
                if not thread.wait(limit):
                    stuck = True
        if self.tray is not None:
            self.tray.hide()
        if not self.store.closed:
            self.store.close()
        event.accept()
        if stuck:
            # Qt aborts the process ("QThread destroyed while running") if a worker is still busy at exit.
            # Settings are saved and the database is closed, so leave without running the destructors.
            os._exit(0)
