import os
import struct
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QPointF, QRect, Qt
from PySide6.QtGui import QColor, QImage, QMouseEvent, QPainter, QPalette, QWheelEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QLabel, QPushButton, QRadioButton, QStyle, QStyleOptionButton,
    QStyleOptionViewItem, QTableWidget, QToolButton, QWidget,
)

from ryzage_gui.core import dashboard as core_dashboard
from ryzage_gui.core import messages, settings
from ryzage_gui.core.history import HistoryStore
from ryzage_gui.ui import fonts, motion, theme
from ryzage_gui.ui.detail import DetailOverlay, DetailPanel, TechniqueDialog
from ryzage_gui.ui.main_window import MainWindow, PAGE_SCAN, PAGE_SETTINGS
from ryzage_gui.ui.onboarding import OnboardingDialog
from ryzage_gui.ui.overlay import AboutOverlay, MessageOverlay
from ryzage_gui.ui.pages import HistoryPage, ScanPage, SettingsPage, WatchPage
from ryzage_gui.ui.streambg import StreamRoot
from ryzage_gui.ui.widgets import ExplainView, VerdictBadge, make_app_icon
from tests.test_gui_dashboard import report


class UiRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        """Close windows left over from earlier tests. Without this, dozens of visible windows keep their animation
        and start-up timers running into the next test, which can crash the offscreen platform."""
        for widget in QApplication.topLevelWidgets():
            widget.close()
            widget.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.app.processEvents()

    def _explain_data(self):
        card = {
            "family": "powershell",
            "title": "PowerShell execution / obfuscation",
            "level": "Strong",
            "what": "PowerShell marker",
            "why": "It can run scripts.",
            "innocent": "Admin tools may use it.",
            "verify": ["Review the command."],
            "evidence": ["-EncodedCommand"],
        }
        return {"summary": [], "cards": [card, dict(card, family="network", title="Network IOC")]}

    def test_ryzage_logo_is_available_as_an_application_icon(self):
        icon = make_app_icon()
        self.assertFalse(icon.isNull())
        self.assertFalse(icon.pixmap(48, 48).isNull())

    def test_official_logo_is_transparent_and_packaged_in_multiple_icon_sizes(self):
        assets = os.path.join(os.path.dirname(__file__), "..", "ryzage_gui", "ui", "assets")
        image = QImage(os.path.join(assets, "ryzage-logo.png"))
        self.assertFalse(image.isNull())
        self.assertTrue(image.hasAlphaChannel())
        self.assertEqual(image.pixelColor(image.width() // 2, 0).alpha(), 0)

        with open(os.path.join(assets, "ryzage-logo.ico"), "rb") as icon:
            reserved, kind, count = struct.unpack("<HHH", icon.read(6))
            entries = [struct.unpack("<BBBBHHII", icon.read(16)) for _ in range(count)]
        self.assertEqual((reserved, kind), (0, 1))
        self.assertEqual(sorted(width or 256 for width, *_ in entries), [16, 24, 32, 48, 64, 128, 256])

    def test_ryzage_wordmark_uses_a_modern_sans_font_without_the_app_icon(self):
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        window = MainWindow(settings.Settings(), store)
        self.addCleanup(window.deleteLater)
        window.apply_theme()

        logo = next(label for label in window.findChildren(QLabel) if label.objectName() == "logo")
        self.assertEqual(logo.text(), "Ryzage")
        self.assertEqual(logo.font().family(), fonts.family())
        self.assertFalse(any(label.pixmap() and not label.pixmap().isNull()
                             for label in window.sidebar.findChildren(QLabel)))
        self.assertFalse(any(label.text().startswith("v") for label in window.sidebar.findChildren(QLabel)))

    def test_wordmark_opens_the_about_card_and_restores_blur(self):
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        window = MainWindow(settings.Settings(), store)
        self.addCleanup(window.deleteLater)
        window.apply_theme()
        window.show()
        self.app.processEvents()

        logo = next(label for label in window.findChildren(QLabel) if label.objectName() == "logo")
        QTest.mouseClick(logo, Qt.MouseButton.LeftButton)
        self.app.processEvents()

        about = window.about_overlay
        self.assertTrue(about.isVisible())
        self.assertFalse(about.isWindow())
        self.assertEqual(about.parentWidget(), window.centralWidget())
        self.assertIn("Version", " ".join(label.text() for label in about.findChildren(QLabel)))
        self.assertIn("github.com/aravind98jayan", about.findChild(QLabel, "aboutLinks").text())
        self.assertTrue(window.sidebar.graphicsEffect())
        QTest.keyClick(about, Qt.Key.Key_Escape)
        self.app.processEvents()
        self.assertFalse(about.isVisible())
        self.assertIsNone(window.sidebar.graphicsEffect())
        self.assertIsNone(window.pages.graphicsEffect())

    def test_sidebar_is_160_px_and_every_control_fits(self):
        """The owner asked for a bar 50 px narrower. Nothing inside it may clip at the minimum window size."""
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        window = MainWindow(settings.Settings(), store)
        self.addCleanup(window.deleteLater)
        window.apply_theme()
        window.resize(960, 640)
        window.show()
        self.app.processEvents()

        bar = window.sidebar
        self.assertEqual(bar.width(), 160)
        self.assertEqual((bar.minimumWidth(), bar.maximumWidth()), (160, 160))
        content = bar.contentsRect().width() - 24              # 12 px either side
        logo = next(label for label in bar.findChildren(QLabel) if label.objectName() == "logo")
        tagline = next(label for label in bar.findChildren(QLabel) if label.objectName() == "tagline")
        info = next(button for button in bar.findChildren(QToolButton) if button.text() == "i")
        controls = [logo, tagline, window.view_switch, info] + [
            button for button in bar.findChildren(QPushButton) if button.isVisible() and button.text()]
        for widget in controls:
            self.assertGreaterEqual(widget.geometry().x(), 12, type(widget).__name__)
            self.assertLessEqual(widget.geometry().x() + widget.width(), 12 + content, type(widget).__name__)

    def test_wordmark_uses_the_bundled_audiowide_face(self):
        path = os.path.join(fonts.FONT_DIR, fonts.FONT_FILE)
        self.assertEqual(fonts.FONT_FILE, "Audiowide-Regular.ttf")
        self.assertTrue(os.path.exists(path), path)
        self.assertGreater(os.path.getsize(path), 1000)
        licence = os.path.join(fonts.FONT_DIR, "licenses", "audiowide-OFL.txt")
        self.assertTrue(os.path.exists(licence), licence)
        self.assertEqual(fonts.family(), "Audiowide")
        self.assertFalse(hasattr(settings.Settings(), "logo_font"))       # the face is fixed branding, not a setting

    def test_settings_apply_only_when_saved(self):
        """Changing a Settings control must not touch the running app until Save settings is pressed."""
        from ryzage_gui.ui.main_window import PAGE_SETTINGS

        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        current = settings.Settings()
        window = MainWindow(current, store)
        self.addCleanup(window.deleteLater)
        self.addCleanup(window.close)
        window.apply_theme()
        window.resize(1380, 860)
        window.show()
        window.nav_group.button(PAGE_SETTINGS).click()
        self.app.processEvents()

        page = window.settings_page
        self.assertFalse(hasattr(page, "logo_font_box"))          # Audiowide is fixed branding, not a choice
        self.assertFalse(hasattr(page, "logo_preview"))
        self.assertEqual(window.logo.font().family(), fonts.family())

        running = window.stream.mode
        page.stream_box.setCurrentIndex(page.stream_box.findData("saver"))
        self.app.processEvents()
        self.assertEqual(window.stream.mode, running)             # nothing applied or previewed yet
        self.assertNotEqual(current.stream_mode, "saver")

        requested = []
        page.context_menu_requested.connect(requested.append)
        with mock.patch("ryzage_gui.ui.pages.shellmenu.register") as register, \
                mock.patch("ryzage_gui.ui.pages.shellmenu.unregister") as unregister, \
                mock.patch("ryzage_gui.ui.pages.shellmenu.is_registered", return_value=False):
            page.context_box.setChecked(True)
            self.app.processEvents()
            register.assert_not_called()
            unregister.assert_not_called()
            self.assertEqual(requested, [])                       # the switch is staged, not applied

            page.settings_changed.disconnect(window._settings_changed)   # saving is covered without restarting services
            page._save()
            self.assertEqual(current.stream_mode, "saver")
            self.assertEqual(requested, [True])

    def test_scan_panels_share_the_space_and_fit_at_the_minimum_size(self):
        """The two scan panels take the width right of the bar equally, and the page content never needs to be clipped."""
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        window = MainWindow(settings.Settings(), store)
        self.addCleanup(window.deleteLater)
        window.apply_theme()
        window.resize(960, 640)
        window.show()
        QTest.qWait(100)                                       # the split ratio is applied after the first layout pass

        sizes = window.scan_split.sizes()
        self.assertLessEqual(abs(sizes[0] - sizes[1]), 1)
        self.assertEqual(sum(sizes) + window.scan_split.handleWidth(), window.scan_split.width())
        window.resize(1800, 900)                              # enough room for the content on any platform font
        QTest.qWait(100)
        sizes = window.scan_split.sizes()
        self.assertLessEqual(abs(sizes[0] - sizes[1]), 1)       # still equal after a resize
        self.assertEqual(window.scan_page.area.widget().width(), window.scan_page.area.viewport().width())
        for index, page in enumerate((window.watch_page, window.history_page,
                                      window.vault_page, window.settings_page), start=1):
            window.nav_group.button(index).click()
            QTest.qWait(100)
            self.assertEqual(page.width(), window.pages.width())

    def test_drop_zone_text_fits_its_box(self):
        """The drop zone's hint was cut off at the bottom ("executed" half hidden) when the label was given its own
        size-hint width inside a wide box: it wrapped to more lines than the height it was granted. The labels now
        take the box width and report the height their wrapped text needs, so the box grows instead of clipping."""
        page = ScanPage(settings.Settings())
        self.addCleanup(page.deleteLater)
        page.resize(400, 700)
        page.show()
        QTest.qWait(100)

        drop = page.drop
        for label in drop.findChildren(QLabel):
            self.assertGreaterEqual(label.height(), label.heightForWidth(label.width()))
        self.assertGreaterEqual(drop.height(), drop.layout().sizeHint().height())

    def test_checkboxes_show_a_tick_instead_of_a_filled_box(self):
        """A checked box keeps the bordered, input-coloured square and gains an accent tick; the checked state is no
        longer a solid accent block. The same proxy style paints the wizard's item-view checks."""
        from ryzage_gui.ui import indicators

        indicators.install()
        theme.set_theme("violet_eclipse")
        host = QWidget()
        self.addCleanup(host.deleteLater)
        host.resize(280, 80)
        host.setStyleSheet(theme.stylesheet())
        host.show()
        QTest.qWait(30)

        accent = QColor(theme.colors()["accent"])
        counts = {}
        for checked in (True, False):
            box = QCheckBox("Include subfolders", host)
            box.move(20, 20)
            box.setChecked(checked)
            box.show()
            QTest.qWait(30)
            option = QStyleOptionButton()
            box.initStyleOption(option)
            rect = box.style().subElementRect(QStyle.SubElement.SE_CheckBoxIndicator, option, box)
            image = box.grab().toImage()
            count = 0
            for x in range(rect.left(), rect.right() + 1):
                for y in range(rect.top(), rect.bottom() + 1):
                    pixel = image.pixelColor(x, y)
                    if (abs(pixel.red() - accent.red()) < 20 and abs(pixel.green() - accent.green()) < 20
                            and abs(pixel.blue() - accent.blue()) < 20):
                        count += 1
            counts[checked] = count
            if checked:
                self.assertEqual(image.pixelColor(rect.center()).name(),
                                 QColor(theme.colors()["input"]).name())      # no solid accent fill
            box.hide()
            box.deleteLater()
        self.assertGreater(counts[True], 0)          # the tick
        self.assertEqual(counts[False], 0)           # only the bordered box

        # Item-view checks (the wizard's folder table) go through the same style.
        style = indicators.CheckStyle()
        image = QImage(16, 16, QImage.Format.Format_ARGB32)
        image.fill(0)
        painter = QPainter(image)
        option = QStyleOptionButton()
        option.rect = QRect(0, 0, 16, 16)
        option.state = QStyle.StateFlag.State_Enabled | QStyle.StateFlag.State_On
        style.drawPrimitive(QStyle.PrimitiveElement.PE_IndicatorItemViewItemCheck, option, painter)
        painter.end()
        tick = sum(1 for x in range(16) for y in range(16) if image.pixelColor(x, y) == accent)
        self.assertGreater(tick, 0)

    def test_radio_buttons_show_a_ring_and_dot_not_a_filled_square(self):
        """The wizard's Yes/No clean-up choice is a radio pair. Its selected state used an accent fill whose dark
        ring vanished on the dark surface, so it read as a filled check box. Radios now draw a circle with a visible
        ring and an accent centre dot."""
        from ryzage_gui.ui import indicators

        indicators.install()
        theme.set_theme("violet_eclipse")
        host = QWidget()
        self.addCleanup(host.deleteLater)
        host.resize(280, 120)
        host.setStyleSheet(theme.stylesheet())
        host.show()
        QTest.qWait(30)

        accent = QColor(theme.colors()["accent"])
        for checked in (True, False):
            radio = QRadioButton("Yes, allow it", host)
            radio.move(20, 20)
            radio.setChecked(checked)
            radio.show()
            QTest.qWait(30)
            option = QStyleOptionButton()
            radio.initStyleOption(option)
            rect = radio.style().subElementRect(QStyle.SubElement.SE_RadioButtonIndicator, option, radio)
            image = radio.grab().toImage()
            centre = image.pixelColor(rect.center())
            corner = image.pixelColor(rect.left() + 1, rect.top() + 1)
            if checked:
                self.assertEqual(centre.name(), accent.name())                     # centre dot
                self.assertNotEqual(corner.name(), accent.name())                 # not a filled square
            else:
                self.assertEqual(centre.name(), QColor(theme.colors()["input"]).name())
                self.assertNotEqual(corner.name(), accent.name())
            radio.hide()
            radio.deleteLater()

        # The primitive itself, as the wizard's dialog calls it.
        style = indicators.CheckStyle()
        for checked in (True, False):
            image = QImage(16, 16, QImage.Format.Format_ARGB32)
            image.fill(0)
            painter = QPainter(image)
            option = QStyleOptionButton()
            option.rect = QRect(0, 0, 16, 16)
            option.state = QStyle.StateFlag.State_Enabled | (QStyle.StateFlag.State_On if checked
                                                             else QStyle.StateFlag.State_Off)
            style.drawPrimitive(QStyle.PrimitiveElement.PE_IndicatorRadioButton, option, painter)
            painter.end()
            self.assertEqual(image.pixelColor(8, 8).name(), accent.name() if checked
                             else QColor(theme.colors()["input"]).name())

    def test_wave_lines_background_animates_and_pauses(self):
        """The wizard's background is the Wave Lines field: it animates while the wizard is visible and stops when
        it is hidden, and reduced-motion leaves it as a still frame."""
        from ryzage_gui.ui import wave as wave_mod
        from ryzage_gui.ui.wave import WaveLines

        with mock.patch.object(wave_mod, "reduced_motion", return_value=False):
            field = WaveLines()
            self.addCleanup(field.deleteLater)
            field.resize(420, 300)
            field.show()
            QTest.qWait(60)
            self.assertTrue(field._timer.isActive())
            self.assertTrue(7 <= field._interval_ms <= 17)     # follows the screen (60..144 fps), no fixed 60 cap
            self.assertTrue(field._high_res)                   # 1 ms timer resolution while frames run
            first = field.grab()
            child = QLabel("wizard content", field)   # the body covers the field: moves over it must still count
            child.move(60, 60)
            child.resize(140, 40)
            child.show()
            QApplication.sendEvent(child, QMouseEvent(
                QEvent.Type.MouseMove, QPointF(10, 10), QPointF(child.mapToGlobal(QPoint(10, 10))),
                Qt.MouseButton.NoButton, Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier))
            QTest.qWait(120)
            self.assertIsNotNone(field._mouse)
            self.assertIsNotNone(field._target)
            self.assertGreater(field._hover, 0.0)
            # The fold glides after the pointer instead of snapping to each event.
            field._mouse = (0.0, 0.0)
            field._target = (100.0, 100.0)
            field._fold = 1.0
            field._glide(1 / 60)
            self.assertGreater(field._mouse[0], 0.0)
            self.assertLess(field._mouse[0], 100.0)
            field._target = None
            field._glide(1.0)                                   # a second after leaving: the fold has relaxed
            self.assertIsNone(field._mouse)
            self.assertNotEqual(first.toImage(), field.grab().toImage())
            field.hide()
            self.assertFalse(field._timer.isActive())
            self.assertFalse(field._high_res)

        with mock.patch.object(wave_mod, "reduced_motion", return_value=True):
            still = WaveLines()
            self.addCleanup(still.deleteLater)
            still.resize(420, 300)
            still.show()
            QTest.qWait(40)
            self.assertFalse(still._timer.isActive())
            self.assertFalse(still._high_res)
            still.hide()

        dialog = OnboardingDialog(settings.Settings())     # the wizard uses it as its background, not the hash stream
        self.addCleanup(dialog.deleteLater)
        self.assertIsInstance(dialog.wave, WaveLines)

    def test_arc_reveal_intro_finishes_skips_and_respects_reduced_motion(self):
        """The startup intro plays the greeting cycle, raises the curved curtain and finishes; a click/key skips it;
        reduced-motion skips it entirely; and it only plays once per launch."""
        from ryzage_gui.ui import intro

        host = QWidget()
        self.addCleanup(host.deleteLater)
        host.resize(480, 320)
        host.show()
        QTest.qWait(30)

        with mock.patch.object(intro, "reduced_motion", return_value=False):
            overlay = intro.ArcRevealOverlay(host, greetings=("One", "Two"), hold=30, reveal_ms=60, fade_ms=20)
            self.addCleanup(overlay.deleteLater)
            done = []
            overlay.finished.connect(lambda: done.append(True))
            overlay.show()
            QTest.qWait(800)
            self.assertTrue(done)
            self.assertFalse(overlay.isVisible())
            self.assertEqual(overlay._progress, 1.0)          # the curtain finished its arc

            skipped = intro.ArcRevealOverlay(host, greetings=("One", "Two"), hold=5000, reveal_ms=5000, fade_ms=20)
            self.addCleanup(skipped.deleteLater)
            done2 = []
            skipped.finished.connect(lambda: done2.append(True))
            skipped.show()
            QTest.qWait(40)
            skipped._skip()
            QTest.qWait(120)
            self.assertTrue(done2)

        with mock.patch.object(intro, "reduced_motion", return_value=True):
            intro.reset()
            self.assertIsNone(intro.play_once(host))
            intro.reset()

        with mock.patch.object(intro, "reduced_motion", return_value=False):
            intro.reset()
            first = intro.play_once(host)
            self.assertIsNotNone(first)
            self.assertIsNone(intro.play_once(host))          # once per launch
            first._skip()
            QTest.qWait(200)
            intro.reset()

    def test_first_run_wizard_gets_the_intro_and_normal_launch_gets_the_window_intro(self):
        """The first-run wizard plays the intro over itself (the wave field is revealed); a later launch plays it
        over the main window instead, and a right-click scan launch passes no intro at all."""
        from ryzage_gui.ui import intro

        intro.reset()
        with mock.patch.object(intro, "reduced_motion", return_value=False):
            dialog = OnboardingDialog(settings.Settings(), intro=True)
            self.addCleanup(dialog.deleteLater)
            dialog.setStyleSheet(theme.stylesheet())
            dialog.show()
            QTest.qWait(60)
            covers = dialog.findChildren(intro.ArcRevealOverlay)
            self.assertEqual(len(covers), 1)
            for cover in covers:
                cover._skip()
            QTest.qWait(120)
        intro.reset()

        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        window = MainWindow(settings.Settings(), store)
        self.addCleanup(window.deleteLater)
        window.apply_theme()
        window.show()
        QTest.qWait(60)
        with mock.patch.object(intro, "reduced_motion", return_value=False):
            intro.reset()
            cover = intro.play_once(window)
            self.assertIsNotNone(cover)
            cover._skip()
            QTest.qWait(200)
        intro.reset()

    def test_analysis_panel_content_fits_at_the_minimum_window(self):
        """At 960 px the analysis panel is about 400 px wide. Its content must fit that column: an unwrapped PE note
        (383 px) and a tab strip that asked for the width of every tab (401 px) used to make the panel's page 433 px,
        so the verdict badge and the right end of the text were cut off at the window edge."""
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        window = MainWindow(settings.Settings(), store)
        self.addCleanup(window.deleteLater)
        window.apply_theme()
        window.resize(960, 560)
        window.show()
        QTest.qWait(150)

        self.assertLessEqual(window.minimumSizeHint().width(), 960)   # the layout can honour the minimum size
        scroll = window.detail.scroll
        self.assertLessEqual(scroll.widget().minimumSizeHint().width(), scroll.viewport().width())
        hint = next(label for label in window.history_page.findChildren(QLabel)
                    if label.text().startswith("Shortcuts on the selected row"))
        self.assertTrue(hint.wordWrap())                              # wraps instead of running past the page edge

    def test_watch_location_row_has_no_selection_tint(self):
        """Clicking a Watch folders row used to paint a purple band across it. The row is still selected, so Remove
        selected and Scan now keep working, but it must look like every other row."""
        old_sheet = self.app.styleSheet()
        self.addCleanup(self.app.setStyleSheet, old_sheet)
        self.app.setStyleSheet(theme.stylesheet("violet_eclipse"))
        page = WatchPage(settings.Settings())
        self.addCleanup(page.deleteLater)
        page.resize(900, 420)
        page.set_locations([{"path": "D:/Downloads", "mode": "scheduled", "paused": False}],
                           {"D:/Downloads": ("scheduled", "")})
        page.show()
        self.app.processEvents()

        table = page.table
        self.assertEqual(table.objectName(), "watchTable")
        rect = table.visualRect(table.model().index(0, 0))
        point = QPoint(rect.right() - 6, rect.center().y())
        normal = table.viewport().grab().toImage().pixelColor(point).name()
        table.selectRow(0)
        self.app.processEvents()
        self.assertTrue(table.selectedIndexes())                 # Remove selected still has a row to act on
        selected = table.viewport().grab().toImage().pixelColor(point).name()
        self.assertEqual(selected, normal)

        status = table.item(0, 3)
        option = QStyleOptionViewItem()
        table.itemDelegate().initStyleOption(option, table.model().index(0, 3))
        self.assertFalse(bool(option.state & QStyle.StateFlag.State_Selected))   # the selected row paints as normal
        self.assertEqual(option.palette.color(QPalette.ColorRole.Text), status.foreground().color())

    def test_settings_choices_use_selected_values_and_save_interval_units(self):
        current = settings.Settings(schedule_value=12, schedule_unit="hours", schedule_rev=1)
        page = SettingsPage(current)
        self.addCleanup(page.deleteLater)

        self.assertEqual([page.threshold.itemData(i) for i in range(page.threshold.count())],
                         [30, 45, 60, 75, 90])
        self.assertEqual([page.schedule_unit.itemData(i) for i in range(page.schedule_unit.count())],
                         ["minutes", "hours", "days"])
        self.assertEqual((page.schedule_value.minimum(), page.schedule_value.maximum()), (1, 168))
        self.assertEqual(page.schedule_value.value(), 12)
        self.assertEqual([page.stream_box.itemText(i) for i in range(page.stream_box.count())],
                         ["Smooth", "Balanced", "Battery saver", "Turn off Background"])
        self.assertIn("up to 240 FPS", page.stream_box.toolTip())
        self.assertIn("risk score", page.threshold.toolTip())
        self.assertIn("scheduled scans", page.schedule_value.toolTip())

        page.schedule_unit.setCurrentIndex(page.schedule_unit.findData("minutes"))
        self.assertEqual((page.schedule_value.minimum(), page.schedule_value.maximum()), (5, 1440))
        self.assertEqual(page.schedule_value.value(), 720)          # 12 hours kept, expressed in minutes
        page.schedule_value.setValue(6)
        page.threshold.setCurrentIndex(page.threshold.findData(60))
        page._save()
        current.validate()
        self.assertEqual((current.alert_threshold, current.schedule_interval_seconds), (60, 360))

    def test_settings_reload_shows_stored_schedule_without_converting(self):
        """The wizard reloads the settings page after it changes the schedule; that used to crash on the number box."""
        current = settings.Settings(schedule_value=12, schedule_unit="hours", schedule_rev=1)
        page = SettingsPage(current)
        self.addCleanup(page.deleteLater)
        self.assertTrue(page.schedule_value.alignment() & Qt.AlignmentFlag.AlignHCenter)

        current.schedule_value, current.schedule_unit = 720, "minutes"     # what the wizard would have written
        page.reload()                                                     # AttributeError: findData on QSpinBox
        self.assertEqual((page.schedule_value.value(), page.schedule_unit.currentData()), (720, "minutes"))
        self.assertEqual((page.schedule_value.minimum(), page.schedule_value.maximum()), (5, 1440))
        self.assertIn("minutes", page.schedule_value.toolTip())

        page.schedule_unit.setCurrentIndex(page.schedule_unit.findData("hours"))
        self.assertEqual(page.schedule_value.value(), 12)                  # 720 minutes is still 12 hours

    def test_session_tiles_count_and_filter_the_results(self):
        page = ScanPage(settings.Settings())
        self.addCleanup(page.deleteLater)
        names = ["critical.exe", "high.exe", "medium.exe", "low.exe", "none.exe"]
        for name, verdict in zip(names, ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NO INDICATORS")):
            page.add_report(report(name=name, verdict=verdict, score=60))
        page._flush()
        self.assertEqual((page.stat_total._value.text(), page.stat_critical._value.text(),
                          page.stat_high._value.text(), page.stat_medium._value.text(),
                          page.stat_clear._value.text()), ("5", "1", "1", "1", "2"))

        def visible():
            return [page.table.item(row, 2).text() for row in range(page.table.rowCount())
                    if not page.table.isRowHidden(row)]

        page.set_filter("HIGH")
        self.assertTrue(page.stat_high.property("active"))
        self.assertEqual(page.session_title.text(), "This session — high-risk only")
        self.assertEqual(visible(), ["high.exe"])
        page.set_filter("HIGH")                     # the same tile again clears the filter
        self.assertEqual(sorted(visible()), sorted(names))
        self.assertFalse(page.stat_high.property("active"))
        page.set_filter("CLEAN")
        self.assertEqual(sorted(visible()), ["low.exe", "none.exe"])
        page.set_filter(None)                       # Scanned shows everything
        self.assertEqual(sorted(visible()), sorted(names))

    def test_save_keeps_existing_threshold_when_the_choice_is_empty(self):
        current = settings.Settings(alert_threshold=45)
        page = SettingsPage(current)
        self.addCleanup(page.deleteLater)
        with mock.patch.object(page.threshold, "currentData", return_value=None):
            page._save()
        self.assertEqual(current.alert_threshold, 45)

    def test_saving_unrelated_settings_does_not_restart_folder_watchers(self):
        from ryzage_gui.core import service

        current = settings.Settings(stream_mode="balanced")
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        window = MainWindow(current, store)
        self.addCleanup(window.deleteLater)
        window._watch_processor_settings = (current.watch_vt, current.max_size_mb, current.alert_threshold)
        for method in ("_refresh_profile", "_apply_view_mode", "_refresh_dashboard", "_sync_background_task"):
            self.enterContext(mock.patch.object(window, method))
        with mock.patch.object(service, "configure"), mock.patch.object(window, "_persist", return_value=True), \
                mock.patch.object(window, "_apply_monitoring") as apply_monitoring:
            current.notifications = not current.notifications
            window._settings_changed(current)
            apply_monitoring.assert_called_once_with(restart=False)

            apply_monitoring.reset_mock()
            current.max_size_mb += 1
            window._settings_changed(current)
            apply_monitoring.assert_called_once_with(restart=True)

    def test_explain_cards_start_collapsed_and_reset_for_each_report(self):
        view = ExplainView()
        self.addCleanup(view.deleteLater)
        view.resize(600, 400)
        view.show()
        view.set_content(self._explain_data())
        self.app.processEvents()

        first_frame = view._layout.itemAt(0).widget()
        first_toggle = first_frame.layout().itemAt(0).widget()
        first_body = first_frame.layout().itemAt(1).widget()
        second_body = view._layout.itemAt(1).widget().layout().itemAt(1).widget()
        self.assertTrue(first_body.isHidden())
        self.assertTrue(second_body.isHidden())

        QTest.mouseClick(first_toggle, Qt.MouseButton.LeftButton)
        self.app.processEvents()
        self.assertFalse(first_body.isHidden())

        view.set_content(self._explain_data())
        self.app.processEvents()
        self.assertTrue(view._layout.itemAt(0).widget().layout().itemAt(1).widget().isHidden())
        self.assertTrue(view._layout.itemAt(1).widget().layout().itemAt(1).widget().isHidden())

    def test_raw_json_and_attack_tables_use_pixel_scroll(self):
        from PySide6.QtWidgets import QTextEdit, QAbstractItemView
        raw = QTextEdit()
        self.addCleanup(raw.deleteLater)
        raw.setPlainText("\n".join("line {}".format(i) for i in range(200)))
        raw_wheel = motion.SmoothWheel(raw)
        self.assertFalse(raw_wheel._line_units)
        self.assertEqual(raw_wheel._wheel_delta(0, 120), -120 * raw_wheel.STEP_PX)

        table = QTableWidget(80, 1)
        self.addCleanup(table.deleteLater)
        table.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        table_wheel = motion.SmoothWheel(table)
        self.assertFalse(table_wheel._line_units)
        self.assertEqual(table_wheel._wheel_delta(0, 120), -120 * table_wheel.STEP_PX)

    def test_scroll_step_matches_the_screen_refresh_rate(self):
        # A fixed 8 ms step lands on 1.3 refreshes of a 165 Hz screen: some frames show two steps and some none,
        # which is the "smooth but only 60 fps" judder. The step must follow the screen.
        for hz, expected in ((60, 16), (120, 8), (144, 7), (165, 6), (240, 4), (30, 16), (0, 8), (None, 8)):
            self.assertEqual(motion.SmoothWheel.interval_for(hz), expected, hz)

    def test_timer_resolution_is_reference_counted(self):
        from ryzage_gui.core import timerres
        timerres._depth = 0
        self.addCleanup(setattr, timerres, "_depth", 0)
        timerres.begin()
        timerres.begin()
        self.assertTrue(timerres.active())
        timerres.end()
        self.assertTrue(timerres.active())            # the stream still holds it
        timerres.end()
        self.assertFalse(timerres.active())
        timerres.end()                               # extra end() must not go negative or raise
        self.assertFalse(timerres.active())

    def test_tables_scroll_by_blitting_instead_of_repainting_every_row(self):
        # A stylesheet makes Qt treat a table viewport as not opaque, so every scroll step repainted all visible
        # rows (5.3 ms at 1180x760) instead of moving the pixels and painting only the new strip (0.4 ms). The
        # hint must be on for opaque tables and off for the deliberately transparent list.
        from PySide6.QtWidgets import QListWidget
        opaque = Qt.WidgetAttribute.WA_OpaquePaintEvent

        table = QTableWidget(80, 2)
        self.addCleanup(table.deleteLater)
        motion.fast_scrolling(table)
        self.assertTrue(table.viewport().testAttribute(opaque))

        listing = QListWidget()
        self.addCleanup(listing.deleteLater)
        self.assertFalse(listing.viewport().testAttribute(opaque))

        page = ScanPage(settings.Settings())
        self.addCleanup(page.deleteLater)
        page.resize(900, 700)
        for i in range(60):
            page.add_report(report("C:/tmp/f{}.exe".format(i), "HIGH", 50))
        page._flush()
        self.assertTrue(page.table.viewport().testAttribute(opaque))

    def test_a_blitted_scroll_frame_is_identical_to_a_clean_repaint(self):
        # The hint only removes the background erase; it must never leave stale rows or half-drawn cells.
        from PySide6.QtGui import QColor, QPixmap
        page = ScanPage(settings.Settings())
        self.addCleanup(page.deleteLater)
        page.resize(900, 700)
        page.show()
        for i in range(80):
            page.add_report(report("C:/tmp/f{}.exe".format(i), ("HIGH", "LOW", "MEDIUM")[i % 3], 10 * (i % 7)))
        page._flush()
        self.app.processEvents()
        table, viewport = page.table, page.table.viewport()
        table.selectRow(2)
        self.app.processEvents()

        def render(fill=Qt.GlobalColor.transparent):
            pixmap = QPixmap(viewport.size())
            pixmap.fill(fill)
            viewport.render(pixmap, viewport.rect().topLeft())
            return pixmap.toImage()

        for step in (3, 7, 11, 5):
            bar = table.verticalScrollBar()
            bar.setValue(min(bar.maximum(), bar.value() + step))
            self.app.processEvents()
            blitted = render()
            viewport.repaint()
            self.app.processEvents()
            self.assertEqual(blitted, render(), "step {} left stale pixels".format(step))

        # Qt skips its own erase for an opaque viewport, so the view must paint its own background. Rendering onto
        # a red canvas shows any hole: the first-run wizard drew step 1's text through step 2's table before the
        # fill was added, because those pixels were never repainted.
        self.assertGreater(viewport.width(), 50)
        image = render(QColor(255, 0, 0))
        holes = sum(1 for y in range(0, image.height(), 3) for x in range(0, image.width(), 3)
                    if image.pixelColor(x, y).red() > 200 and image.pixelColor(x, y).green() < 60)
        self.assertEqual(holes, 0, "the viewport left its background unpainted")

        # And the filled background must be the same one Qt erases with, so the output matches the normal path.
        opaque = Qt.WidgetAttribute.WA_OpaquePaintEvent
        filled = render()
        viewport.setAttribute(opaque, False)
        self.addCleanup(viewport.setAttribute, opaque, True)
        self.app.processEvents()
        self.assertEqual(filled, render(), "the fill differs from Qt's own erase")

    def test_about_card_has_wrapped_description_and_support_links(self):
        host = QWidget()
        self.addCleanup(host.deleteLater)
        about = AboutOverlay(host, (), "2.39.140")
        self.addCleanup(about.deleteLater)
        labels = {label.objectName(): label for label in about.findChildren(QLabel)}
        self.assertTrue(labels["aboutDescription"].wordWrap())
        self.assertIn("Support", [label.text() for label in labels.values()])
        links = labels["aboutLinks"]
        self.assertIn("<i>", links.text())
        self.assertIn("github.com/aravind98jayan", links.text())
        self.assertIn("decyfer98@proton.me", links.text())
        about_text = labels["aboutDescription"].text()
        self.assertIn("never runs them", about_text)
        self.assertIn("VirusTotal", about_text)

    def test_technique_details_are_an_in_window_overlay(self):
        host = QWidget()
        self.addCleanup(host.deleteLater)
        dialog = TechniqueDialog(host)
        self.addCleanup(dialog.deleteLater)
        dialog.show_technique("T1059.001", [])
        self.app.processEvents()
        self.assertFalse(dialog.isWindow())
        self.assertIs(dialog.parentWidget(), host)
        self.assertIn("T1059.001", dialog.title.text())
        self.assertEqual(dialog.table.rowCount(), 0)
        dialog.hide()

    def test_clear_attention_hides_queue_and_top_card_reopens_it(self):
        window = MainWindow(settings.Settings(), HistoryStore(":memory:"))
        self.addCleanup(window.deleteLater)
        self.addCleanup(window.store.close)
        queue = window.scan_page.dashboard.queue_widget
        window.scan_page.clear_attention_button.click()
        self.assertTrue(queue.isHidden())
        window._focus_attention()
        self.assertFalse(queue.isHidden())

    def test_dialog_uses_overlay_from_its_parent_window(self):
        from ryzage_gui.ui import dialogs
        host = QWidget()
        self.addCleanup(host.deleteLater)
        overlay = MessageOverlay(host)
        self.addCleanup(overlay.deleteLater)
        stale_host = QWidget()
        self.addCleanup(stale_host.deleteLater)
        stale_overlay = MessageOverlay(stale_host)
        self.addCleanup(stale_overlay.deleteLater)
        old = dialogs._overlay
        self.addCleanup(lambda: dialogs.set_overlay(old))
        dialogs.set_overlay(stale_overlay)
        self.assertIs(dialogs._for_parent(host), overlay)

    def test_basic_mode_resets_detail_tab_without_page_transition(self):
        panel = DetailPanel()
        self.addCleanup(panel.deleteLater)
        panel.set_mode("pro")
        with mock.patch("ryzage_gui.ui.widgets.motion.page_transition") as transition:
            panel.tabs.setCurrentIndex(8)
            transition.reset_mock()
            panel.set_mode("basic")
            self.assertEqual(panel.tabs.currentIndex(), 0)
            transition.assert_not_called()

    def test_background_stream_runs_out_of_focus_only_during_file_drag(self):
        stream = StreamRoot()
        self.addCleanup(stream.deleteLater)
        stream.show()
        self.app.processEvents()
        with mock.patch.object(stream, "isActiveWindow", return_value=False):
            stream.set_drag_active(False)
            self.assertFalse(stream._should_run())
            stream.set_drag_active(True)
            self.assertTrue(stream._should_run())
            stream.set_overlay_active(True)
            self.assertFalse(stream._should_run())
            stream.set_overlay_active(False)

    def test_smooth_stream_honors_hush_and_soften(self):
        import time
        stream = StreamRoot()
        self.addCleanup(stream.deleteLater)
        stream._mode = "gpu"
        with mock.patch.object(stream, "_should_run", return_value=True), \
                mock.patch.object(stream, "_advance") as advance:
            stream.hush(1000)
            stream._tick()
            advance.assert_not_called()

            stream._hush_until = 0
            stream._soft_until = time.monotonic() + 1000
            stream._soft_n = 0
            stream._tick()
            stream._tick()
            advance.assert_not_called()
            stream._tick()
            advance.assert_called_once()

    def test_dialog_requests_background_hush(self):
        from ryzage_gui.ui import dialogs
        host = QWidget()
        self.addCleanup(host.deleteLater)
        host.stream = mock.Mock()
        dialogs._hush_background(host)
        host.stream.hush.assert_called_once_with(500)

    def test_in_app_overlay_pauses_and_resumes_background(self):
        host = QWidget()
        self.addCleanup(host.deleteLater)
        host.stream = mock.Mock()
        overlay = MessageOverlay(host)
        self.addCleanup(overlay.deleteLater)
        host.show()
        overlay.show()
        self.app.processEvents()
        host.stream.set_overlay_active.assert_called_with(True)
        overlay.hide()
        self.app.processEvents()
        host.stream.set_overlay_active.assert_called_with(False)

    def test_scan_scroll_content_ends_at_last_dashboard_card(self):
        page = ScanPage(settings.Settings())
        self.addCleanup(page.deleteLater)
        page.resize(610, 480)               # one scan panel at the default 1380 px window
        page.show()
        self.app.processEvents()

        content = page.area.widget()
        layout = content.layout()
        self.assertIs(layout.itemAt(layout.count() - 1).widget(), page.dashboard.rest)

        last_bottom = page.dashboard.rest.geometry().bottom() + 1
        bottom_margin = layout.contentsMargins().bottom()
        self.assertLessEqual(content.height() - last_bottom, bottom_margin + 2)

        bar = page.area.verticalScrollBar()
        bar.setValue(bar.maximum())
        self.app.processEvents()
        self.assertEqual(bar.value(), bar.maximum())

    def test_scan_content_does_not_stretch_empty_sections_into_gaps(self):
        page = ScanPage(settings.Settings())
        self.addCleanup(page.deleteLater)
        page.resize(540, 480)
        page.show()
        self.app.processEvents()

        layout = page.area.widget().layout()
        geometries = [layout.itemAt(i).geometry() for i in range(layout.count()) if not layout.itemAt(i).isEmpty()]
        gaps = [right.top() - left.bottom() - 1 for left, right in zip(geometries, geometries[1:])]
        self.assertLessEqual(max(gaps), layout.spacing() + 2, gaps)

    def test_scan_results_table_stays_compact_and_scrolls_its_rows(self):
        page = ScanPage(settings.Settings())
        self.addCleanup(page.deleteLater)
        page.resize(826, 552)
        page.show()
        self.app.processEvents()
        for index in range(100):
            page.add_report(report("session-{}.js".format(index), "LOW", 5))
        page._flush()
        self.app.processEvents()

        self.assertEqual(page.table.rowCount(), 100)
        self.assertLessEqual(page.table.height(), 320)
        self.assertEqual(page.table.verticalScrollBarPolicy(), Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.assertGreater(page.table.verticalScrollBar().maximum(), 0)

    def test_results_table_shrinks_to_the_rows_on_show(self):
        page = ScanPage(settings.Settings())
        self.addCleanup(page.deleteLater)
        page.resize(826, 552)
        page.show()
        self.app.processEvents()
        page.add_report(report("only-one.js", "HIGH", 45))
        page._flush()
        self.app.processEvents()

        table = page.table
        one_row = (table.horizontalHeader().height() + table.rowHeight(0) + 2 * table.frameWidth())
        self.assertEqual(table.height(), one_row)          # no empty space under a single result
        self.assertLess(table.height(), 220)

        for index in range(20):
            page.add_report(report("more-{}.js".format(index), "LOW", 5))
        page._flush()
        self.app.processEvents()
        self.assertEqual(table.height(), 320)              # a long list keeps the usual size and scrolls

        page.set_filter("CRITICAL")                        # nothing matches: one blank row, not a tall void
        self.app.processEvents()
        blank = (table.horizontalHeader().height() + table.verticalHeader().defaultSectionSize()
                 + 2 * table.frameWidth())
        self.assertEqual(table.height(), blank)

    def test_tab_labels_have_room_at_both_ends(self):
        from PySide6.QtGui import QFontMetrics
        from PySide6.QtWidgets import QStyle, QStyleOptionButton
        from ryzage_gui.ui.widgets import WrapTabs

        tabs = WrapTabs()
        self.addCleanup(tabs.deleteLater)
        for name in ("Quarantined files", "Trusted files", "Known-good lists"):
            inner = QWidget()
            tabs.addTab(inner, name)
        tabs.resize(700, 120)
        tabs.show()
        for index, name in enumerate(("Quarantined files (0)", "Trusted files (0)", "Known-good lists (0)")):
            tabs.setTabText(index, name)
        self.app.processEvents()

        for button in tabs._buttons:
            button.ensurePolished()
            option = QStyleOptionButton()
            option.initFrom(button)
            option.text = button.text()
            contents = button.style().subElementRect(QStyle.SubElement.SE_PushButtonContents, option, button)
            text = QFontMetrics(button.font()).horizontalAdvance(button.text())
            self.assertGreaterEqual(contents.width() - text, 6, button.text())    # the ends of the label are not clipped

    def test_combo_popup_has_no_window_frame(self):
        from ryzage_gui.ui.widgets import Combo

        combo = Combo()
        self.addCleanup(combo.deleteLater)
        combo.addItems(["Real-time", "Scheduled", "Both"])
        combo.resize(220, 34)
        combo.show()
        self.app.processEvents()
        combo.showPopup()
        self.app.processEvents()
        popup = combo.view().window()
        self.assertTrue(popup.windowFlags() & Qt.WindowType.FramelessWindowHint)
        self.assertTrue(popup.windowFlags() & Qt.WindowType.NoDropShadowWindowHint)
        combo.hidePopup()
        combo.hide()

    def test_combo_popup_uses_a_flat_list_without_a_focus_outline(self):
        qss = theme.stylesheet("violet_eclipse")
        self.assertIn("outline: 0", qss)                                  # no clipped white focus line at the top
        self.assertIn("QComboBox QAbstractItemView::item {", qss)          # every row uses the popup's own fill
        self.assertIn("QComboBox QAbstractItemView::item:selected {", qss)  # the current row still stands out

    def test_combo_field_is_flat_and_draws_its_own_chevron(self):
        qss = theme.stylesheet("violet_eclipse")
        fill = theme.PALETTES["violet_eclipse"]["panel2"]
        self.assertIn("QComboBox {{ background: {}; border: 0;".format(fill), qss)   # no 1 px bar above/below
        self.assertIn("QComboBox::drop-down { border: 0;", qss)                      # no native right separator
        self.assertIn("QComboBox::down-arrow { image: none; }", qss)                 # replaced by paintEvent

    def test_combo_popup_container_has_no_grey_band_under_fusion(self):
        """The real app uses the Fusion style; its popup container used to paint a grey band above and below
        the list. The container must be filled with the same colour as the list, top and bottom."""
        from ryzage_gui.ui.widgets import Combo

        old_style = self.app.style().name()
        old_sheet = self.app.styleSheet()
        old_theme = theme.current_name()
        self.addCleanup(self.app.setStyle, old_style)
        self.addCleanup(self.app.setStyleSheet, old_sheet)
        self.addCleanup(theme.set_theme, old_theme)
        self.app.setStyle("Fusion")
        theme.set_theme("violet_eclipse")
        self.app.setStyleSheet(theme.stylesheet("violet_eclipse"))

        combo = Combo()
        self.addCleanup(combo.deleteLater)
        combo.addItems(["30", "45", "60", "75", "90"])
        combo.resize(200, 34)
        combo.show()
        self.app.processEvents()
        combo.showPopup()
        self.app.processEvents()
        popup = combo.view().window()
        fill = theme.colors()["panel2"]
        self.assertIn("background: {}".format(fill), popup.styleSheet())
        image = popup.grab().toImage()
        middle = image.width() // 2
        self.assertEqual(image.pixelColor(middle, 1).name(), fill)                  # no band above the list
        self.assertEqual(image.pixelColor(middle, image.height() - 2).name(), fill)  # no band below the list
        combo.hidePopup()
        combo.hide()

    def test_verdict_badge_without_a_parent_never_becomes_a_window(self):
        from ryzage_gui.ui.widgets import VerdictBadge

        badge = VerdictBadge()                          # no parent, exactly how the flashing badges were built
        self.addCleanup(badge.deleteLater)
        badge.set_verdict("HIGH")
        self.app.processEvents()
        self.assertFalse(badge.isVisible())             # a parentless show() would be a tiny top-level window
        host = QWidget()
        self.addCleanup(host.deleteLater)
        parented = VerdictBadge(host)
        self.addCleanup(parented.deleteLater)
        parented.set_verdict("HIGH")
        host.show()
        self.app.processEvents()
        self.assertTrue(parented.isVisible())           # inside a parent it is an ordinary label

    def test_findings_text_sits_directly_on_the_panel(self):
        panel = DetailPanel()
        self.addCleanup(panel.deleteLater)
        self.assertEqual(panel.findings.objectName(), "plainTextView")
        self.assertIn("QPlainTextEdit#plainTextView { background: transparent; }",
                      theme.stylesheet("violet_eclipse"))

    def test_basic_and_pro_info_cards_share_one_width_and_stay_wider_than_tall(self):
        host = QWidget()
        host.resize(1000, 800)
        self.addCleanup(host.deleteLater)
        overlay = MessageOverlay(host)
        self.addCleanup(overlay.deleteLater)
        widths = []
        for mode in ("basic", "pro"):
            info = messages.view_info(mode)
            overlay.show_message(info["title"], info["text"], preferred_width=560, max_width=620)
            self.app.processEvents()
            widths.append(overlay.card.width())
            self.assertGreater(overlay.card.width(), overlay.card.height())
            overlay.dismiss()
            self.app.processEvents()
        self.assertEqual(widths[0], widths[1])          # only the height changes between Basic and Pro

    def test_wizard_location_table_does_not_highlight_on_click(self):
        dlg = OnboardingDialog(settings.Settings())
        self.addCleanup(dlg.deleteLater)
        dlg.show()
        dlg._show_step(1)
        self.app.processEvents()
        table = dlg.table
        self.assertEqual(table.selectionMode(), QAbstractItemView.SelectionMode.NoSelection)
        self.assertEqual(table.focusPolicy(), Qt.FocusPolicy.NoFocus)
        if table.rowCount():
            cell = table.visualRect(table.model().index(0, 0))
            QTest.mouseClick(table.viewport(), Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
                             QPoint(cell.right() - 4, cell.center().y()))
            self.app.processEvents()
            self.assertEqual(len(table.selectedItems()), 0)
        dlg.close()

    def test_settings_dropdowns_fit_their_content(self):
        page = SettingsPage(settings.Settings())
        self.addCleanup(page.deleteLater)
        page.resize(1200, 850)
        page.show()
        self.app.processEvents()
        card = page.name.parentWidget()
        for control in (page.threshold, page.schedule_control, page.max_size, page.stream_box, page.retention):
            self.assertLessEqual(control.width(), 360)
            self.assertLess(control.width(), card.width() // 2)

    def test_wheel_over_a_setting_does_not_change_it(self):
        page = SettingsPage(settings.Settings())
        self.addCleanup(page.deleteLater)
        page.resize(1200, 850)
        page.show()
        self.app.processEvents()
        before = (page.retention.value(), page.threshold.currentIndex())
        for control in (page.retention, page.threshold):
            local = QPointF(control.width() / 2, control.height() / 2)
            event = QWheelEvent(local, QPointF(control.mapToGlobal(local.toPoint())), QPoint(0, 0),
                                QPoint(0, -360), Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier,
                                Qt.ScrollPhase.NoScrollPhase, False)
            self.app.sendEvent(control, event)
        self.assertEqual((page.retention.value(), page.threshold.currentIndex()), before)

    def test_scan_actions_sit_close_to_needs_attention(self):
        page = ScanPage(settings.Settings())
        self.addCleanup(page.deleteLater)
        page.resize(1100, 900)
        page.show()
        self.app.processEvents()
        page.add_report(report("only.js", "HIGH", 45))
        page._flush()
        page.set_message("")
        self.app.processEvents()

        layout = page.area.widget().layout()
        queue_top = page.dashboard.queue_widget.mapTo(page.area.widget(), QPoint(0, 0)).y()
        self.assertLessEqual(queue_top - page.options.geometry().bottom() - 1, layout.spacing() + 2)
        self.assertTrue(page.status.isHidden())
        self.assertIs(page.clear_attention_button.parentWidget(), page.dashboard.attention)

    def test_attention_actions_fill_the_card(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "flagged.py")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("print('x')\n")
            store = HistoryStore(":memory:")
            self.addCleanup(store.close)
            store.add(report("flagged.py", "HIGH", 45, sha="a" * 64, path=path))
            conf = settings.Settings()
            conf.alert_threshold = 45
            page = ScanPage(conf)
            self.addCleanup(page.deleteLater)
            page.resize(1100, 900)
            page.show()
            page.dashboard.refresh(core_dashboard.build(store, conf, {}))
            self.app.processEvents()

            row = page.dashboard.attention.body.itemAt(1).widget()
            buttons = row.findChildren(QPushButton)
            self.assertGreaterEqual(len(buttons), 4)
            gaps = [b2.geometry().x() - (b1.geometry().x() + b1.geometry().width())
                    for b1, b2 in zip(buttons, buttons[1:])]
            self.assertLessEqual(max(gaps) - min(gaps), 1)          # equal distance between every option
            self.assertGreater(buttons[-1].geometry().right(), row.width() - 40)   # the row reaches the right edge

    def test_needs_attention_uses_the_alert_score(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "medium.py")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("print('x')\n")
            store = HistoryStore(":memory:")
            self.addCleanup(store.close)
            store.add(report("medium.py", "MEDIUM", 35, sha="b" * 64, path=path))
            conf = settings.Settings()
            conf.alert_threshold = 45
            self.assertEqual(core_dashboard.build(store, conf, {})["attention"], [])
            conf.alert_threshold = 30
            rows = core_dashboard.build(store, conf, {})["attention"]
            self.assertEqual([(r["filename"], r["score"]) for r in rows], [("medium.py", 35)])

    def test_large_scan_keeps_only_the_most_recent_session_rows(self):
        page = ScanPage(settings.Settings())
        self.addCleanup(page.deleteLater)
        for index in range(page.MAX_SESSION_ROWS + 25):
            page.add_report(report("session-{}.js".format(index), "LOW", 5))
        page._flush()
        self.app.processEvents()

        self.assertEqual(page.table.rowCount(), page.MAX_SESSION_ROWS)
        self.assertEqual(len(page._reports), page.MAX_SESSION_ROWS)
        self.assertEqual(min(page._reports), 25)
        self.assertEqual(page._counts["total"], page.MAX_SESSION_ROWS + 25)

    def test_history_table_keeps_its_own_scrollbar(self):
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        for index in range(60):
            store.add(report("history-{}.js".format(index), "LOW", 5))

        page = HistoryPage(store)
        self.addCleanup(page.deleteLater)
        page.resize(900, 600)
        page.show()
        self.app.processEvents()

        self.assertEqual(page.table.rowCount(), 60)
        self.assertEqual(page.table.verticalScrollBarPolicy(), Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.assertGreater(page.table.verticalScrollBar().maximum(), 0)

    def test_history_analysis_is_an_in_app_theme_aware_popup(self):
        host = QWidget()
        self.addCleanup(host.deleteLater)
        host.resize(900, 600)
        host.show()
        popup = DetailOverlay(host)
        self.addCleanup(popup.deleteLater)

        popup.show_report(report("sample.js", "MEDIUM", 30))
        self.app.processEvents()
        self.assertTrue(popup.isVisible())
        self.assertFalse(popup.isWindow())
        self.assertIs(popup.parentWidget(), host)
        self.assertNotIn("#123b66", popup.card.styleSheet())
        self.assertIn(theme.colors()["panel"], theme.stylesheet())
        self.assertEqual((popup.card.width(), popup.card.height()), (host.width() - 48, host.height() - 48))

        for selected_theme in settings.THEMES:
            theme.set_theme(selected_theme)
            self.app.setStyleSheet(theme.stylesheet())
            self.assertIn(theme.colors()["panel"], self.app.styleSheet())
            for index in range(5):
                popup.show_report(report("sample-{}.js".format(index), "MEDIUM", 30))
                self.app.processEvents()
                self.assertTrue(popup.isVisible())
                self.assertEqual(len(host.findChildren(DetailOverlay)), 1)
                QTest.keyClick(popup, Qt.Key.Key_Escape)
                self.app.processEvents()
                self.assertFalse(popup.isVisible())
        theme.set_theme("violet_eclipse")
        self.app.setStyleSheet(theme.stylesheet())

    def test_history_details_overlay_keeps_theme_after_lazy_creation(self):
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        current = settings.Settings(onboarded=True, first_run_at=1)
        window = MainWindow(current, store)
        self.addCleanup(window.deleteLater)
        window.apply_theme()
        window._open_detail_dialog(report("sample.js", "MEDIUM", 30))
        self.app.processEvents()

        popup = window.detail_popup
        self.assertIsNotNone(popup)
        self.assertFalse(popup.isWindow())
        self.assertEqual(popup.styleSheet(), theme.stylesheet())
        for selected_theme in settings.THEMES:
            current.theme = selected_theme
            window.apply_theme()
            self.assertEqual(popup.styleSheet(), theme.stylesheet())


    def test_wizard_privacy_line_is_exact(self):
        dialog = OnboardingDialog(settings.Settings())
        self.addCleanup(dialog.deleteLater)
        wanted = ("Everything stays on this computer. Only file hashes are sent to VirusTotal "
                  "if you add a key and turn it on")
        self.assertIn(wanted, [label.text() for label in dialog.findChildren(QLabel)])

    def test_wizard_fits_a_common_laptop(self):
        dialog = OnboardingDialog(settings.Settings())
        self.addCleanup(dialog.deleteLater)
        dialog.show()
        self.app.processEvents()
        # A long unwrapped checkbox once forced the whole dialog to 1454 px, wider than a 1366 px screen.
        # The preferred size is 903x651 (5% over the old 860x620), fitted to the screen with an 80 px margin.
        available = dialog.screen().availableGeometry()
        self.assertEqual(dialog.width(), min(903, max(640, available.width() - 80)))
        self.assertEqual(dialog.height(), min(651, max(460, available.height() - 80)))
        self.assertLessEqual(dialog.sizeHint().width(), 903)
        dialog._show_step(1)
        self.app.processEvents()
        for row in range(dialog.table.rowCount()):
            combo = dialog.table.cellWidget(row, 3)
            self.assertGreaterEqual(dialog.table.columnWidth(3),
                                    combo.fontMetrics().horizontalAdvance(combo.currentText()) + 30)

    def test_compact_verdict_badge_is_smaller(self):
        parent = QWidget()
        self.addCleanup(parent.deleteLater)
        normal, compact = VerdictBadge(parent), VerdictBadge(parent, compact=True)
        self.addCleanup(normal.deleteLater)
        self.addCleanup(compact.deleteLater)
        normal.set_verdict("HIGH")
        compact.set_verdict("HIGH")
        self.assertLess(compact.sizeHint().height(), normal.sizeHint().height())
        self.assertLess(compact.sizeHint().width(), normal.sizeHint().width())

    def test_attention_buttons_wrap_in_a_narrow_card(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "flagged.py")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("print('x')\n")
            store = HistoryStore(":memory:")
            self.addCleanup(store.close)
            store.add(report("flagged.py", "HIGH", 45, sha="c" * 64, path=path))
            conf = settings.Settings(alert_threshold=45)
            page = ScanPage(conf)
            self.addCleanup(page.deleteLater)
            page.resize(400, 700)
            page.show()
            page.dashboard.refresh(core_dashboard.build(store, conf, {}))
            self.app.processEvents()

            row = page.dashboard.attention.body.itemAt(1).widget()
            buttons = row.findChildren(QPushButton)
            self.assertGreaterEqual(len(buttons), 4)
            self.assertLessEqual(max(button.geometry().right() for button in buttons), row.width())
            self.assertGreater(len({button.geometry().y() for button in buttons}), 1)   # wrapped, not clipped

    def test_settings_size_limit_takes_a_number_and_a_unit(self):
        page = SettingsPage(settings.Settings(max_size_mb=500 / 1024, max_size_unit="KB"))
        self.addCleanup(page.deleteLater)
        page.show()
        self.app.processEvents()
        self.assertEqual(page.max_size.value(), 500)
        self.assertEqual(page.max_size_unit.currentData(), "KB")

        page.max_size_unit.setCurrentIndex(page.max_size_unit.findData("MB"))
        self.app.processEvents()
        self.assertAlmostEqual(page.max_size._size_mb(), 500 / 1024, places=6)   # the unit is only a display

        page.max_size.setValue(2.0)
        page.max_size_unit.setCurrentIndex(page.max_size_unit.findData("GB"))
        self.app.processEvents()
        page.max_size.setValue(1.5)
        self.assertAlmostEqual(page.max_size._size_mb(), 1536.0, places=3)

        page._save()
        self.assertAlmostEqual(page.settings.max_size_mb, 1536.0, places=3)
        self.assertEqual(page.settings.max_size_unit, "GB")

    def test_returning_to_settings_discards_unsaved_edits(self):
        current = settings.Settings(onboarded=True, first_run_at=1, alert_threshold=45, user_name="Owner")
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        window = MainWindow(current, store)
        self.addCleanup(window.deleteLater)
        window.apply_theme()
        window.resize(1100, 700)
        window.show()
        self.app.processEvents()

        window._go(PAGE_SETTINGS)
        self.app.processEvents()
        page = window.settings_page
        page.threshold.setCurrentIndex(page.threshold.findData(30))
        page.name.setText("Unsaved")
        page.area.verticalScrollBar().setValue(120)
        window._go(PAGE_SCAN)
        self.app.processEvents()
        window._go(PAGE_SETTINGS)
        self.app.processEvents()

        self.assertEqual(page.threshold.currentData(), 45)
        self.assertEqual(page.name.text(), "Owner")
        self.assertEqual(page.area.verticalScrollBar().value(), 0)

    def test_returning_to_scan_shows_the_top_and_keeps_the_detail_panel(self):
        store = HistoryStore(":memory:")
        self.addCleanup(store.close)
        current = settings.Settings(onboarded=True, first_run_at=1)
        window = MainWindow(current, store)
        self.addCleanup(window.deleteLater)
        window.apply_theme()
        window.resize(1100, 700)
        window.show()
        self.app.processEvents()

        window._go(PAGE_SCAN)
        self.app.processEvents()
        window.scan_page.area.verticalScrollBar().setValue(90)
        detail = window.detail.title.text()
        window._go(PAGE_SETTINGS)
        self.app.processEvents()
        window._go(PAGE_SCAN)
        self.app.processEvents()

        self.assertEqual(window.scan_page.area.verticalScrollBar().value(), 0)
        self.assertEqual(window.detail.title.text(), detail)


if __name__ == "__main__":
    unittest.main()
