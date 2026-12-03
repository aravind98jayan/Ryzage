"""Round 2.42.159: the owner's settings, scan-clear and loading-screen fixes.

The number boxes are typed (their native arrows are hidden), the vault-retention row shows its unit and reminder
outside the field, clearing the session empties the analysis panel, and the intro opens at the wizard's size on
every launch.
"""

import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("RYZAGE_HOME", tempfile.mkdtemp(prefix="ryzage_test_"))

from PySide6.QtCore import QCoreApplication, QEvent, QObject, QRect, QSize, Signal
from PySide6.QtWidgets import QApplication, QLabel

from ryzage_gui import app as app_module
from ryzage_gui.core import arrival, settings
from ryzage_gui.core.history import HistoryStore
from ryzage_gui.ui import intro, motion
from ryzage_gui.ui.main_window import MainWindow
from ryzage_gui.ui.pages import SettingsPage
from tests.test_gui_dashboard import report


class _Cover(QObject):
    finished = Signal()


class FeedbackRoundTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        for widget in QApplication.topLevelWidgets():
            widget.close()
            widget.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.app.processEvents()
        arrival.SHUTTING_DOWN.clear()

    def tearDown(self):
        for widget in QApplication.topLevelWidgets():
            widget.close()
            widget.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.app.processEvents()
        arrival.SHUTTING_DOWN.clear()          # closing a MainWindow sets this global; later arrival tests need it clear

    def test_settings_number_boxes_hide_their_arrows_and_keep_the_value_readable(self):
        page = SettingsPage(settings.Settings())
        page.resize(1200, 850)
        page.show()
        self.app.processEvents()

        for box in (page.schedule_value, page.max_size, page.retention):
            self.assertIn("up-button", box.styleSheet())
            self.assertIn("width: 0px", box.styleSheet())
            self.assertGreater(box.lineEdit().width(), 20)          # hiding the buttons must not shrink the field

    def test_vault_retention_shows_days_and_the_zero_reminder_outside_the_box(self):
        page = SettingsPage(settings.Settings())
        page.resize(1200, 850)
        page.show()
        self.app.processEvents()

        self.assertEqual(page.retention.suffix(), "")
        labels = [label.text() for label in page.findChildren(QLabel)]
        self.assertIn("days", labels)
        self.assertIn("(0 = keep until I delete them)", labels)

    def test_clearing_the_session_clears_the_analysis_panel(self):
        window = MainWindow(settings.Settings(), HistoryStore())
        window.resize(1380, 860)
        window.show()
        self.app.processEvents()

        window.scan_page.add_report(report("sample.exe", "HIGH", 45))
        window.scan_page._flush()
        window.scan_page.table.selectRow(0)
        self.app.processEvents()
        self.assertEqual(window.detail.stack.currentIndex(), 1)
        self.assertIsNotNone(window.detail._report)

        window.scan_page.clear()
        self.app.processEvents()
        self.assertEqual(window.detail.stack.currentIndex(), 0)
        self.assertIsNone(window.detail._report)
        self.assertEqual(window.scan_page.table.rowCount(), 0)

    def test_intro_uses_the_wizard_size_on_a_large_and_a_small_screen(self):
        large = mock.Mock()
        large.availableGeometry.return_value = QRect(0, 0, 1920, 1080)
        self.assertEqual(intro.stage_size(large), QSize(903, 651))
        self.assertEqual(intro.stage_size(None), QSize(903, 651))

        small = mock.Mock()
        small.availableGeometry.return_value = QRect(0, 0, 800, 800)
        self.assertEqual(intro.stage_size(small), QSize(720, 651))

    def test_the_intro_window_is_the_stage_size_then_grows_to_the_normal_window(self):
        window = MainWindow(settings.Settings(), HistoryStore())
        target = QSize(1380, 860)
        window.resize(target)

        cover = _Cover()
        with mock.patch.object(motion, "ENABLED", False):
            app_module._fit_intro_window(window, cover, target, intro)
            self.assertLessEqual(window.width(), target.width())
            self.assertLessEqual(window.height(), target.height())
            cover.finished.emit()
            self.app.processEvents()

        self.assertEqual((window.width(), window.height()), (target.width(), target.height()))
        self.assertEqual(window.minimumWidth(), 960)


if __name__ == "__main__":
    unittest.main()
