"""Round 2.42.161: no focus box around a clicked result, and two settings start off.

The results table keeps its selected-row tint but drops the focus rectangle, and the Explorer right-click entry and
the update reminder are unchecked until the user ticks them and presses Save settings.
"""

import os
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("RYZAGE_HOME", tempfile.mkdtemp(prefix="ryzage_test_"))

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import (
    QApplication, QStyle, QStyleOptionViewItem, QTableWidget, QTableWidgetItem,
)

from ryzage_gui.core import arrival, settings
from ryzage_gui.core.history import HistoryStore
from ryzage_gui.ui.main_window import MainWindow
from ryzage_gui.ui.pages import ResultsTable, SettingsPage, _NoFocusFrameDelegate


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
        arrival.SHUTTING_DOWN.clear()

    def test_both_switches_are_off_in_the_default_settings(self):
        s = settings.Settings()
        self.assertFalse(s.update_remind)
        self.assertFalse(s.context_menu)

    def test_settings_page_ignores_a_leftover_registry_entry(self):
        """The Explorer switch follows the saved setting, so a menu left from an older run does not tick it."""
        with mock.patch("ryzage_gui.ui.pages.shellmenu.is_registered", return_value=True):
            page = SettingsPage(settings.Settings())
        self.assertFalse(page.update_remind.isChecked())
        self.assertFalse(page.context_box.isChecked())

    def test_the_switches_are_saved_only_when_the_user_ticks_and_saves(self):
        page = SettingsPage(settings.Settings())
        requested = []
        page.context_menu_requested.connect(requested.append)
        with mock.patch("ryzage_gui.ui.pages.shellmenu.is_registered", return_value=False), \
                mock.patch("ryzage_gui.ui.pages.shellmenu.register") as register, \
                mock.patch("ryzage_gui.ui.pages.shellmenu.unregister") as unregister:
            page.update_remind.setChecked(True)
            page.context_box.setChecked(True)
            page._save()
            register.assert_not_called()                      # applied by the window after the save, not here
            unregister.assert_not_called()
        self.assertTrue(page.settings.update_remind)
        self.assertTrue(page.settings.context_menu)
        self.assertEqual(requested, [True])

        again = SettingsPage(page.settings)                   # reopening shows the saved state
        self.assertTrue(again.update_remind.isChecked())
        self.assertTrue(again.context_box.isChecked())

    def test_saving_the_explorer_switch_applies_and_persists_it(self):
        state = {"on": False}

        def register():
            state["on"] = True
            return True, "added"

        def unregister():
            state["on"] = False
            return True, "removed"

        window = MainWindow(settings.Settings(), HistoryStore(":memory:"))
        window.resize(1200, 860)
        window.show()
        self.app.processEvents()
        page = window.settings_page
        page.settings_changed.disconnect(window._settings_changed)   # keep background tasks out of the test
        with mock.patch("ryzage_gui.core.shellmenu.is_registered", side_effect=lambda: state["on"]), \
                mock.patch("ryzage_gui.core.shellmenu.register", side_effect=register) as reg, \
                mock.patch("ryzage_gui.core.shellmenu.unregister", side_effect=unregister) as unreg:
            page.context_box.setChecked(True)
            page._save()
            self.app.processEvents()
            self.assertTrue(window.settings.context_menu)
            reg.assert_called_once()

            page.context_box.setChecked(False)
            page._save()
            self.app.processEvents()
            self.assertFalse(window.settings.context_menu)
            unreg.assert_called_once()

    def test_a_clicked_result_keeps_the_row_tint_but_has_no_focus_box(self):
        table = QTableWidget(1, 2)
        table.setItem(0, 1, QTableWidgetItem("entropy.py"))
        index = table.model().index(0, 1)

        option = QStyleOptionViewItem()
        option.state = (QStyle.StateFlag.State_Enabled | QStyle.StateFlag.State_Selected
                        | QStyle.StateFlag.State_HasFocus)
        _NoFocusFrameDelegate(table).initStyleOption(option, index)

        self.assertFalse(option.state & QStyle.StateFlag.State_HasFocus)   # the box around the cell is gone
        self.assertTrue(option.state & QStyle.StateFlag.State_Selected)    # the row highlight stays
        self.assertEqual(option.text, "entropy.py")

    def test_the_results_table_installs_the_no_focus_delegate(self):
        table = ResultsTable()
        self.assertIsInstance(table.itemDelegate(), _NoFocusFrameDelegate)


if __name__ == "__main__":
    unittest.main()
