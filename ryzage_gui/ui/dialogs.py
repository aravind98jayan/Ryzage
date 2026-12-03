"""Confirmation dialog with our own button labels. A module-level function so tests and the self-test can replace it."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QMessageBox, QWidget


_overlay = None          # the main window's in-window pop-up; when set, questions appear inside the window


def set_overlay(overlay):
    global _overlay
    _overlay = overlay


def _for_parent(parent):
    """Prefer the overlay belonging to this window over a stale module-level reference."""
    try:
        root = parent.window() if parent is not None else None
        if root is not None:
            candidates = [root] + root.findChildren(QWidget)
            for widget in candidates:
                if widget.objectName() == "overlay" and callable(getattr(widget, "ask", None)):
                    return widget
    except RuntimeError:
        pass
    return _overlay


def _hush_background(parent, milliseconds=500):
    """Pause animated repainting while an in-window message is being laid out or shown."""
    try:
        root = parent.window() if parent is not None else None
        stream = getattr(root, "stream", None)
        if stream is not None:
            stream.hush(milliseconds)
    except RuntimeError:
        pass


def information(parent, title, text):
    """Show action feedback in the app, with a native fallback for standalone callers."""
    _hush_background(parent)
    overlay = _for_parent(parent)
    if overlay is not None:
        overlay.show_message(title, text)
        return
    QMessageBox.information(parent, title, text)


def warning(parent, title, text):
    """Keep operation errors in the same in-window dialog as confirmations."""
    _hush_background(parent)
    overlay = _for_parent(parent)
    if overlay is not None:
        overlay.show_message(title, text)
        return
    QMessageBox.warning(parent, title, text)


def confirm(parent, title, text, yes_label, detail="", no_label="No"):
    """Ask a yes/no question. Returns True only if the user clicked the yes button. No is the default and the
    Escape button, so pressing Enter never confirms something by accident."""
    _hush_background(parent)
    overlay = _for_parent(parent)
    if overlay is not None:
        answer = overlay.ask(title, text + ("\n\n" + detail if detail else ""), yes_label, no_label)
        if answer:
            _hush_background(parent)
        return answer
    box = QMessageBox(QMessageBox.Icon.Question, title, text, QMessageBox.StandardButton.NoButton, parent)
    box.setTextFormat(Qt.TextFormat.PlainText)        # file names come from untrusted files
    if detail:
        box.setInformativeText(detail)
    yes = box.addButton(yes_label, QMessageBox.ButtonRole.AcceptRole)
    no = box.addButton(no_label, QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(no)
    box.setEscapeButton(no)
    box.exec()
    return box.clickedButton() is yes
