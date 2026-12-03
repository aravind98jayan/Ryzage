"""A pop-up that lives inside the main window instead of opening a window of its own.

It covers the window with a dimmed layer and shows one card in the middle. Clicking the dimmed part, pressing Esc,
Enter or the button closes it. Nothing underneath can be clicked while it is open (the layer takes the mouse).
"""

from PySide6.QtCore import QEvent, QEventLoop, Qt, QVariantAnimation, Signal
from PySide6.QtWidgets import QFrame, QGraphicsBlurEffect, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from ryzage_gui.ui import motion
from ryzage_gui.ui.widgets import WrapLabel

IN_MS, OUT_MS, RISE_PX = 190, 120, 30


def _set_overlay_stream(host, active):
    try:
        window = host.window()
        stream = getattr(window, "stream", None)
        if stream is not None:
            stream.set_overlay_active(active)
    except RuntimeError:
        pass


class AboutOverlay(QWidget):
    """Theme-aware about card with a temporary blur over the app pages."""

    def __init__(self, host, blurred_widgets, version):
        super().__init__(host)
        self._host = host
        self._blurred_widgets = tuple(blurred_widgets)
        self._blurred = []
        self.setObjectName("overlay")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 24, 24, 24)
        outer.addStretch(1)
        self.card = QFrame()
        self.card.setObjectName("aboutCard")
        self.card.setMaximumWidth(520)
        layout = QVBoxLayout(self.card)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)
        title = QLabel("About Ryzage")
        title.setObjectName("h1")
        description = WrapLabel(
            "Ryzage is a desktop tool for static malware triage and file monitoring. It reads files for analysis but "
            "never runs them. Its risk score combines signals such as file metadata, hashes, strings, YARA matches, "
            "and (for Windows executables) PE structure and signature details. Scores are clues for triage, not proof "
            "that a file is malicious or safe.\n\n"
            "Use folder protection and scheduled scans to review new or changed files, then follow results in the "
            "Needs attention queue and scan history. Pro view adds evidence, plain-language explanations, MITRE ATT&CK "
            "mappings, and exports. You can trust a known file, move a suspicious file to quarantine, or send it to "
            "the Recycle Bin. Optional VirusTotal checks send only a file hash; the file itself is never uploaded.\n\n"
            "Ryzage is intended to help investigate files. It does not replace endpoint protection or expert review.")
        description.setObjectName("aboutDescription")
        description.setTextFormat(Qt.TextFormat.PlainText)
        support = QLabel("Support")
        support.setObjectName("h2")
        links = QLabel('<i><a href="https://github.com/aravind98jayan">github.com/aravind98jayan</a>'
                       '&nbsp;&nbsp;|&nbsp;&nbsp;<a href="mailto:decyfer98@proton.me">decyfer98@proton.me</a></i>')
        links.setObjectName("aboutLinks")
        links.setOpenExternalLinks(True)
        version_label = QLabel("Version {}".format(version))
        version_label.setObjectName("muted")
        close = QPushButton("Close")
        close.setObjectName("primary")
        close.clicked.connect(self.hide)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(close)
        layout.addWidget(title)
        layout.addWidget(description)
        layout.addWidget(version_label)
        layout.addWidget(support)
        layout.addWidget(links)
        layout.addLayout(buttons)
        outer.addWidget(self.card, 0, Qt.AlignmentFlag.AlignHCenter)
        outer.addStretch(1)
        host.installEventFilter(self)
        self.hide()

    def show(self):
        _set_overlay_stream(self._host, True)
        for widget in self._blurred_widgets:
            if widget.graphicsEffect() is None:
                effect = QGraphicsBlurEffect(widget)
                effect.setBlurRadius(8)
                widget.setGraphicsEffect(effect)
                self._blurred.append(widget)
        self.setGeometry(self._host.rect())
        super().show()
        self.raise_()
        self.setFocus(Qt.FocusReason.PopupFocusReason)

    def hideEvent(self, event):  # noqa: N802 - Qt name
        _set_overlay_stream(self._host, False)
        for widget in self._blurred:
            try:
                widget.setGraphicsEffect(None)
            except RuntimeError:
                pass
        self._blurred.clear()
        super().hideEvent(event)

    def eventFilter(self, obj, event):  # noqa: N802 - Qt name
        if obj is self._host and event.type() == QEvent.Type.Resize:
            self.setGeometry(self._host.rect())
        return False

    def mousePressEvent(self, event):  # noqa: N802 - Qt name
        if not self.card.geometry().contains(event.position().toPoint()):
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


class MessageOverlay(QWidget):
    closed = Signal()

    CARD_MAX_WIDTH = 460
    CARD_MIN_WIDTH = 300

    def __init__(self, host):
        super().__init__(host)
        self._host = host
        self.setObjectName("overlay")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)      # lets the stylesheet paint the dimmed layer
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        outer = self._outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 24, 24, 24)
        self._anim = None
        self._closing = False
        self.card = QFrame()
        self.card.setObjectName("popup")
        self.card.setMinimumWidth(self.CARD_MIN_WIDTH)
        self.card.setMaximumWidth(self.CARD_MAX_WIDTH)
        inner = QVBoxLayout(self.card)
        inner.setContentsMargins(24, 22, 24, 20)
        inner.setSpacing(12)
        self.title = WrapLabel("")                   # wrapped text that always gets the height it needs (the card was cutting the last line)
        self.title.setObjectName("popupTitle")
        self.body = WrapLabel("")
        self.body.setObjectName("popupBody")
        self.body.setTextFormat(Qt.TextFormat.PlainText)          # text can contain file names: never rendered as HTML
        self.body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        row = QHBoxLayout()
        row.addStretch(1)
        self.ok = QPushButton("OK")
        self.ok.setObjectName("primary")
        self.ok.setDefault(True)
        self.ok.clicked.connect(self.dismiss)
        self.no = QPushButton("No")                  # only shown while a yes / no question is open
        self.no.clicked.connect(lambda: self._answer(False))
        self.no.hide()
        row.addWidget(self.no)
        row.addWidget(self.ok)
        self._loop = None                            # runs only while a yes / no question is open
        self._yes = False
        self._row = row
        self._choice_buttons = []                    # extra buttons while choose() is open
        self._choice = -1
        inner.addWidget(self.title)
        inner.addWidget(self.body)
        inner.addLayout(row)
        outer.addStretch(1)
        outer.addWidget(self.card, 0, Qt.AlignmentFlag.AlignHCenter)         # centred, never wider than CARD_MAX_WIDTH
        outer.addStretch(1)
        host.installEventFilter(self)                              # follow the window when it is resized
        self.hide()

    def showEvent(self, event):  # noqa: N802 - Qt name
        super().showEvent(event)
        _set_overlay_stream(self._host, True)

    def hideEvent(self, event):  # noqa: N802 - Qt name
        _set_overlay_stream(self._host, False)
        super().hideEvent(event)


    # ---- animation: the card rises a little without an opacity-composited surface ------------------------------
    def _stop_anim(self):
        anim, self._anim = self._anim, None
        if anim is not None:
            try:
                anim.stop()
            except RuntimeError:
                pass
        try:
            self.setGraphicsEffect(None)
            self._outer.setContentsMargins(24, 24, 24, 24)
        except RuntimeError:
            pass

    def _animate(self, closing, done=None):
        """Move the card slightly. `done` is called when it ends or motion is disabled."""
        self._stop_anim()
        if not closing:
            self._closing = False                  # a pop-up opened while the last one was still fading out
        if not motion.ENABLED or not self.isVisible():
            if done:
                done()
            return
        try:
            self._outer.setContentsMargins(24, 24 + (0 if closing else RISE_PX), 24, 24)
            anim = QVariantAnimation(self)
            anim.setDuration(OUT_MS if closing else IN_MS)
            anim.setStartValue(1.0 if closing else 0.0)
            anim.setEndValue(0.0 if closing else 1.0)
            anim.setEasingCurve(motion.smooth())

            def step(value):
                v = float(value)
                self._outer.setContentsMargins(24, 24 + int(round((1.0 - v) * RISE_PX)), 24, 24)

            def finished():
                if self._anim is anim:
                    self._anim = None
                    try:
                        self._outer.setContentsMargins(24, 24, 24, 24)
                    except RuntimeError:
                        pass
                if done:
                    done()
            anim.valueChanged.connect(step)
            anim.finished.connect(finished)
            self._anim = anim
            anim.start()
        except RuntimeError:
            if done:
                done()

    def _fade_out_and_wait(self):
        """For questions that wait in their own loop: move the card out before returning to the caller."""
        if not motion.ENABLED or not self.isVisible():
            return
        loop = QEventLoop(self)
        self._animate(True, loop.quit)
        if self._anim is not None:
            loop.exec()
        self._stop_anim()

    def ask(self, title, text, yes_label, no_label="No"):
        """A yes / no question shown inside the window. Waits for the answer (the rest of the app stays visible but
        cannot be clicked) and returns True only for the yes button. No is the default; Esc, Enter or a click outside means No."""
        if self._loop is not None:
            return False
        self.no.setText(no_label)
        self.no.show()
        self.ok.clicked.disconnect()
        self.ok.clicked.connect(lambda: self._answer(True))
        self.show_message(title, text, yes_label)
        self.ok.setDefault(False)
        self.no.setDefault(True)
        self.no.setFocus()
        self._yes = False
        self._loop = QEventLoop(self)
        self._loop.exec()
        self._loop = None
        self._fade_out_and_wait()
        self.no.hide()
        self.ok.clicked.disconnect()
        self.ok.clicked.connect(self.dismiss)
        self.ok.setDefault(True)
        self.hide()
        return self._yes

    def choose(self, title, text, labels, default=-1):
        """Several buttons inside the window. Returns the number of the button pressed, or -1 for Esc, Enter or a click
        outside. The first label is the main (highlighted) button; `default` is the one that has the focus."""
        if self._loop is not None or not labels:
            return -1
        self.card.setMinimumWidth(self.CARD_MIN_WIDTH)
        self.card.setMaximumWidth(self.CARD_MAX_WIDTH)
        self.ok.hide()
        self._choice = -1
        for number, label in enumerate(labels):
            button = QPushButton(label)
            if number == 0:
                button.setObjectName("primary")
            button.clicked.connect(lambda _=False, n=number: self._pick(n))
            self._row.addWidget(button)
            self._choice_buttons.append(button)
        self.title.setText(title)
        self.body.setText(text)
        self.card.layout().activate()
        self.card.adjustSize()
        self._outer.activate()
        self.setGeometry(self._host.rect())
        self.raise_()
        self.show()
        self._animate(False)
        self._choice_buttons[default if 0 <= default < len(labels) else len(labels) - 1].setFocus()
        self._loop = QEventLoop(self)
        self._loop.exec()
        self._loop = None
        self._fade_out_and_wait()
        for button in self._choice_buttons:
            self._row.removeWidget(button)
            button.deleteLater()
        self._choice_buttons = []
        self.ok.show()
        self.hide()
        return self._choice

    def _pick(self, number):
        self._choice = number
        if self._loop is not None:
            self._loop.quit()

    def _answer(self, yes):
        self._yes = bool(yes)
        if self._loop is not None:
            self._loop.quit()
        else:
            self.dismiss()

    def show_message(self, title, text, button="OK", preferred_width=None, max_width=None):
        self.title.setText(title)
        self.body.setText(text)
        self.ok.setText(button)
        cap = self.CARD_MAX_WIDTH if max_width is None else max(self.CARD_MIN_WIDTH, int(max_width))
        if preferred_width is None:
            self.card.setMinimumWidth(self.CARD_MIN_WIDTH)
            self.card.setMaximumWidth(cap)
        else:
            width = max(self.CARD_MIN_WIDTH, min(cap, int(preferred_width)))
            width = min(width, max(self.CARD_MIN_WIDTH, self._host.width() - 48))
            self.card.setMinimumWidth(width)
            self.card.setMaximumWidth(width)
        self.card.layout().activate()
        self.card.adjustSize()
        self._outer.activate()
        self.setGeometry(self._host.rect())
        self.raise_()
        self.show()
        self._animate(False)
        self.ok.setFocus()

    def dismiss(self):
        if self._loop is not None:
            self._answer(False)
            return
        if self.isVisible() and not self._closing:
            self._closing = True

            def finish():
                self._closing = False
                self._stop_anim()
                self.hide()
                self.closed.emit()
            self._animate(True, finish)

    # ---- behaviour -----------------------------------------------------
    def eventFilter(self, obj, event):  # noqa: N802 - Qt name
        if obj is self._host and event.type() == QEvent.Type.Resize and self.isVisible():
            self.setGeometry(self._host.rect())
        return False

    def mousePressEvent(self, event):  # noqa: N802 - Qt name
        if not self.card.geometry().contains(event.position().toPoint()):
            self.dismiss()
        event.accept()

    def keyPressEvent(self, event):  # noqa: N802 - Qt name
        if event.key() in (Qt.Key.Key_Escape, Qt.Key.Key_Return, Qt.Key.Key_Enter):
            if self._choice_buttons and event.key() != Qt.Key.Key_Escape:
                focused = self.focusWidget()                       # Enter presses the button that has the focus
                if isinstance(focused, QPushButton):
                    focused.click()
                event.accept()
                return
            self.dismiss()
            event.accept()
        else:
            super().keyPressEvent(event)
