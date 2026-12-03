"""Dark/light palettes and the application stylesheet. No Qt imports, so the
colors can also be used by painted widgets and tests."""

PALETTES = {
    "arctic_light": {
        "bg": "#f4f7fb", "panel": "#ffffff", "panel2": "#e9eff6", "border": "#cfd9e5",
        "text": "#102a43", "muted": "#52667a", "accent": "#087e8b", "accent_hover": "#0b95a3",
        "accent_soft": "#d7f0f1", "input": "#fbfdff", "on_accent": "#ffffff", "danger": "#b42318",
        "check": "#8496aa",
    },
    "violet_eclipse": {
        "bg": "#070610", "panel": "#11101d", "panel2": "#1b192a", "border": "#302b48",
        "text": "#eeeafb", "muted": "#aaa4c5", "accent": "#b7a0ff", "accent_hover": "#cbbaff",
        "accent_soft": "#29213f", "input": "#0d0c17", "on_accent": "#1b1234", "danger": "#ff778f",
        "check": "#6e6693",
    },
}
THEME_LABELS = {
    "violet_eclipse": "Violet Eclipse",
    "arctic_light": "White",
}

# Bright status colours (green, amber, red...) are made for dark backgrounds; as text on the light theme they
# are hard to read, so text uses these deeper shades there. Fills (badges, chart arcs) keep the bright ones.
_LIGHT_INK = {"#22c55e": "#166534", "#eab308": "#854d0e", "#ef4444": "#b91c1c", "#f97316": "#b43f0b",
              "#38bdf8": "#0369a1", "#a78bfa": "#6d28d9", "#f59e0b": "#b45309", "#94a3b8": "#64748b",
              "#f87171": "#b42318", "#fb7185": "#b42318"}

_current = "violet_eclipse"


def set_theme(name):
    global _current
    _current = name if name in PALETTES else "violet_eclipse"


def current_name():
    return _current


def is_light():
    return _current == "arctic_light"


def ink(color):
    """A status colour as readable text on the current theme."""
    return _LIGHT_INK.get(str(color).lower(), color) if is_light() else color


def colors():
    return PALETTES[_current]


_QSS = """
* { font-size: 13px; }
QMainWindow, QWidget#root { background: @bg; }
QWidget#analysisOverlay { background: rgba(2, 10, 24, 190); }
QWidget { color: @text; }
QDialog, QMessageBox { background: @bg; }
QScrollArea, QScrollArea > QWidget > QWidget { background: transparent; }
QFrame#sidebar { background: @panel_a; border-right: 1px solid @border; }
QLabel#logo { font-size: 24px; font-weight: 700; }
QLabel#h1 { font-size: 20px; font-weight: 700; }
QLabel#h2 { font-size: 14px; font-weight: 600; }
QLabel#muted { color: @muted; }
QLabel#tagline { color: @muted; font-size: 12px; }
QLabel#statValue { font-size: 24px; font-weight: 700; }
QPushButton { background: @panel2; border: 1px solid @border; border-radius: 8px; padding: 7px 14px; }
QPushButton:hover { border-color: @accent; }
QPushButton:disabled { color: @muted; }
QPushButton#primary { background: @accent; border-color: @accent; color: @on_accent; font-weight: 600; }
QPushButton#primary:hover { background: @accent_hover; }
QPushButton#danger { color: @danger; }
QPushButton[nav="true"] { text-align: left; padding: 9px 12px; border: none; background: transparent; }
QPushButton[nav="true"]:hover { background: @panel2; }
QPushButton[nav="true"]:checked { background: @accent; color: @on_accent; font-weight: 600; }
QPushButton#viewlabel { border: none; background: transparent; padding: 2px 1px; color: @muted; font-size: 12px; }
QPushButton#viewlabel:hover { color: @text; }
QPushButton#viewlabel[active="true"] { color: @text; font-weight: 700; }
QFrame#notice { background: @accent_soft; border: 1px solid @accent; border-radius: 8px; }
QFrame#notice QLabel { background: transparent; color: @text; font-size: 12px; }
QToolButton#noticeclose { border: none; background: transparent; color: @muted; font-size: 16px; font-weight: 700; padding: 0 4px; }
QToolButton#noticeclose:hover { color: @text; }
QToolButton[info="true"] { border: 1px solid @border; border-radius: 10px; min-width: 20px; max-width: 20px; min-height: 20px; max-height: 20px; padding: 0; font-weight: 700; background: @panel; color: @muted; }
QToolButton[info="true"]:hover { color: @accent; border-color: @accent; }
QPushButton[chip="true"] { border-radius: 14px; padding: 4px 12px; background: @panel2; }
QPushButton[chip="true"]:checked { background: @accent; border-color: @accent; color: @on_accent; font-weight: 600; }
QPushButton[tab="true"] { background: transparent; border: none; border-bottom: 2px solid transparent; border-radius: 0; color: @muted; padding: 6px 10px; }
QPushButton[tab="true"]:hover { color: @text; }
QPushButton[tab="true"]:checked { color: @text; border-bottom: 2px solid @accent; font-weight: 600; }
QToolButton#tabArrow { background: @panel2; border: 1px solid @border; border-radius: 7px; padding: 4px 9px; color: @text; font-weight: 600; }
QToolButton#tabArrow:hover { border-color: @accent; color: @accent; }
QToolButton#tabArrow:disabled { color: @muted; background: transparent; }
QFrame#kpi { background: @panel; border: 1px solid @border; border-radius: 12px; }
QFrame#kpi:hover { border-color: @accent; background: @panel2; }
QPushButton[section="true"] { text-align: left; background: transparent; border: none; padding: 6px 2px; font-weight: 600; }
QPushButton[section="true"]:hover { color: @accent_hover; }
QFrame#row { border-bottom: 1px solid @border; }
QFrame#card { background: @panel; border: 1px solid @border; border-radius: 12px; }
QFrame#card[statcard="true"]:hover { border-color: @accent; background: @panel2; }
QFrame#card[active="true"] { border-color: @accent; background: @accent_soft; }
QFrame#drop { background: @panel; border: 2px dashed @border; border-radius: 14px; }
QFrame#drop[hover="true"] { border-color: @accent; background: @panel2; }
QLineEdit, QSpinBox, QDoubleSpinBox, QComboBox { background: @input; border: 1px solid @border; border-radius: 8px; padding: 6px 8px; selection-background-color: @accent; }
/* A drop-down is a flat field: no 1 px border above and below (it read as a grey bar at 125% scaling) and no
   native separator line at the right (it read as a chopped edge). The native chevron stays, with room around it. */
QComboBox { background: @panel2; border: 0; border-radius: 8px; padding: 7px 28px 7px 10px; }
QComboBox:hover { background: @accent_soft; }
QComboBox::drop-down { border: 0; background: transparent; width: 26px; }
QComboBox::down-arrow { image: none; }        /* Combo.paintEvent draws the chevron in the theme's colour */
QComboBox QAbstractItemView { background: @panel2; border: 0; outline: 0; selection-background-color: @accent_soft; }
QComboBox QAbstractItemView::item { background: @panel2; }
QComboBox QAbstractItemView::item:hover { background: @accent_soft; color: @text; }
QComboBox QAbstractItemView::item:selected { background: @accent_soft; color: @text; }
QPlainTextEdit { background: @input; color: @text; border: none; border-radius: 8px; padding: 8px; font-family: Consolas, "DejaVu Sans Mono", monospace; font-size: 12px; }
/* Findings, Details, PE text and the other plain-text tabs sit on the panel itself, like Raw JSON, instead of on a
   slightly lighter block. */
QPlainTextEdit#plainTextView { background: transparent; }
QListWidget { background: transparent; color: @text; border: none; padding: 4px; }
QListWidget::viewport { background: transparent; }
QListWidget::item { padding: 4px 6px; }
QListWidget::item:selected { background: @accent_soft; color: @text; }
QTextEdit#rawJson { background: transparent; color: @text; border: none; padding: 8px; font-family: Consolas, "DejaVu Sans Mono", monospace; font-size: 12px; }
QCheckBox, QRadioButton { spacing: 8px; }
/* Check boxes, item-view checks and radio buttons are painted by ryzage_gui.ui.indicators: a rounded box with an
   accent tick, or a circle with an accent ring and centre dot. A sheet rule for ::indicator would take that drawing
   away from the proxy, and the old checked rules filled the control with a solid accent block. */
QTableWidget { background: @panel; alternate-background-color: @panel2; border: 1px solid @border; border-radius: 10px; gridline-color: transparent; selection-background-color: @accent_soft; selection-color: @text; }
/* The Watch folders list is a list of controls, not a results list: the row keeps its own striped background. Its
   delegate clears the selected/focus paint state, so this transparent highlight has nothing to reveal. */
QTableWidget#watchTable { selection-background-color: transparent; }
QTableWidget::item { padding: 4px 6px; }
QHeaderView::section { background: @panel2; color: @muted; border: none; border-bottom: 1px solid @border; padding: 8px; font-weight: 600; }
QTabWidget::pane { border: 1px solid @border; border-radius: 10px; top: -1px; background: @panel; }
QTabBar::tab { background: transparent; color: @muted; padding: 8px 14px; border: none; border-bottom: 2px solid transparent; }
QTabBar::tab:selected { color: @text; border-bottom: 2px solid @accent; }
QProgressBar { background: @input; border: 1px solid @border; border-radius: 6px; max-height: 12px; text-align: center; }
QProgressBar::chunk { background: @accent; border-radius: 5px; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 0; }
QScrollBar::handle:vertical { background: @border; border-radius: 5px; min-height: 30px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar:horizontal { background: transparent; height: 10px; }
QScrollBar::handle:horizontal { background: @border; border-radius: 5px; min-width: 30px; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
QSplitter::handle:horizontal { background: @border; width: 3px; }
QSplitter::handle:horizontal:hover, QSplitter::handle:horizontal:pressed { background: @accent; }
QWidget#scanpage QPushButton { padding: 4px 10px; font-size: 12px; border-radius: 7px; }
QWidget#scanpage QPushButton[tab="true"], QWidget#scanpage QPushButton[section="true"] { padding: 4px 6px; }
QWidget#scanpage QFrame#kpi, QWidget#scanpage QFrame#card { border-radius: 10px; }
QWidget#scanpage QLabel#statValue { font-size: 20px; }
QWidget#scanpage QCheckBox { font-size: 12px; }
QWidget#overlay, QWidget#techniqueOverlay { background: rgba(5, 5, 12, 0.68); }
QFrame#popup { background: @panel; border: 1px solid @border; border-radius: 14px; }
QFrame#popup QLabel { background: transparent; }
QFrame#popup QLabel#popupTitle { color: @text; font-size: 17px; font-weight: 700; }
QFrame#popup QLabel#popupBody { color: @text; font-size: 14px; }
QFrame#popup QPushButton { min-width: 64px; min-height: 30px; padding: 5px 10px; }
QFrame#analysisPopup, QFrame#aboutCard { background: @panel; border: 1px solid @border; border-radius: 14px; }
QFrame#analysisPopup QLabel, QFrame#aboutCard QLabel { background: transparent; }
QFrame#analysisPopup QLabel#muted, QFrame#aboutCard QLabel#muted { color: @muted; }
QFrame#aboutCard QLabel#aboutLinks { color: @accent; }
QToolTip { background: @panel2; color: @text; border: 1px solid @border; padding: 4px; }
QMenuBar { background: @panel; }
QMenuBar::item:selected, QMenu::item:selected { background: @accent_soft; }
QMenu { background: @panel; border: 1px solid @border; }
QStatusBar { background: @panel; color: @muted; }
"""


def stylesheet(name=None):
    palette = PALETTES.get(name or _current, PALETTES["violet_eclipse"])
    qss = _QSS
    h = palette["panel"].lstrip("#")
    qss = qss.replace("@panel_a", "rgba({}, {}, {}, 0.86)".format(int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)))
    for key in sorted(palette, key=len, reverse=True):  # longest first: @accent_soft before @accent
        qss = qss.replace("@" + key, palette[key])
    return qss
