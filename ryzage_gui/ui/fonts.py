"""The bundled wordmark font.

The Ryzage name is painted by ``AnimatedWordmark``, so it needs a real font family. Audiowide (SIL Open Font
License) ships with the app, which keeps the wordmark identical on every PC. The face is loaded once per
process; a missing file falls back to the system UI font instead of failing.
"""

import os

from PySide6.QtGui import QFontDatabase


FONT_DIR = os.path.join(os.path.dirname(__file__), "assets", "fonts")
FONT_FILE = "Audiowide-Regular.ttf"

_family = None


def family():
    """Return the family name to paint the wordmark with (Audiowide, or the system UI font as a fallback)."""
    global _family
    if _family is None:
        _family = "Segoe UI"
        path = os.path.join(FONT_DIR, FONT_FILE)
        if os.path.exists(path):
            handle = QFontDatabase.addApplicationFont(path)
            if handle >= 0:
                names = QFontDatabase.applicationFontFamilies(handle)
                _family = names[0] if names else _family
    return _family
