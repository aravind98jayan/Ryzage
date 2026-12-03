#!/usr/bin/env python3
"""Launch the Ryzage desktop dashboard:  python gui.py"""

import sys

if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()           # the packaged app starts its scan worker as a second copy of itself
    if "--vault-cleanup" in sys.argv:          # started by the OS scheduler: no window, no Qt
        from ryzage_gui.app import cleanup
        raise SystemExit(cleanup())
    from ryzage_gui.app import run
    raise SystemExit(run())
