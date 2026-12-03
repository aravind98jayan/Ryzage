"""Application entry point."""

import os
import sys


def _single_instance_lock():
    """Keep two copies of the app from running at once (they would fight over one history database).
    Returns the held lock, False if another copy is running, or None if locking is impossible here.
    It fails open: only a live competing copy blocks startup, never a lock-file problem. A lock left by a
    crashed copy is detected as stale by Qt and taken over."""
    try:
        from PySide6.QtCore import QLockFile
        from ryzage_gui.core import paths
        import os
        lock = QLockFile(os.path.join(paths.data_dir(), "ryzage.lock"))
        lock.setStaleLockTime(0)           # never stale by age alone; a lock whose process has died is still taken over
        if lock.tryLock(200):
            _LOCKS.append(lock)            # keep a reference for the life of the process
            return lock
        return False if lock.error() == QLockFile.LockError.LockFailedError else None
    except Exception:  # noqa: BLE001
        return None


_LOCKS = []
_SERVERS = []


def _send_to_running(files, show=True, wait=10.0):
    """Hand files to the copy that is already running (right-click scan). Retries for a few seconds because that copy may
    still be starting. Returns True when it accepted the request."""
    import time
    try:
        from PySide6.QtNetwork import QLocalSocket
        from ryzage_gui.core import ipc, paths
    except Exception:  # noqa: BLE001
        return False
    name = ipc.server_name(paths.data_dir())
    deadline = time.monotonic() + wait
    while True:
        socket = QLocalSocket()
        socket.connectToServer(name)
        if socket.waitForConnected(300):
            socket.write(ipc.encode(files, show))
            ok = socket.waitForBytesWritten(1500)
            socket.disconnectFromServer()
            return bool(ok)
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.25)


def _start_ipc_server(window):
    """Listen for files sent by right-click scans and second starts. Only this user can connect."""
    try:
        from PySide6.QtNetwork import QLocalServer
        from ryzage_gui.core import ipc, paths
    except Exception:  # noqa: BLE001
        return None
    name = ipc.server_name(paths.data_dir())
    QLocalServer.removeServer(name)                   # a leftover from a crashed copy
    server = QLocalServer(window)
    server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
    if not server.listen(name):
        return None
    buffers = {}

    def handle(socket):
        raw = bytes(buffers.pop(socket, b""))
        if raw:
            request = ipc.decode(raw)
            window.external_request(request["paths"], request["show"])

    def new_connection():
        while server.hasPendingConnections():
            socket = server.nextPendingConnection()
            buffers[socket] = bytearray()

            def ready(sock=socket):
                buffers[sock] += bytes(sock.readAll())
                if len(buffers[sock]) > ipc.MAX_MESSAGE_BYTES:
                    buffers.pop(sock, None)
                    sock.abort()
                elif b"\n" in buffers[sock]:
                    handle(sock)
                    sock.disconnectFromServer()

            socket.readyRead.connect(ready)
            socket.disconnected.connect(lambda sock=socket: (handle(sock), sock.deleteLater()))

    server.newConnection.connect(new_connection)
    _SERVERS.append(server)
    return server


def cleanup():
    """Headless vault clean-up (`gui.py --vault-cleanup`), started by the operating system's scheduler. Moves vault
    files past their time limit to the Recycle Bin / Trash and records the banner the app shows on its next start."""
    from ryzage_gui.core import crashlog, settings as settings_mod, vaultcare
    from ryzage_gui.core.history import HistoryStore
    crashlog.install()
    settings = settings_mod.load()
    store = HistoryStore()
    try:
        vaultcare.run(store, settings.vault_retention_days)
    finally:
        store.close()
    return 0


def _fit_intro_window(window, cover, target, intro_mod):
    """Play the intro at the wizard's size, then grow to the window's normal size.

    On the first run the intro covers the wizard (already 903x651); on later runs it covers the main window.
    Without this the loading surface jumped from the wizard's size to the full window on the second launch.
    """
    from PySide6.QtCore import QEasingCurve, QPoint, QPropertyAnimation, QRect
    from PySide6.QtGui import QGuiApplication
    from ryzage_gui.ui import motion

    window.setMinimumSize(0, 0)                  # the stage is narrower than the main window's 960 px minimum
    window.resize(intro_mod.stage_size(window.screen() or QGuiApplication.primaryScreen()))

    def restore():
        window.setMinimumSize(960, 560)
        screen = window.screen()
        if screen is None:
            window.resize(target)
            return
        available = screen.availableGeometry()
        end = QRect(QPoint(available.x() + (available.width() - target.width()) // 2,
                           available.y() + (available.height() - target.height()) // 2), target)
        if not motion.ENABLED:
            window.setGeometry(end)
            return
        anim = QPropertyAnimation(window, b"geometry", window)
        anim.setDuration(320)
        anim.setStartValue(window.geometry())
        anim.setEndValue(end)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        anim.start()
        window._intro_grow_anim = anim          # the animation must stay referenced until it ends

    cover.finished.connect(restore)


def run(argv=None):
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError:
        sys.stderr.write("PySide6 is not installed. Run:  pip install -r requirements-gui.txt\n")
        return 1

    from ryzage_gui.core import crashlog, secrets, settings as settings_mod
    from ryzage_gui.core.history import HistoryStore
    from ryzage_gui.ui.main_window import MainWindow

    settings = settings_mod.load()
    sys.setswitchinterval(0.001)     # worker threads hand the interpreter lock back sooner, so the window stays responsive
    crashlog.install()
    app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName("Ryzage")
    app.setOrganizationName("Ryzage")
    app.setStyle("Fusion")  # identical rendering on Windows 11 and Linux; the stylesheet does the rest
    from ryzage_gui.ui import indicators
    indicators.install()    # check boxes show a tick and radio buttons a ring with a dot, not a filled block
    from ryzage_gui.ui.widgets import make_app_icon
    app.setWindowIcon(make_app_icon())        # title bars, Alt-Tab and the taskbar all use the Ryzage logo
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Ryzage.Dashboard.2")   # own taskbar group + icon
        except Exception:  # noqa: BLE001 - cosmetic only
            pass

    from ryzage_gui.core import ipc
    files = ipc.paths_from_argv((argv if argv is not None else sys.argv)[1:])      # a file or folder named on the command line
    lock = _single_instance_lock()
    if lock is False:
        if _send_to_running(files, show=True):
            return 0                                   # the open copy took the request: no message needed
        from PySide6.QtWidgets import QMessageBox
        QMessageBox.information(None, "Ryzage is already running",
                                "Ryzage is already open. Look for its window or its tray icon.")
        return 0

    secrets.apply_to_environment()
    store = HistoryStore()
    window = MainWindow(settings, store)
    window.apply_theme()
    from ryzage_gui.ui import intro as intro_mod
    if not settings.onboarded:
        window.run_setup(first=True)   # skipping keeps it pending; it is offered again next launch
    if not files:                      # a right-click scan should start at once, without the intro in the way
        cover = intro_mod.play_once(window)    # the arc reveal plays over the main window on a normal launch
        if cover is not None:
            _fit_intro_window(window, cover, window.size(), intro_mod)
            if getattr(window, "stream", None) is not None:
                window.stream.set_overlay_active(True)          # the intro covers the window: freeze the stream behind it
                cover.finished.connect(lambda: window.stream.set_overlay_active(False))
    window.show()
    _start_ipc_server(window)
    if files:
        from PySide6.QtCore import QTimer
        QTimer.singleShot(800, lambda: window.external_request(files, False))      # started from the right-click menu
    if store.recovered_note:
        from PySide6.QtWidgets import QMessageBox
        QMessageBox.warning(window, "History was reset", store.recovered_note)
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(run())
