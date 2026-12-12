from __future__ import annotations

import sys
from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtWidgets import QApplication

from .single_instance import SingleInstanceGuard
from .theme import ZapretStyle
from .ui_main import MainWindow


class _WakeBridge(QObject):
    wake_requested = Signal()


def main() -> int:
    wait_flag = "--wait-instance" in sys.argv
    guard = SingleInstanceGuard()
    if not guard.acquire(wait_sec=5.0 if wait_flag else 0.0):
        guard.notify_existing()
        return 0

    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    app = QApplication(sys.argv)
    app.setStyle(ZapretStyle("Fusion"))
    app.setApplicationName("Zapret 2.0 Manager")
    app.setQuitOnLastWindowClosed(False)

    win = MainWindow()
    win._instance_guard = guard  # type: ignore[attr-defined]
    bridge = _WakeBridge(app)
    bridge.wake_requested.connect(win._restore_from_tray)
    guard.start_listener(bridge.wake_requested.emit)

    if not win.cfg.start_minimized:
        win.show()
        QTimer.singleShot(150, win._restore_from_tray)
    try:
        return app.exec()
    finally:
        guard.release()


if __name__ == "__main__":
    raise SystemExit(main())
