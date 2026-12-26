"""Desktop tray helper. Keep Qt on a separate main thread from the webview."""

from __future__ import annotations

import json
import multiprocessing
import sys
import time
from multiprocessing.connection import Connection
from typing import Any

_COLORS = {"quarantine": "#ef4444", "review": "#f59e0b", "audit": "#38bdf8", "enforce": "#10b981"}


def status(locked: bool, busy: bool, audit: bool) -> str:
    return "quarantine" if locked else "review" if busy else "audit" if audit else "enforce"


def _icon(state: str, *, alert: bool = False) -> Any:
    from PySide6.QtCore import QPoint, Qt
    from PySide6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap, QPolygon

    image = QPixmap(64, 64)
    image.fill(Qt.GlobalColor.transparent)
    pen = QPainter(image)
    try:
        pen.setRenderHint(QPainter.RenderHint.Antialiasing)
        pen.setBrush(QColor("#0e283d"))
        pen.setPen(QPen(QColor("#38bdf8"), 3))
        pen.drawRoundedRect(3, 3, 57, 57, 13, 13)
        pen.setPen(QPen(QColor("#34d399"), 3))
        pen.drawPolygon(QPolygon([QPoint(x, y) for x, y in ((31, 11), (48, 18), (45, 37),
                                                              (31, 50), (17, 37), (14, 18))]))
        pen.drawPolyline(QPolygon([QPoint(23, 30), QPoint(29, 36), QPoint(40, 23)]))
        pen.setPen(QPen(QColor("#111827"), 2))
        pen.setBrush(QColor(_COLORS[state]))
        pen.drawEllipse(41, 41, 21, 21)
        if alert:
            pen.setBrush(QColor("#fbbf24"))
            pen.drawEllipse(1, 1, 26, 26)
            pen.setPen(QPen(QColor("#111827"), 4))
            pen.drawLine(14, 7, 14, 15)
            pen.drawPoint(14, 21)
    finally:
        pen.end()
    return QIcon(image)


def _run(pipe: Connection) -> None:
    """Handle only menu actions and bounded display data on a private parent pipe."""
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QMenu, QSystemTrayIcon

    app = QApplication(["ShadowMCP"])
    app.setQuitOnLastWindowClosed(False)
    if not QSystemTrayIcon.isSystemTrayAvailable():
        pipe.send_bytes(b"unavailable")
        return
    tray = QSystemTrayIcon()
    menu = QMenu()
    open_action = menu.addAction("Open ShadowMCP")
    menu.setDefaultAction(open_action)
    state = "enforce"
    alert = False

    def update_icon() -> None:
        tray.setIcon(_icon(state, alert=alert))
        suffix = " | High risk event recorded" if alert else ""
        tray.setToolTip(f"ShadowMCP | {state.title()}{suffix}")
        open_action.setText("Open ShadowMCP" + suffix)

    def open_console() -> None:
        nonlocal alert
        pipe.send_bytes(b"open")
        if alert:
            alert = False
            update_icon()

    open_action.triggered.connect(open_console)
    locked = menu.addAction("Quarantine")
    locked.setCheckable(True)
    locked.triggered.connect(lambda checked: pipe.send_bytes(b"lock" if checked else b"release"))
    audit = menu.addAction("Audit only (allows risky calls)")
    audit.setCheckable(True)
    audit.triggered.connect(lambda checked: pipe.send_bytes(b"audit" if checked else b"enforce"))
    menu.addSeparator()
    recent = [menu.addAction("-") for _ in range(3)]
    for item in recent:
        item.setEnabled(False)
    menu.addSeparator()
    test_action = menu.addAction("Test notification")
    test_action.setEnabled(tray.supportsMessages())
    test_action.triggered.connect(lambda: tray.showMessage("ShadowMCP", "Test notification. No action required."))
    menu.addAction("Quit ShadowMCP").triggered.connect(lambda: pipe.send_bytes(b"quit"))
    tray.activated.connect(lambda reason: open_action.trigger()
                           if reason == QSystemTrayIcon.ActivationReason.DoubleClick else None)
    tray.messageClicked.connect(open_action.trigger)
    tray.setContextMenu(menu)

    def receive() -> None:
        nonlocal state, alert
        try:
            while pipe.poll():
                data = pipe.recv_bytes(8192)
                if data == b"notify":
                    alert = True
                    update_icon()
                    if tray.supportsMessages():
                        tray.showMessage("ShadowMCP", "High risk event recorded. Open the console.",
                                         QSystemTrayIcon.MessageIcon.Warning)
                    continue
                state, quarantine, audit_mode, names = json.loads(data)
                update_icon()
                locked.setChecked(quarantine)
                audit.setChecked(audit_mode)
                for i, action in enumerate(recent):
                    action.setText(names[i].replace("&", "&&") if i < len(names) else "-")
                if not tray.isVisible():
                    tray.show()
                pipe.send_bytes(b"ack")
        except (EOFError, OSError, ValueError):
            app.quit()

    timer = QTimer()
    timer.timeout.connect(receive)
    timer.start(150)
    pipe.send_bytes(b"ready")
    try:
        app.exec()
    finally:
        tray.hide()
        pipe.close()


class DesktopTray:
    """A single outstanding status update keeps a nonresponsive tray from blocking the UI."""

    def __init__(self, action, snapshot) -> None:
        self.action = action
        self.snapshot = snapshot
        self._previous = b""
        self._next_update = 0.0
        self._ready = False
        self._closed = False
        self._notify = False
        self._next_alert = 0.0
        context = multiprocessing.get_context("spawn")
        self.pipe, child = context.Pipe()
        self.process = context.Process(target=_run, args=(child,), daemon=True)
        self.process.start()
        child.close()

    def notify(self) -> None:
        self._notify = True

    def poll(self) -> None:
        if self._closed:
            return
        try:
            while self.pipe.poll():
                command = self.pipe.recv_bytes(32)
                if command in {b"ready", b"ack"}:
                    self._ready = True
                elif command == b"unavailable":
                    raise EOFError
                elif command in {b"open", b"quit", b"lock", b"release", b"audit", b"enforce"}:
                    self.action(command.decode("ascii"))
                    self._previous = b""
                    self._next_update = 0
            now = time.monotonic()
            if self._ready and now >= self._next_update:
                self._next_update = now + 0.5
                packet = json.dumps(self.snapshot()).encode("ascii")
                if packet != self._previous:
                    self.pipe.send_bytes(packet)
                    self._ready = False
                    self._previous = packet
            # Wait for the child to show the icon. Combine bursts into one pending alert.
            if self._ready and self._previous and self._notify and now >= self._next_alert:
                self.pipe.send_bytes(b"notify")
                self._notify = False
                self._next_alert = now + 10
        except (OSError, EOFError):
            print("System tray unavailable. The local console remains available.", file=sys.stderr)
            self.stop()

    def stop(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.pipe.close()
        self.process.join(timeout=2)
        if self.process.is_alive():
            self.process.terminate()
            self.process.join(timeout=2)
