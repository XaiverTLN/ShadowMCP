"""Test optional UI boundaries without posting to a real system tray."""

import os
import subprocess
import sys

import pytest

from shadowmcp import desktop_tray, nicegui_dashboard, ui_safety


def _tray_error(result):
    # GitHub shows just the first line of a failed assertion in its annotation.
    last = result.stderr.strip().splitlines()
    return f"Qt child exited {result.returncode} / {last[-1][:220] if last else 'no diagnostics'}"


def test_tray_priority_and_missing_dependency(monkeypatch):
    assert desktop_tray.status(True, True, True) == "quarantine"
    assert desktop_tray.status(False, True, True) == "review"
    assert desktop_tray.status(False, False, True) == "audit"
    assert desktop_tray.status(False, False, False) == "enforce"
    monkeypatch.setattr(nicegui_dashboard, "require_ui_python", lambda: None)
    monkeypatch.setattr(nicegui_dashboard, "find_spec", lambda name: None)
    monkeypatch.setattr(nicegui_dashboard, "SQLiteStore", lambda: pytest.fail("Created state before check"))
    with pytest.raises(SystemExit) as error:
        nicegui_dashboard.main(["--tray"])
    assert error.value.code == 2


@pytest.mark.skipif(sys.version_info < (3, 11), reason="Desktop extra requires Python 3.11+")
def test_tray_icons_offscreen(tmp_path):
    # An isolated QApplication can paint icons without a logged-in desktop.
    code = """
import sys
from PySide6.QtWidgets import QApplication
from shadowmcp import desktop_tray

app = QApplication([])
for state in ('quarantine', 'review', 'audit', 'enforce'):
    image = desktop_tray._icon(state).pixmap(64, 64).toImage()
    assert not image.isNull()
    assert image.pixelColor(51, 51).name() == desktop_tray._COLORS[state]
assert 'PIL' not in sys.modules
"""
    result = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True,
                            env={**os.environ, "QT_QPA_PLATFORM": "offscreen"}, timeout=60)
    assert result.returncode == 0, _tray_error(result)


@pytest.mark.skipif(sys.version_info < (3, 11), reason="Desktop extra requires Python 3.11+")
def test_offscreen_menu_with_real_qt_actions(tmp_path):
    # Substitute only the OS tray presentation. Keep real menu objects and signals.
    code = """
import multiprocessing
from PySide6 import QtWidgets
from shadowmcp.desktop_tray import _run

parent, child = multiprocessing.Pipe()
class Tray(QtWidgets.QSystemTrayIcon):
    @staticmethod
    def isSystemTrayAvailable():
        return True
    def show(self):
        menu = self.contextMenu()
        assert not self.icon().isNull()
        assert self.toolTip() == "ShadowMCP | Enforce"
        actions = [a for a in menu.actions() if not a.isSeparator()]
        assert not actions[3].isEnabled() and actions[3].text() == "read_note"
        for index in [0, 1, 1, 2, 2, -1]:
            actions[index].trigger()
        QtWidgets.QApplication.instance().quit()

QtWidgets.QSystemTrayIcon = Tray
parent.send_bytes(b'["enforce", false, false, ["read_note"]]')
_run(child)
expected = [b'ready', b'open', b'lock', b'release', b'audit', b'enforce', b'quit', b'ack']
assert [parent.recv_bytes() for _ in expected] == expected
parent.close()
"""
    result = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True,
                            env={**os.environ, "QT_QPA_PLATFORM": "offscreen"}, timeout=45)
    assert result.returncode == 0, _tray_error(result)


def test_tray_sends_bounded_status_and_ignores_unknown_commands():
    import multiprocessing

    tray = desktop_tray.DesktopTray.__new__(desktop_tray.DesktopTray)
    tray.pipe, child = multiprocessing.Pipe()
    results = []
    tray.action = results.append
    tray.snapshot = lambda: ("enforce", False, False, ["read_note"])
    tray._ready = tray._closed = tray._notify = False
    tray._previous = b""
    tray._next_update = 0
    with child, tray.pipe:
        child.send_bytes(b"ready")
        child.send_bytes(b"unknown")
        child.send_bytes(b"lock")
        tray.poll()
        assert results == ["lock"]
        assert child.poll(1) and b"read_note" in child.recv_bytes()
        tray.notify()
        tray._next_update = 0
        tray.poll()
        assert not child.poll()
        child.send_bytes(b"ack")
        tray.poll()
        assert child.poll(1) and child.recv_bytes() == b"notify"


def test_window_without_tray_fails_before_startup_if_extra_is_missing(monkeypatch, capsys):
    monkeypatch.setattr(nicegui_dashboard, "require_ui_python", lambda: None)
    monkeypatch.setattr(nicegui_dashboard, "find_spec", lambda name: None)
    with pytest.raises(SystemExit) as error:
        nicegui_dashboard.main(["--native"])
    assert error.value.code == 2
    assert "native or desktop extra" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["ui", "desktop", "dashboard"])
def test_old_python_refuses_unsupported_ui_before_startup(monkeypatch, command):
    from shadowmcp.cli import main

    monkeypatch.setattr(ui_safety.sys, "version_info", (3, 10, 18))
    with pytest.raises(SystemExit, match="Python 3.11 or newer"):
        main([command])
