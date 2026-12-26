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
    marked = desktop_tray._icon(state, alert=True).pixmap(64, 64).toImage()
    assert marked.pixelColor(51, 51) == image.pixelColor(51, 51)
    assert marked.pixelColor(9, 14).name() == "#fbbf24"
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
observed = []
class Tray(QtWidgets.QSystemTrayIcon):
    @staticmethod
    def isSystemTrayAvailable():
        return True
    @staticmethod
    def supportsMessages():
        return True
    def showMessage(self, title, body, *args):
        observed.append((title, body))
        if args:
            assert args == (self.MessageIcon.Warning,)
            assert 'High risk event recorded' in self.toolTip()
            self.messageClicked.emit()
            assert self.toolTip() == 'ShadowMCP | Enforce'
            QtWidgets.QApplication.instance().quit()
    def show(self):
        menu = self.contextMenu()
        assert not self.icon().isNull()
        assert self.toolTip() == "ShadowMCP | Enforce"
        actions = [a for a in menu.actions() if not a.isSeparator()]
        assert not actions[3].isEnabled() and actions[3].text() == "read_note"
        assert actions[-2].text() == "Test notification"
        for index in [0, 1, 1, 2, 2, -2, -1]:
            actions[index].trigger()

QtWidgets.QSystemTrayIcon = Tray
parent.send_bytes(b'["enforce", false, false, ["read_note"]]')
parent.send_bytes(b'notify')
_run(child)
assert observed == [('ShadowMCP', 'Test notification. No action required.'),
                    ('ShadowMCP', 'High risk event recorded. Open the console.')]
expected = [b'ready', b'open', b'lock', b'release', b'audit', b'enforce', b'quit', b'ack', b'open']
assert parent.poll(2)
assert [parent.recv_bytes() for _ in expected] == expected
parent.close()
"""
    result = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True,
                            env={**os.environ, "QT_QPA_PLATFORM": "offscreen"}, timeout=45)
    assert result.returncode == 0, _tray_error(result)


def test_tray_sends_bounded_status_and_ignores_unknown_commands(monkeypatch):
    import multiprocessing
    from types import SimpleNamespace

    tray = desktop_tray.DesktopTray.__new__(desktop_tray.DesktopTray)
    tray.pipe, child = multiprocessing.Pipe()
    results = []
    tray.action = results.append
    tray.snapshot = lambda: ("enforce", False, False, ["read_note"])
    tray._ready = tray._closed = tray._notify = False
    tray._previous = b""
    tray._next_update = tray._next_alert = 0
    now = 100.0
    # POSIX Pipe.poll(0) uses the process clock to expire an empty read.
    monkeypatch.setattr(desktop_tray, "time", SimpleNamespace(monotonic=lambda: now))
    with child, tray.pipe:
        tray.notify()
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
        for _ in range(3):
            tray.notify()
            tray.poll()
        assert not child.poll()
        now += 10
        tray.poll()
        assert child.poll(1) and child.recv_bytes() == b"notify"
        now += 10
        tray.poll()
        assert not child.poll()


def test_background_tray_alerts_without_dashboard_or_historical_replay(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock

    from shadowmcp.storage import SQLiteStore

    window = Mock()
    app = SimpleNamespace(timer=Mock(), native=SimpleNamespace(main_window=window))
    monkeypatch.setitem(sys.modules, "nicegui", SimpleNamespace(app=app))
    fake_tray = Mock()
    factory = Mock(return_value=fake_tray)
    monkeypatch.setattr(desktop_tray, "DesktopTray", factory)
    store = SQLiteStore(tmp_path / "test.db")
    try:
        store.append_event({"governance_tier": "HONEYPOT"})
        nicegui_dashboard._start_tray(8765, native_window=True, store=store, policy_path=tmp_path / "policy.yaml")
        action, snapshot = factory.call_args.args
        snapshot()
        store.append_event({"governance_tier": "SAFE"})
        snapshot()
        fake_tray.notify.assert_not_called()
        store.append_event({"governance_tier": "⛔ HONEYPOT", "tool_args": {"value": "private"}})
        for index in range(6):
            store.append_event({"governance_tier": "SAFE", "tool_called": f"note{index}"})
        assert snapshot() == ("enforce", False, False, ["note5", "note4", "note3"])
        snapshot()
        fake_tray.notify.assert_called_once_with()
        fake_tray.notify.reset_mock()
        store.append_event({}, event_type="RUG_PULL_DETECTED")
        snapshot()
        snapshot()
        fake_tray.notify.assert_called_once_with()
        window.show.assert_not_called()
        action("open")
        window.show.assert_called_once_with()
        window.restore.assert_called_once_with()
    finally:
        store.close()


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
