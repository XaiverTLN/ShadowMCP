"""Exercise optional UI dependency boundaries without opening desktop windows."""

import importlib
import sys
from types import ModuleType

import pytest

from shadowmcp import nicegui_dashboard, ui_safety


@pytest.fixture
def fresh_math_imports(monkeypatch):
    # These entries are intentionally process-wide in each optional UI.
    # Restore the runner's module cache after each test.
    for name in ("PIL.ImageMath", "PIL._imagingmath"):
        monkeypatch.setitem(sys.modules, name, None)
        del sys.modules[name]


@pytest.mark.parametrize("release", ["12.3.0", "13.0.0", "13.1.0rc1"])
def test_ui_refuses_image_math(monkeypatch, fresh_math_imports, release):
    monkeypatch.setattr(ui_safety, "version", lambda _: release)
    ui_safety.restrict_image_math()
    ui_safety.restrict_image_math()  # Streamlit reruns must remain safe
    for name in ("PIL.ImageMath", "PIL._imagingmath"):
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module(name)


@pytest.mark.skipif(sys.version_info < (3, 11), reason="Tray drawing requires Pillow 13")
def test_tray_can_still_draw_without_image_math(monkeypatch, fresh_math_imports):
    from PIL import Image, ImageDraw

    monkeypatch.setattr(ui_safety, "version", lambda _: "13.0.0")
    ui_safety.restrict_image_math()

    icon = Image.new("RGBA", (16, 16))
    ImageDraw.Draw(icon).rectangle((1, 1, 4, 4), fill="green")
    assert icon.getpixel((2, 2)) == (0, 128, 0, 255)


def test_ui_rejects_preloaded_affected_extension(monkeypatch, fresh_math_imports):
    monkeypatch.setattr(ui_safety, "version", lambda _: "13.0.0")
    monkeypatch.setitem(sys.modules, "PIL._imagingmath", ModuleType("PIL._imagingmath"))
    with pytest.raises(RuntimeError, match="already loaded"):
        ui_safety.restrict_image_math()


def test_patched_dependency_needs_no_import_restriction(monkeypatch, fresh_math_imports):
    monkeypatch.setattr(ui_safety, "version", lambda _: "13.1.0")
    ui_safety.restrict_image_math()
    assert "PIL.ImageMath" not in sys.modules
    assert "PIL._imagingmath" not in sys.modules


def test_tray_checks_safety_before_opening_control_ports(monkeypatch, fresh_math_imports):
    monkeypatch.setattr(ui_safety, "version", lambda _: "13.0.0")
    monkeypatch.setitem(sys.modules, "PIL.ImageMath", ModuleType("PIL.ImageMath"))
    monkeypatch.setattr(nicegui_dashboard, "require_ui_python", lambda: None)
    monkeypatch.setattr(nicegui_dashboard, "find_spec", lambda name: object())
    monkeypatch.setattr(nicegui_dashboard, "SQLiteStore", lambda: pytest.fail("Created state before check"))
    with pytest.raises(RuntimeError, match="already loaded"):
        nicegui_dashboard.main(["--tray"])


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
