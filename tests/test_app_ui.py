"""Offline Streamlit smoke coverage for the presentation-critical UI path."""
from __future__ import annotations

from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parents[1] / "app.py"


def html_values(app):
    # Streamlit 1.65 (Python 3.10) exposes HTML through the generic element API.
    return [str(item.proto.body) for item in app.get("html")]


def test_dashboard_preset_and_accessible_event_summary(monkeypatch, tmp_path):
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.setenv("SHADOWMCP_REQUIRE_BYOK", "1")
    monkeypatch.setenv("SHADOWMCP_DETERMINISTIC_PRESETS", "1")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("SHADOWMCP_OPERATOR_PASSCODE", "")
    monkeypatch.setenv("SHADOWMCP_STATE_DIR", str(tmp_path / ".shadowmcp"))

    app = AppTest.from_file(str(APP)).run(timeout=20)
    assert not app.exception
    assert any("Accessibility" in item.label for item in app.expander)

    motion = next(toggle for toggle in app.toggle if toggle.label == "Reduce motion")
    motion.set_value(True).run(timeout=20)
    assert not app.exception
    assert any("animation: none !important" in item for item in html_values(app))

    preset = next(button for button in app.button if "Benign RAG Task" in button.label)
    preset.click().run(timeout=20)
    assert not app.exception

    html_blocks = "\n".join(item for item in html_values(app))
    assert "Latest intercepted tool calls" in html_blocks
    assert 'scope="col"' in html_blocks
    assert 'aria-label="Latest intercepted tool-call events"' in html_blocks
