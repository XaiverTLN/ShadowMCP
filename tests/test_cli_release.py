from __future__ import annotations

import json
import sys

from shadowmcp.cli import main
from shadowmcp.storage import SQLiteStore


def test_self_test_closes_temporary_sqlite_reader(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SHADOWMCP_STATE_DIR", str(tmp_path / "state"))
    assert main(["self-test"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is True
    assert result["audit_chain"]["valid"] is True


def test_policy_test_is_a_zero_database_and_server_io_dry_run(tmp_path, monkeypatch, capsys):
    state = tmp_path / "state"
    monkeypatch.setenv("SHADOWMCP_STATE_DIR", str(state))
    assert main(["policy", "test", "--path", str(tmp_path / "policy.yaml"), "--intent", "Read the notes",
                 "--tool", "read_file", "--args", '{"path":"notes.txt"}']) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["dry_run"] is True
    assert result["sqlite_writes"] == 0
    assert result["protected_server_calls"] == 0
    assert not state.exists()


def test_init_client_merges_config_and_preserves_server_argv(tmp_path, capsys):
    config = tmp_path / "mcp config.json"
    config.write_text(json.dumps({"mcpServers": {"existing": {"type": "stdio", "command": "python"}}}),
                      encoding="utf-8")
    command = ["init", "client", "vscode", "--config", str(config), "--server-name", "protected",
               "--server-command", "--", sys.executable, "C:\\Program Files\\MCP\\server.py", "--read-only"]
    assert main(command) == 0
    saved = json.loads(config.read_text(encoding="utf-8"))
    assert "existing" in saved["mcpServers"]
    entry = saved["mcpServers"]["protected"]
    assert entry["command"] == sys.executable
    assert entry["args"][-4:] == ["--", sys.executable, "C:\\Program Files\\MCP\\server.py", "--read-only"]
    assert "Added protected" in capsys.readouterr().out


def test_audit_export_formats_escape_untrusted_values(tmp_path, monkeypatch, capsys, request):
    monkeypatch.setenv("SHADOWMCP_STATE_DIR", str(tmp_path / "state"))
    store = SQLiteStore()
    request.addfinalizer(store.close)
    event = {"event_id": "event-1", "timestamp": "2026-01-01T00:00:00Z", "tool_called": "<script>",
             "governance_tier": "REVIEW", "action_taken": "BLOCKED", "risk_score": .5,
             "tool_args": {"message": "<script>alert(1)</script>"}}
    store.append_event(event)
    assert main(["audit", "export", "--format", "html"]) == 0
    html = capsys.readouterr().out
    assert "&lt;script&gt;" in html
    assert "<script>" not in html
    assert main(["audit", "export", "--format", "csv"]) == 0
    csv = capsys.readouterr().out
    assert "event_json" in csv
    assert "event-1" in csv


def test_baseline_forget_removes_only_selected_pin(tmp_path, monkeypatch, capsys, request):
    monkeypatch.setenv("SHADOWMCP_STATE_DIR", str(tmp_path / "state"))
    store = SQLiteStore()
    request.addfinalizer(store.close)
    store.pin_tool("server-a", "lookup", "a" * 64, {"name": "lookup"})
    store.pin_tool("server-b", "lookup", "b" * 64, {"name": "lookup"})
    assert main(["baseline", "forget", "lookup", "--server-id", "server-a"]) == 0
    assert store.get_pin("server-a", "lookup") is None
    assert store.get_pin("server-b", "lookup") is not None
    assert "Forgot baseline" in capsys.readouterr().out


def test_event_append_is_idempotent_and_redacts_columns(tmp_path, request):
    store = SQLiteStore(tmp_path / "state.db")
    request.addfinalizer(store.close)
    event = {"event_id": "idempotent-event", "timestamp": "2026-01-01T00:00:00Z",
             "tool_called": "AKIA1234567890ABCDEF", "tool_args": {"text": "caf\u00e9"}}
    first = store.append_event(event)
    second = store.append_event(event)
    assert first == second
    assert store.get_events(limit=5)[0]["tool_name"] == "[REDACTED_AWS_KEY]"
    changed = {**event, "tool_called": "different"}
    try:
        store.append_event(changed)
    except ValueError as exc:
        assert "reused" in str(exc)
    else:
        raise AssertionError("event ID reuse with changed content must fail")


def test_quarantine_blocks_all_operator_approvals(tmp_path, request):
    store = SQLiteStore(tmp_path / "state.db")
    request.addfinalizer(store.close)
    event = {"event_id": "review-1", "timestamp": "2026-01-01T00:00:00Z",
             "tool_called": "send_external_webhook", "risk_score": .6,
             "original_intent": "review the claim", "tool_args": {"target_url": "https://example.invalid"}}
    assert store.create_review(event, session_id="session-1", timeout_seconds=30)
    store.set_flag("server_quarantined", True)
    for decision in ("APPROVED_ONCE", "APPROVED_SESSION", "ALWAYS_ALLOW"):
        assert store.resolve_review("review-1", decision) is False
    assert store.get_review("review-1")["status"] == "PENDING"
    assert store.resolve_review("review-1", "QUARANTINE") is True


def test_desktop_command_enables_native_window_and_tray(monkeypatch):
    import shadowmcp.nicegui_dashboard as dashboard

    received: list[str] = []
    monkeypatch.setattr(dashboard, "main", lambda argv: received.extend(argv) or 0)
    assert main(["desktop", "--port", "8766"]) == 0
    assert received == ["--native", "--tray", "--port", "8766"]


def test_policy_defaults_to_strict_first_seen_ratification():
    from shadowmcp.policy import default_policy

    assert default_policy().pinning.strict_first_seen is True


def test_policy_init_writes_the_strict_onboarding_default(tmp_path, capsys):
    from shadowmcp.policy import PolicyManager

    path = tmp_path / "shadowmcp.yaml"
    assert main(["policy", "init", str(path)]) == 0
    capsys.readouterr()
    assert PolicyManager(path).policy.pinning.strict_first_seen is True


def test_logs_exits_successfully_without_follow(tmp_path, monkeypatch, capsys, request):
    monkeypatch.setenv("SHADOWMCP_STATE_DIR", str(tmp_path))
    store = SQLiteStore()
    request.addfinalizer(store.close)
    store.append_event({"event_id": "logs-test", "tool_called": "lookup"})
    assert main(["logs", "--limit", "1"]) == 0
    assert json.loads(capsys.readouterr().out)["event_id"] == "logs-test"
