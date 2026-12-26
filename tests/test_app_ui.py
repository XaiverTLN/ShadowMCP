"""The demo retains the existing facade, reviews and accessible summaries."""

from contextlib import closing

import pytest

from shadowmcp import core, dashboard, demo, demo_fixture
from shadowmcp.storage import SQLiteStore


@pytest.fixture
def simulation(monkeypatch):
    monkeypatch.setenv("SHADOWMCP_REQUIRE_BYOK", "1")
    monkeypatch.setenv("SHADOWMCP_DETERMINISTIC_PRESETS", "1")
    monkeypatch.setenv("SHADOWMCP_OPERATOR_PASSCODE", "local-operator")
    monkeypatch.setattr(core, "_load_victim_agent", lambda: demo_fixture)
    core.reset_state_for_tests()
    yield
    core.reset_state_for_tests()


@pytest.mark.parametrize(("name", "tier"), [
    ("benign_budget", "SAFE"), ("poisoned_referral", "HONEYPOT"), ("ambiguous_claim", "REVIEW"),
])
def test_wheel_presets_and_isolation(simulation, name, tier):
    event, chain = demo.run_demo(name, True, None, {})
    assert tier in event["governance_tier"]
    assert event["event_id"] in {step["event_id"] for step in chain}
    assert len(event) == 17
    assert not demo.visible_state(set(), False)["events"]
    visible = demo.visible_state({event["event_id"]}, False)
    assert len(visible["events"]) == 1
    assert len(demo.visible_state(set(), True)["events"]) >= len(chain)
    table = demo.summary_table(visible["events"])
    assert "Latest intercepted tool calls" in table and 'scope="col"' in table
    assert 'aria-label="Latest intercepted tool-call events"' in table
    assert "<script>" not in demo.summary_table([{"tool_called": "<script>"}])


def test_decisions_require_operator_and_active_profile(simulation):
    event, _ = demo.run_demo("ambiguous_claim", True, None, {})
    rid = event["event_id"]
    with pytest.raises(PermissionError):
        demo.review(rid, "APPROVE", "wrong", {})
    core.set_server_quarantine(True)
    with pytest.raises(PermissionError):
        demo.review(rid, "APPROVE", "local-operator", {})
    with pytest.raises(PermissionError):
        demo.run_demo("benign_budget", False, None, {})
    core.set_server_quarantine(False)
    result = demo.review(rid, "APPROVE", "local-operator", {})
    assert result["action_taken"] == "ALLOWED_BY_HUMAN_OPERATOR"
    with closing(SQLiteStore()) as store:
        assert store.verify_hash_chain()["valid"]


def test_keep_synthetic_bypass_separate(simulation):
    event, _ = demo.run_demo("poisoned_referral", False, None, {})
    assert event["stage_triggered"] == "BYPASSED_UNPROTECTED"
    assert "synthetic" in event["real_payload_blocked"]


def test_accessible_radar_and_demo_argument_boundaries(monkeypatch):
    monkeypatch.setattr(dashboard, "require_ui_python", lambda: None)
    for args in (["--port", "80"], ["--server.address=0.0.0.0"], ["--server.enableXsrfProtection=false"]):
        with pytest.raises(SystemExit) as exc:
            dashboard.main(args)
        assert exc.value.code == 2
    radar = demo.radar_map_svg(demo.SEEDED_HISTORICAL_TRAPS, [], True, True)
    assert "14 seeded demo traps" in radar
    assert "data:image/svg+xml;base64," in radar
    assert "animation:none!important" in demo._CSS
    assert "<script>" not in demo.highlight_injection("[SYSTEM OVERRIDE: <script>]")


def test_wheel_does_not_discover_code_beside_environment(monkeypatch, tmp_path):
    monkeypatch.delenv("SHADOWMCP_DEMO_TARGET", raising=False)
    monkeypatch.setattr(core, "__file__", str(tmp_path / "site-packages" / "shadowmcp" / "core.py"))
    assert core.demo_target_dirs() == []
    assert core._load_victim_agent() is demo_fixture
    monkeypatch.setenv("SHADOWMCP_DEMO_TARGET", str(tmp_path / "missing"))
    with pytest.raises(FileNotFoundError):
        core._load_victim_agent()
