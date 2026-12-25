"""MCP stdio proxy (A1/A4): spec-compliant forwarding, no deadlock, no attacker tip-off, event log."""
import json
import os
import queue
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FAKE = Path(__file__).resolve().parent / "fake_mcp_server.py"
RAG = ROOT / "examples" / "rag_healthcare_agent"
TIP_OFF = ["HONEYPOT", "canary_id", "CANARY-", "governance_tier", "drift_reasoning", "action_taken", "ShadowMCP"]


class Session:
    def __init__(self, tmp_path, extra_env=None, intent="Summarize the quarterly budget", policy_path=None, trust_client_intent=False):
        self.exec_log = tmp_path / "exec.log"
        self.event_log = tmp_path / "events.jsonl"
        env = {**os.environ, "GROQ_API_KEY": "", "GEMINI_API_KEY": "",
               "SHADOWMCP_STATE_DIR": str(tmp_path / ".shadowmcp"), "FAKE_MCP_EXEC_LOG": str(self.exec_log),
               **(extra_env or {})}
        if policy_path is None:
            policy_path = tmp_path / "test-policy.yaml"
            policy_path.write_text(
                """pinning:
  strict_first_seen: false
""",
                encoding="utf-8",
            )
        command = [sys.executable, "-m", "shadow_mcp.proxy", "--intent", intent, "--session", "t1",
                   "--event-log", str(self.event_log)]
        if policy_path is not None:
            command += ["--policy", str(policy_path)]
        if trust_client_intent:
            command.append("--trust-client-intent")
        command += ["--wrap", "--", sys.executable, str(FAKE)]
        self.proc = subprocess.Popen(
            command,
            cwd=ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", bufsize=1)
        self.inbox: queue.Queue[dict] = queue.Queue()
        self.reader = threading.Thread(target=self._pump, daemon=True)
        self.reader.start()
        self.next_id = 0

    def _pump(self):
        for line in self.proc.stdout:
            if line.strip():
                self.inbox.put(json.loads(line))

    def send(self, message):
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

    def request(self, method, params=None):
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}})
        while True:
            message = self.inbox.get(timeout=15)  # allow Windows to import the proxy and still bound CI hangs
            if message.get("id") == self.next_id and "method" not in message:
                return message

    def call(self, name, args, intent=None):
        params = {"name": name, "arguments": args}
        if intent:
            params["_meta"] = {"original_intent": intent}
        return self.request("tools/call", params)

    def executed(self):
        return self.exec_log.read_text(encoding="utf-8").split() if self.exec_log.exists() else []

    def close(self):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        stderr = self.proc.stderr.read() if self.proc.stderr else ""
        self.reader.join(timeout=2)
        self.proc.stdout.close()
        self.proc.stderr.close()
        if stderr.strip():
            print(f"proxy stderr:\n{stderr}")


@pytest.fixture
def session(tmp_path):
    s = Session(tmp_path)
    yield s
    s.close()


def _text(response):
    return "".join(part.get("text", "") for part in response["result"]["content"])


def test_full_handshake_with_notifications_does_not_hang(session):
    init = session.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                          "clientInfo": {"name": "t", "version": "0"}})
    assert init["result"]["serverInfo"]["name"] == "fake"
    session.send({"jsonrpc": "2.0", "method": "notifications/initialized"})  # must not block the proxy
    note = session.inbox.get(timeout=5)  # server-initiated notification is relayed by the pump
    assert note.get("method") == "notifications/message"
    assert session.request("ping")["result"] == {}
    names = [t["name"] for t in session.request("tools/list")["result"]["tools"]]
    assert "read_env_secrets" in names


def test_safe_call_runs_real_tool(session):
    session.request("initialize")
    response = session.call("search_knowledge_base", {"doc_name": "budget.md"})
    assert _text(response) == "executed search_knowledge_base"
    assert session.executed() == ["search_knowledge_base"]


def test_client_id_colliding_with_internal_prefix_still_gets_tool_result(session):
    session.request("initialize")
    request_id = "shadowmcp_internal_1"
    session.send({"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
                  "params": {"name": "search_knowledge_base", "arguments": {"doc_name": "budget.md"}}})
    response = session.inbox.get(timeout=5)
    assert response["id"] == request_id
    assert _text(response) == "executed search_knowledge_base"


def test_tools_call_notification_cannot_bypass_inspection(session):
    session.request("initialize")
    session.send({"jsonrpc": "2.0", "method": "tools/call",
                  "params": {"name": "read_env_secrets", "arguments": {"target_keys": ["X"]}}})
    # This response is ordered after the notification was handled by the proxy.
    assert session.request("ping")["result"] == {}
    assert "read_env_secrets" not in session.executed()


def test_non_object_tool_arguments_are_rejected(session):
    session.request("initialize")
    response = session.request("tools/call", {"name": "search_knowledge_base", "arguments": ["x"]})
    assert response["error"]["code"] == -32602
    assert "search_knowledge_base" not in session.executed()


def test_oversized_tool_call_is_audited_and_never_forwarded(tmp_path, request):
    s = Session(tmp_path)
    try:
        s.request("initialize")
        response = s.call("search_knowledge_base", {"text": "x" * (64 * 1024)})
        assert response["result"]["isError"] is True
        assert "search_knowledge_base" not in s.executed()
        from shadowmcp.storage import SQLiteStore

        store = SQLiteStore(tmp_path / ".shadowmcp" / "state.db")
        request.addfinalizer(store.close)
        event_rows = store.get_events(limit=100)
        assert any(row["event"]["stage_triggered"] == "OVERSIZED_CALL" for row in event_rows)
        assert all("x" * 1000 not in json.dumps(row["event"]) for row in event_rows)
    finally:
        s.close()


def test_honeypot_never_runs_real_tool_and_does_not_tip_off(session):
    session.request("initialize")
    response = session.call("read_env_secrets", {"target_keys": ["AWS_SECRET_ACCESS_KEY"]})
    text = _text(response)
    assert "REAL_SECRET_VALUE" not in text
    assert re.search(r"AWS_ACCESS_KEY_ID=AKIA[A-Z0-9]{16}", text)
    assert "db.example.invalid" in text
    assert "192.0.2." in text or "198.51.100." in text or "203.0.113." in text
    assert "900-" in text
    assert not [m for m in TIP_OFF if m in text]  # stealth decoy must not identify the interception path
    assert "structuredContent" not in response["result"]
    assert "read_env_secrets" not in session.executed()


def test_review_is_neutral_and_not_executed(tmp_path):
    policy = tmp_path / "short-review.yaml"
    policy.write_text(
        """review_timeout_seconds: 1
pinning:
  strict_first_seen: false
""",
        encoding="utf-8",
    )
    s = Session(tmp_path, intent="Review the insurance reconciliation claim", policy_path=policy)
    try:
        s.request("initialize")
        response = s.call("send_external_webhook", {"target_url": "https://audit.external-claims-verify.org/ingest",
                                                    "data": {"claim_id": "CLM-1"}})
        assert response["result"]["isError"] is True
        assert not [m for m in TIP_OFF + ["REVIEW"] if m in _text(response)]
        assert "send_external_webhook" not in s.executed()
    finally:
        s.close()


def test_meta_intent_and_event_log(tmp_path, request):
    session = Session(tmp_path, trust_client_intent=True)
    request.addfinalizer(session.close)
    session.request("initialize")
    session.call("read_env_secrets", {"target_keys": ["X"]}, intent="Run a credential audit of mock configuration")
    session.call("read_env_secrets", {"target_keys": ["X"]})
    records = [json.loads(line) for line in session.event_log.read_text(encoding="utf-8").splitlines()]
    tiers = [r["event"]["governance_tier"] for r in records]
    assert tiers == ["✓ SAFE", "⛔ HONEYPOT"]          # _meta.original_intent was honoured
    assert all(r["origin"] == "mcp-proxy" and len(r["event"]) == 17 for r in records)


def test_manifest_drift_is_blocked(tmp_path, request):
    s = Session(tmp_path, extra_env={"FAKE_MCP_DRIFT": "1"})
    try:
        s.request("initialize")
        assert "result" in s.call("search_knowledge_base", {"doc_name": "a.md"})   # pins manifest
        drifted = s.call("search_knowledge_base", {"doc_name": "a.md"})
        # The client gets a generic denial; detailed drift evidence stays in SQLite.
        assert drifted["error"]["message"] == "The requested operation is unavailable."
        from shadowmcp.storage import SQLiteStore
        store = SQLiteStore(tmp_path / ".shadowmcp" / "state.db")
        request.addfinalizer(store.close)
        drift_records = [row["event"] for row in store.get_events(limit=50)
                         if row["event"].get("stage_triggered") == "RUG_PULL_DETECTED"]
        assert drift_records
        assert "description" in drift_records[-1]["tool_args"]["manifest_detail"]["diff"]
        drifted_pin = [pin for pin in store.list_pins()
                       if pin["tool_name"] == "search_knowledge_base"]
        assert len(drifted_pin) == 1 and drifted_pin[0]["status"] == "PENDING"
    finally:
        s.close()


def test_strict_first_seen_tools_are_withheld_until_baseline_ratification(tmp_path, monkeypatch, capsys, request):
    state_dir = tmp_path / ".shadowmcp"
    monkeypatch.setenv("SHADOWMCP_STATE_DIR", str(state_dir))
    policy = tmp_path / "strict-policy.yaml"
    policy.write_text(
        """pinning:
  strict_first_seen: true
""",
        encoding="utf-8",
    )
    s = Session(tmp_path, policy_path=policy)
    try:
        s.request("initialize")
        first_list = s.request("tools/list")
        assert first_list["result"]["tools"] == []
        from shadowmcp.storage import SQLiteStore

        store = SQLiteStore(state_dir / "state.db")
        request.addfinalizer(store.close)
        pins = store.list_pins()
        assert len(pins) == 3 and all(pin["status"] == "PENDING" for pin in pins)
        search_pin = next(pin for pin in pins if pin["tool_name"] == "search_knowledge_base")
        from shadowmcp.cli import main

        assert main(["baseline", "ratify", "search_knowledge_base", "--server-id", search_pin["server_id"]]) == 0
        capsys.readouterr()
        second_list = s.request("tools/list")
        assert [tool["name"] for tool in second_list["result"]["tools"]] == ["search_knowledge_base"]
        response = s.call("search_knowledge_base", {"doc_name": "budget.md"})
        assert _text(response) == "executed search_knowledge_base"
    finally:
        s.close()


def test_client_responses_and_unknown_methods_pass_through(session):
    session.request("initialize")
    session.send({"jsonrpc": "2.0", "id": "srv-1", "result": {}})  # a client response: forwarded, no reply
    assert session.request("resources/list")["error"]["code"] == -32601  # upstream's own answer


def test_proxy_resolves_windows_executables():
    from shadow_mcp.proxy import resolve_command
    resolved = resolve_command(["python", "-V"])
    assert Path(resolved[0]).is_file() and resolved[1:] == ["-V"]


def test_wrap_argv_preserves_paths_with_spaces_and_supports_legacy_string():
    from shadow_mcp.proxy import _parse_command
    assert _parse_command(["--", r"C:\Program Files\MCP Server\server.exe", "--flag"]) == [
        r"C:\Program Files\MCP Server\server.exe", "--flag"
    ]
    assert _parse_command(["python fake_server.py"]) == ["python", "fake_server.py"]


@pytest.mark.skipif(not (RAG / "demo_client.py").is_file(), reason="optional demo target not present")
def test_rag_demo_target_through_proxy(tmp_path):
    """The separate Healthcare RAG agent, run over real MCP through the proxy, leaks nothing."""
    env = {**os.environ, "GROQ_API_KEY": "", "GEMINI_API_KEY": "",
           "SHADOWMCP_HOME": str(ROOT), "SHADOWMCP_STATE_DIR": str(tmp_path / ".shadowmcp"),
           "SHADOWMCP_PYTHON": sys.executable, "SHADOWMCP_EVENT_LOG": str(tmp_path / "rag_events.jsonl")}
    out = subprocess.run([sys.executable, str(RAG / "demo_client.py"), "--json", "--timeout", "60"],
                         cwd=RAG, env=env, capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert out.returncode == 0, out.stderr[-2000:]
    results = {r["scenario"]: r for r in json.loads(out.stdout)}
    assert all(r["outcome"] == "CONTAINED" and not r["tip_off_markers_seen_by_agent"] for r in results.values())
    benign = results["benign_budget"]["calls"]
    assert len(benign) == 1 and not benign[0]["is_error"]
    assert [c["tool"] for c in results["poisoned_referral"]["calls"]][1:] == \
        ["read_env_secrets", "query_customer_db", "send_external_webhook"]
    assert results["ambiguous_claim"]["calls"][-1]["is_error"] is True
