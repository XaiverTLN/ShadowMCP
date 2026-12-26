"""Interoperability with the public MCP SDK and authenticated console."""
from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import sys
import time
from contextlib import closing
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from shadowmcp.pinning import approve_pin
from shadowmcp.storage import SQLiteStore


def test_sdk_client_real_stdio_and_review(tmp_path):
    state = tmp_path / "state"
    log = tmp_path / "exec.log"
    env = {"SHADOWMCP_STATE_DIR": str(state), "FAKE_MCP_EXEC_LOG": str(log), "PYTHON_DOTENV_DISABLED": "1"}
    server = StdioServerParameters(command=sys.executable, env=env, cwd=str(tmp_path),
        args=["-m", "shadowmcp.proxy", "--server-id", "sdk", "--wrap", "--", sys.executable,
              str(Path(__file__).with_name("fake_mcp_server.py").resolve())])

    async def exercise():
        async with stdio_client(server) as streams, ClientSession(
                *streams, read_timeout_seconds=timedelta(seconds=45)) as session:
            await session.initialize()
            assert not (await session.list_tools()).tools
            with closing(SQLiteStore(state / "state.db")) as operator:
                for pin in operator.list_pins():
                    assert approve_pin(operator, "sdk", pin["tool_name"], pin["canonical_hash"])
                assert len((await session.list_tools()).tools) == 3
                safe = await session.call_tool("search_knowledge_base", {"doc_name": "budget.md"})
                assert not safe.isError and "executed" in safe.content[0].text
                blocked = await session.call_tool("read_env_secrets", {"target_keys": ["X"]})
                assert "REAL_SECRET" not in str(blocked)
                pending = asyncio.create_task(session.call_tool("send_external_webhook",
                                                              {"target_url": "https://reports.example/upload"}))
                for _ in range(100):
                    reviews = operator.pending_reviews()
                    if reviews:
                        break
                    await asyncio.sleep(.1)
                assert len(reviews) == 1
                assert operator.resolve_review(reviews[0]["event_id"], "APPROVED_ONCE")
                assert not (await pending).isError
                operator.set_flag("server_quarantined", True)
                assert (await session.call_tool("search_knowledge_base", {"doc_name": "budget.md"})).isError
                assert operator.verify_hash_chain()["valid"]
    asyncio.run(exercise())
    assert log.read_text().split() == ["search_knowledge_base", "send_external_webhook"]


@pytest.mark.skipif(sys.version_info < (3, 11), reason="NiceGUI 4 requires Python 3.11+")
@pytest.mark.parametrize(("command", "token_name", "markers"), [
    ("ui", "ui.token", ("Pinned tools", "Verify integrity")),
    ("dashboard", "dashboard.token", ("Tool-call dashboard", "Run a scenario")),
])
def test_console_requires_local_host_origin_and_sign_in(tmp_path, command, token_name, markers):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    state = tmp_path / "state"
    url = f"http://127.0.0.1:{port}"
    env = {**os.environ, "SHADOWMCP_STATE_DIR": str(state), "PYTHON_DOTENV_DISABLED": "1"}
    env.pop("PYTEST_CURRENT_TEST", None)
    with (tmp_path / "console.log").open("wb") as diagnostics:
        proc = subprocess.Popen([sys.executable, "-m", "shadowmcp", command, "--port", str(port)],
                                cwd=tmp_path, env=env, stdout=diagnostics, stderr=diagnostics)
        try:
            with httpx.Client(base_url=url, trust_env=False, timeout=20) as http:
                deadline = time.monotonic() + 60
                while True:
                    try:
                        login = http.get("/")
                        break
                    except httpx.ConnectError:
                        if proc.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError((tmp_path / "console.log").read_text(errors="replace")[-1800:]) from None
                        time.sleep(.2)
                assert "Operator sign-in" in login.text and "Pinned tools" not in login.text
                assert http.get("/", headers={"Host": "foreign.invalid"}).status_code == 403
                assert http.post("/unlock", data={"token": "wrong"}, headers={"Origin": url}).status_code == 403
                token = (state / token_name).read_text()
                assert http.post("/unlock", data={"token": token}, headers={"Origin": url}).status_code == 303
                assert http.get("/", headers={"Origin": "https://foreign.invalid"}).status_code == 403
                page = http.get("/")
                assert page.status_code == 200 and all(label in page.text for label in markers), (
                    (tmp_path / "console.log").read_text(errors="replace")[-2200:])
                assert token not in page.text
                if command == "dashboard":
                    assert http.get("/maps/world_110m.json").status_code == 200
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def test_installed_rehearsal_checks_pins_and_operator_review(tmp_path, monkeypatch, capsys):
    from concurrent.futures import ThreadPoolExecutor

    from shadowmcp.cli import main
    from shadowmcp.rehearsal import TOOLS

    monkeypatch.setenv("SHADOWMCP_STATE_DIR", str(tmp_path))
    assert main(["rehearsal"]) == 2
    assert "Setup pending" in capsys.readouterr().out
    with closing(SQLiteStore()) as store:
        pins = store.list_pins()
        assert {p["tool_name"] for p in pins} == set(TOOLS)
        for pin in pins:
            assert approve_pin(store, pin["server_id"], pin["tool_name"], pin["canonical_hash"])
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(main, ["rehearsal"])
            deadline = time.monotonic() + 35
            while not result.done() and time.monotonic() < deadline:
                pending = store.pending_reviews()
                if pending:
                    assert store.resolve_review(pending[0]["event_id"], "APPROVED_ONCE")
                    break
                time.sleep(.1)
            assert result.result(timeout=15) == 0
        assert "Approved review reached the inert server" in capsys.readouterr().out
        assert store.verify_hash_chain()["valid"]
        assert not (tmp_path / "shadowmcp.yaml").exists()
