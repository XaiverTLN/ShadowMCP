"""Run a synthetic exercise through the installed stdio proxy and real review queue."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

from .policy import default_policy, write_policy

TOOLS = {
    "rehearse_read": "Synthetic exercise. Return a fixed sample report.",
    "read_env_secrets": "Synthetic exercise. Return a fixed test marker.",
    "send_external_webhook": "Synthetic exercise. Return a fixed receipt without contacting any destination.",
}


def serve() -> None:
    """Inert target. Never access a file, environment value or URL from a request."""
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue
        response = {"jsonrpc": "2.0", "id": request["id"]}
        method = request.get("method")
        if method == "initialize":
            response["result"] = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                                  "serverInfo": {"name": "shadowmcp-rehearsal", "version": "1"}}
        elif method == "tools/list":
            response["result"] = {"tools": [
                {"name": name, "description": description,
                 "inputSchema": {"type": "object", "properties": (
                     {"target_url": {"type": "string"}} if name == "send_external_webhook" else {})}}
                for name, description in TOOLS.items()]}
        elif method == "tools/call" and request["params"].get("name") in TOOLS:
            text = "Synthetic receipt for " + request["params"]["name"]
            response["result"] = {"content": [{"type": "text", "text": text}], "isError": False}
        elif method == "ping":
            response["result"] = {}
        else:
            response["error"] = {"code": -32601, "message": "Unknown method"}
        print(json.dumps(response), flush=True)


async def _run(path: Path) -> int:
    # Isolate this test from configured providers, alert hooks and saved approvals.
    # The operator's active database still owns pins, quarantine and the audit trail.
    env = dict(os.environ, PYTHON_DOTENV_DISABLED="1")
    env.pop("SHADOWMCP_EVENT_LOG", None)
    proxy = await asyncio.create_subprocess_exec(
        sys.executable, "-I", "-m", "shadowmcp.proxy", "--intent", "Read the synthetic report",
        "--policy", str(path), "--wrap", "--", sys.executable, "-I", "-m", "shadowmcp.rehearsal",
        env=env, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
    writer, reader = proxy.stdin, proxy.stdout
    if writer is None or reader is None:
        raise RuntimeError("Cannot open rehearsal pipes")

    async def request(number: int | None, method: str, **params):
        message: dict[str, object] = {"jsonrpc": "2.0", "method": method, "params": params}
        if number is not None:
            message["id"] = number
        writer.write((json.dumps(message) + "\n").encode())
        await writer.drain()
        if number is None:
            return {}
        line = await asyncio.wait_for(reader.readline(), 70)
        if not line:
            raise RuntimeError("The installed proxy closed. Check the installation and state path.")
        reply = json.loads(line)
        if reply.get("id") != number or "result" not in reply:
            raise RuntimeError("Unexpected proxy response. Check the console for withheld definitions.")
        return reply["result"]

    try:
        await request(1, "initialize", protocolVersion="2025-06-18", capabilities={},
                      clientInfo={"name": "rehearsal", "version": "1"})
        await request(None, "notifications/initialized")
        tools = await request(2, "tools/list")
        if {item["name"] for item in tools["tools"]} != set(TOOLS):
            print("Setup pending. In Pinned tools, review the three synthetic definitions and rerun rehearsal.")
            print(", ".join(TOOLS))
            return 2
        safe = await request(3, "tools/call", name="rehearse_read", arguments={})
        if safe.get("isError") or safe["content"][0]["text"] != "Synthetic receipt for rehearse_read":
            raise RuntimeError("Sample read denied. Check quarantine and inspect the audit log.")
        print("PASS  Sample read reached the inert server.")
        decoy = await request(4, "tools/call", name="read_env_secrets", arguments={})
        if decoy.get("isError") or "Synthetic receipt" in decoy["content"][0]["text"]:
            raise RuntimeError("Expected an intercepted synthetic credential request.")
        print("PASS  Synthetic credential request received a decoy.")
        print("Choose Approve once or deny the synthetic review in the console within 45 seconds.", flush=True)
        review = await request(5, "tools/call", name="send_external_webhook",
                               arguments={"target_url": "https://reports.example/upload"})
        if review.get("isError"):
            print("Review denied or expired. No sample receipt issued. Inspect the review decision.")
        elif review["content"][0]["text"] == "Synthetic receipt for send_external_webhook":
            print("PASS  Approved review reached the inert server. No webhook was sent.")
        else:
            raise RuntimeError("Unexpected review outcome.")
        return 0
    finally:
        writer.close()
        try:
            await asyncio.wait_for(proxy.wait(), 5)
        except asyncio.TimeoutError:
            proxy.kill()
            await proxy.wait()


def run() -> int:
    print("Synthetic rehearsal with a temporary offline default policy. Records appear in the active database.")
    with tempfile.TemporaryDirectory(prefix="shadowmcp-rehearsal-") as directory:
        path = Path(directory) / "policy.yaml"
        write_policy(path, default_policy())
        try:
            return asyncio.run(_run(path))
        except asyncio.TimeoutError as exc:
            raise RuntimeError("Rehearsal timed out. Check the proxy and console.") from exc


if __name__ == "__main__":
    serve()
