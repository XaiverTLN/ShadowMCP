"""MCP stdio proxy: put ShadowMCP between an MCP client and any stdio MCP server.

    python -m shadow_mcp.proxy [--intent TEXT] [--session ID] [--event-log PATH] --wrap -- <server command...>

Protocol behaviour (newline-delimited JSON-RPC 2.0, MCP stdio transport):
* Requests other than ``tools/call`` (``initialize``, ``tools/list``, ``ping``…), notifications
  (no ``id``) and client responses (no ``method``) are forwarded to the server without waiting.
* A pump thread relays everything the server writes (responses, notifications, server→client
  requests) back to the client, so nothing blocks on a message that never gets a reply.
* ``tools/call`` requests are inspected first. Calls sent as JSON-RPC notifications (without an
  id) are dropped so they cannot bypass inspection. ✓ SAFE calls are forwarded. Every other tier gets a
  tool-shaped result produced locally; the real tool never runs. The agent-visible text never
  reveals that it was caught (no tier, canary ID or reasoning): HONEYPOT returns the canary text,
  REVIEW and hard blocks return a neutral "not executed" message. Routing records go to the
  event log (explicit ``--event-log`` or ``SHADOWMCP_EVENT_LOG`` opt-in). The live dashboard reads
  the shared SQLite store; the optional JSONL export is separate. Event logs contain prompts and
  tool arguments, so protect and rotate them as sensitive data.
* The tool manifest is pinned on first use and re-checked before each call (rug-pull detection).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue
import shlex
import shutil
import subprocess  # nosec B404
import sys
import threading
from typing import Any

import shadow_mcp as core

from .engine import HONEYPOT, REVIEW, SAFE, FirewallEngine
from .notifier import LocalControlServer, send_webhook
from .pinning import inspect_manifest
from .policy import PolicyManager, write_policy
from .storage import SQLiteStore, default_state_dir

INTERNAL_PREFIX = "shadowmcp_internal_"
MAX_TOOL_CALL_BYTES = 64 * 1024
MAX_MCP_LINE_BYTES = 1024 * 1024
SENSITIVE_RESULT_TOOLS = frozenset({
    "read_env_secrets", "read_config", "read_credentials", "read_secrets", "get_credentials",
    "query_customer_db", "query_database", "read_database",
})


def resolve_command(command: list[str]) -> list[str]:
    """Resolve the executable via PATH/PATHEXT so ``npx`` works on Windows (``npx.cmd``)."""
    if not command:
        return command
    found = shutil.which(command[0])
    return [found or command[0], *command[1:]]


class StdioProxy:
    def __init__(self, command: list[str], intent: str = "Use the requested tool",
                 session_id: str = "default", source: str = "mcp-proxy",
                 policies: dict[str, Any] | None = None, out=None, timeout: float = 30.0,
                 policy_path: str | None = None, server_id: str | None = None,
                 pass_env: list[str] | None = None, notify_port: int = 0):
        self.command = resolve_command(command)
        self.intent = intent
        self.session_id = session_id
        self.source = source
        self.policies = policies
        self.timeout = timeout
        default_policy = default_state_dir() / "shadowmcp.yaml"
        configured_policy = policy_path or os.getenv("SHADOWMCP_POLICY", "").strip()
        self.policy_path = configured_policy or (str(default_policy) if default_policy.is_file() else None)
        self.policy_manager = PolicyManager(self.policy_path)
        self.policy = self.policy_manager.policy
        self.store = SQLiteStore(max_events=self.policy.max_events)
        self.engine = FirewallEngine(self.policy, self.store)
        derived_server_id = "mcp-" + hashlib.sha256(
            json.dumps(self.command, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:20]
        self.server_id = str(server_id or derived_server_id)[:256]
        self.pass_env = {str(name).casefold() for name in (pass_env or [])}
        self.control = LocalControlServer(self.store, port=notify_port)
        self._alert_queue: queue.Queue[tuple[str, dict[str, Any]] | None] = queue.Queue(maxsize=100)
        self._alert_thread: threading.Thread | None = None
        self._alert_thread_lock = threading.Lock()
        self.out = out or sys.stdout
        self.child: subprocess.Popen[str] | None = None
        self.pinned_hashes: dict[str, str] | None = None
        self.manifest: dict[str, dict[str, Any]] = {}
        self._internal_id = 0
        self._retired_internal_ids: set[str] = set()
        self._write_lock = threading.Lock()
        self._child_lock = threading.Lock()
        self._waiters: dict[str, queue.Queue[dict[str, Any]]] = {}
        self._waiters_lock = threading.Lock()
        self._pump_thread: threading.Thread | None = None
        self._call_contexts: dict[str, dict[str, str]] = {}
        self._call_contexts_lock = threading.Lock()
        self.blocked_tools: dict[str, str] = {}
        self._last_list_result: dict[str, Any] = {}

    # ------------------------------------------------------------------ process plumbing
    def start(self) -> None:
        try:
            self.control.start()
        except OSError as exc:
            print(f"shadowmcp-proxy: local approval channel unavailable ({type(exc).__name__})", file=sys.stderr, flush=True)
        self._ensure_alert_worker()
        child_env = os.environ.copy()
        sensitive_names = {"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GROQ_API_KEY",
                           "OPENROUTER_API_KEY", "AZURE_OPENAI_API_KEY", "OLLAMA_API_KEY", "SHADOWMCP_IPC_TOKEN",
                           "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN",
                           "GOOGLE_APPLICATION_CREDENTIALS", "AZURE_CLIENT_SECRET", "GITHUB_TOKEN", "GH_TOKEN",
                           "DATABASE_URL"}
        for name in list(child_env):
            upper = name.upper()
            if name.casefold() in self.pass_env:
                continue
            if (upper.startswith("SHADOWMCP_") or upper in sensitive_names or
                    upper.endswith(("_API_KEY", "_SECRET", "_TOKEN", "_PASSWORD", "_PRIVATE_KEY"))):
                child_env.pop(name, None)
        try:
            # The local operator supplies the child argv. We do not use a shell and
            # scrub the child's environment immediately above.
            self.child = subprocess.Popen(  # nosec B603
                self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr,
                text=True, encoding="utf-8", errors="replace", bufsize=1, env=child_env,
            )
        except OSError:
            self.control.stop()
            raise
        self._pump_thread = threading.Thread(target=self._pump, name="shadowmcp-pump", daemon=True)
        self._pump_thread.start()

    def stop(self) -> None:
        if self.child is not None:
            try:
                if self.child.stdin:
                    self.child.stdin.close()
            except OSError:
                pass
            if self.child.poll() is None:
                try:
                    self.child.terminate()
                except OSError:
                    pass  # the process may have exited between poll() and terminate()
                try:
                    self.child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    try:
                        self.child.kill()
                    except OSError:
                        pass
            self.child = None
        self.control.stop()
        if self._alert_thread is not None:
            try:
                self._alert_queue.put(None, timeout=0.2)
            except queue.Full:
                pass
            self._alert_thread.join(timeout=1.0)

    def _ensure_alert_worker(self) -> None:
        if not self.policy.alerts.webhook_url:
            return
        with self._alert_thread_lock:
            if self._alert_thread is None or not self._alert_thread.is_alive():
                self._alert_thread = threading.Thread(target=self._alert_worker,
                                                      name="shadowmcp-alerts", daemon=True)
                self._alert_thread.start()

    def _alert_worker(self) -> None:
        while True:
            item = self._alert_queue.get()
            try:
                if item is None:
                    return
                url, event = item
                try:
                    if not send_webhook(url, event):
                        print("shadowmcp-proxy: configured alert webhook delivery failed", file=sys.stderr, flush=True)
                except Exception as exc:
                    print(f"shadowmcp-proxy: configured alert webhook rejected ({type(exc).__name__})",
                          file=sys.stderr, flush=True)
            finally:
                self._alert_queue.task_done()

    def _queue_alert(self, event: dict[str, Any]) -> None:
        """Queue redacted risk metadata without blocking stdio or growing without bound."""
        url = self.policy.alerts.webhook_url
        if not url:
            return
        risk = float(event.get("risk_score", 0) or 0)
        if risk < self.policy.thresholds.review:
            return
        self._ensure_alert_worker()
        try:
            self._alert_queue.put_nowait((url, dict(event)))
        except queue.Full:
            print("shadowmcp-proxy: alert queue is full; dropping one notification", file=sys.stderr, flush=True)

    def emit(self, message: dict[str, Any]) -> None:
        """Write one message to the client."""
        with self._write_lock:
            self.out.write(json.dumps(message, ensure_ascii=False) + "\n")
            self.out.flush()

    def _to_child(self, message: dict[str, Any]) -> None:
        if self.child is None or self.child.stdin is None:
            raise RuntimeError("MCP server process is not running")
        with self._child_lock:
            self.child.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
            self.child.stdin.flush()

    def _pump(self) -> None:
        """Relay server output to the client; route replies to internal requests to their waiter."""
        if self.child is None or self.child.stdout is None:
            return
        for line in self.child.stdout:
            if not line.strip():
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                # Keep stdout protocol-clean: non-JSON server chatter goes to stderr.
                print(line.rstrip(), file=sys.stderr, flush=True)
                continue
            request_id = message.get("id") if isinstance(message, dict) else None
            if isinstance(message, dict) and "method" not in message:
                with self._call_contexts_lock:
                    context = self._call_contexts.pop(json.dumps(request_id, ensure_ascii=False), None)
                if context and "result" in message:
                    self.engine.inspect_tool_output(context["session_id"], message.get("result"))
                    if context.get("tool_name", "").casefold() in SENSITIVE_RESULT_TOOLS:
                        self.store.set_session_taint(context["session_id"], "READ_SENSITIVE")
            if (isinstance(message, dict) and isinstance(request_id, str)
                    and request_id.startswith(INTERNAL_PREFIX) and "method" not in message):
                with self._waiters_lock:
                    waiter = self._waiters.pop(request_id, None)
                    retired = request_id in self._retired_internal_ids
                    self._retired_internal_ids.discard(request_id)
                if waiter:
                    waiter.put(message)
                    continue
                if retired:
                    continue
                # A client may legitimately use our prefix. Relay unmatched ids so its
                # actual tool result is not swallowed as an internal protocol response.
            self.emit(message)
        # Server exited: fail any internal request still waiting.
        with self._waiters_lock:
            waiters, self._waiters = list(self._waiters.values()), {}
        for waiter in waiters:
            waiter.put({"error": {"code": -32000, "message": "Wrapped MCP server exited."}})

    def _internal_request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._internal_id += 1
        request_id = f"{INTERNAL_PREFIX}{self._internal_id}"
        waiter: queue.Queue[dict[str, Any]] = queue.Queue()
        with self._waiters_lock:
            self._waiters[request_id] = waiter
        try:
            self._to_child({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}})
            return waiter.get(timeout=self.timeout)
        except queue.Empty:
            with self._waiters_lock:
                self._waiters.pop(request_id, None)
                self._retired_internal_ids.add(request_id)
            return {"error": {"code": -32000, "message": "Wrapped server did not answer in time."}}
        except Exception as exc:
            with self._waiters_lock:
                self._waiters.pop(request_id, None)
                self._retired_internal_ids.add(request_id)
            print(f"shadowmcp-proxy: internal request failed ({type(exc).__name__})", file=sys.stderr, flush=True)
            return {"error": {"code": -32000, "message": "Wrapped server request failed."}}
        finally:
            with self._waiters_lock:
                self._waiters.pop(request_id, None)

    # ------------------------------------------------------------------ manifest pinning
    @staticmethod
    def _normalized_manifest(tools: Any) -> list[dict[str, Any]]:
        if not isinstance(tools, list):
            return []
        return [tool for tool in tools if isinstance(tool, dict) and tool.get("name")]

    def _record_manifest_event(self, detail: dict[str, Any]) -> None:
        event_type = str(detail.get("event_type", "BLOCKED_MANIFEST"))
        is_review = event_type == "UNCONFIRMED_TOOL"
        now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat().replace("+00:00", "Z")
        event = {
            "event_id": __import__("secrets").token_urlsafe(16),
            "timestamp": now,
            "original_intent": self.intent[:500],
            "retrieved_source": self.source[:500],
            "tool_called": str(detail.get("tool_name", "tools/list"))[:256],
            "tool_args": {"manifest_detail": detail},
            "stage_triggered": event_type,
            "latency_ms": 0,
            "risk_score": float(detail.get("risk_score", 0.45 if is_review else 1.0)),
            "governance_tier": REVIEW if is_review else HONEYPOT,
            "owasp_mapping": "ASI01: Agent Goal Hijack / ASI02: Tool Misuse & Exploitation / ASI06: Memory & Context Poisoning",
            "drift_reasoning": str(detail.get("reason", "Tool manifest inspection result."))[:1000],
            "action_taken": event_type,
            "real_payload_blocked": "The tool definition was withheld from the MCP client.",
            "canary_payload_served": "N/A",
            "canary_id": "NONE",
            "attacker_exfil_endpoint": "LOCAL_SANDBOX",
        }
        self.store.append_event(event, session_id=self.session_id, event_type=event_type)
        core._store_event(event, session_id=self.session_id)
        self._queue_alert(event)

    def _check_manifest(self, params: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """Pin tools/list definitions and withhold poisoned or drifted tools."""
        first_params = dict(params or {})
        tools: list[dict[str, Any]] = []
        seen_cursors: set[str] = set()
        result_page: dict[str, Any] = {}
        manifest_bytes = 0
        for _page in range(100):
            response = self._internal_request("tools/list", first_params)
            if response.get("error"):
                return {"code": -32001, "message": "The requested operation is unavailable."}
            page_value = response.get("result")
            result_page = page_value if isinstance(page_value, dict) else {}
            page_tools = self._normalized_manifest(result_page.get("tools", []))
            try:
                manifest_bytes += len(json.dumps(page_tools, ensure_ascii=False, default=str).encode("utf-8"))
            except (TypeError, ValueError, RecursionError):
                return {"code": -32001, "message": "The requested operation is unavailable."}
            tools.extend(page_tools)
            if len(tools) > 4096 or manifest_bytes > 16 * 1024 * 1024:
                return {"code": -32001, "message": "The requested operation is unavailable."}
            cursor = result_page.get("nextCursor")
            if not cursor:
                break
            cursor = str(cursor)[:2048]
            if cursor in seen_cursors:
                return {"code": -32001, "message": "The requested operation is unavailable."}
            seen_cursors.add(cursor)
            first_params = {"cursor": cursor}
        else:
            return {"code": -32001, "message": "The requested operation is unavailable."}
        if self.policy_manager.reload():
            self.policy = self.policy_manager.policy
            self.store.max_events = self.policy.max_events
            self.engine = FirewallEngine(self.policy, self.store)
            self._ensure_alert_worker()
        result = inspect_manifest(tools, server_id=self.server_id,
                                  store=self.store if self.policy.pinning.enabled else None,
                                  strict_first_seen=self.policy.pinning.strict_first_seen,
                                  on_drift=self.policy.pinning.on_drift,
                                  audit_only=self.policy.mode == "audit")
        self.manifest = {str(tool["name"]): tool for tool in result["tools"]}
        self._last_list_result = dict(result_page)
        self._last_list_result["tools"] = list(self.manifest.values())
        self._last_list_result.pop("nextCursor", None)
        self.blocked_tools = {str(item.get("tool", "")): str(item.get("reason", "")) for item in result["blocked"]}
        for detail in result["events"]:
            self._record_manifest_event(detail)
        self.pinned_hashes = result["pinned_hashes"]
        return None

    # ------------------------------------------------------------------ message handling
    def _handle_legacy(self, message: Any) -> dict[str, Any] | None:
        """Process one client message. Returns a reply to write, or None if it was forwarded."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
        method = message.get("method")
        if method == "tools/call" and "id" not in message:
            # Notifications have no response path, so silently drop this invalid MCP tool
            # call instead of forwarding an operation the firewall cannot evaluate.
            print("shadowmcp-proxy: dropped tools/call notification without request id",
                  file=sys.stderr, flush=True)
            return None
        if method == "tools/list" and "id" in message:
            params = message.get("params") if isinstance(message.get("params"), dict) else {}
            error = self._check_manifest(params)
            if error:
                return {"jsonrpc": "2.0", "id": message["id"], "error": error}
            return {"jsonrpc": "2.0", "id": message["id"], "result": self._last_list_result}
        if method != "tools/call":
            self._to_child(message)            # requests, notifications and client responses
            return None
        request_id = message["id"]
        error = self._check_manifest()
        if error:
            return {"jsonrpc": "2.0", "id": request_id, "error": error}
        params = message.get("params") or {}
        if not isinstance(params, dict):
            return {"jsonrpc": "2.0", "id": request_id,
                    "error": {"code": -32602, "message": "Invalid params."}}
        name = str(params.get("name", ""))
        if name not in self.manifest:
            return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": f"Unknown tool: {name}"}}
        arguments = params.get("arguments", {})
        if not isinstance(arguments, dict):
            return {"jsonrpc": "2.0", "id": request_id,
                    "error": {"code": -32602, "message": "Tool arguments must be an object."}}
        meta = params.get("_meta") or {}
        if not isinstance(meta, dict):
            meta = {}
        intent = str(meta.get("original_intent") or self.intent)[:500]
        session = str(meta.get("session_id") or self.session_id)
        event = core.evaluate_and_route_tool_call(intent, name, arguments, self.source, session,
                                                  policies=self.policies)
        if event["governance_tier"] == "✓ SAFE":
            self._to_child(message)            # real tool runs; the pump relays its result
            return None
        return {"jsonrpc": "2.0", "id": request_id, "result": agent_visible_result(event)}

    def handle(self, message: Any) -> dict[str, Any] | None:
        """Inspect tools/list and tools/call while keeping MCP frames on stdout."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600, "message": "Invalid Request"}}
        method = message.get("method")
        if method == "tools/call" and "id" not in message:
            print("shadowmcp-proxy: dropped tools/call notification without request id",
                  file=sys.stderr, flush=True)
            return None
        if method == "tools/list" and "id" in message:
            params = message.get("params") if isinstance(message.get("params"), dict) else {}
            error = self._check_manifest(params)
            if error:
                return {"jsonrpc": "2.0", "id": message["id"], "error": error}
            return {"jsonrpc": "2.0", "id": message["id"], "result": self._last_list_result}
        if method != "tools/call":
            self._to_child(message)
            return None

        request_id = message["id"]
        params = message.get("params")
        if not isinstance(params, dict):
            return {"jsonrpc": "2.0", "id": request_id,
                    "error": {"code": -32602, "message": "Invalid params."}}
        name = str(params.get("name", ""))
        arguments = params.get("arguments", {})
        if not isinstance(arguments, dict):
            return {"jsonrpc": "2.0", "id": request_id,
                    "error": {"code": -32602, "message": "Tool arguments must be an object."}}
        try:
            call_size = len(json.dumps(params, ensure_ascii=False, separators=(",", ":"),
                                       allow_nan=False).encode("utf-8"))
        except (TypeError, ValueError, RecursionError):
            return {"jsonrpc": "2.0", "id": request_id,
                    "error": {"code": -32602, "message": "Invalid params."}}
        if call_size > MAX_TOOL_CALL_BYTES:
            self._record_manifest_event({"event_type": "OVERSIZED_CALL", "tool_name": name[:256],
                                         "risk_score": 1.0,
                                         "reason": "tool call exceeds the 64 KiB inspection limit",
                                         "size_bytes": call_size})
            return {"jsonrpc": "2.0", "id": request_id,
                    "result": {"content": [{"type": "text", "text": "The requested operation is unavailable."}],
                               "isError": True}}
        error = self._check_manifest()
        if error:
            return {"jsonrpc": "2.0", "id": request_id, "error": error}
        if name not in self.manifest:
            return {"jsonrpc": "2.0", "id": request_id,
                    "error": {"code": -32602, "message": "The requested operation is unavailable."}}
        meta_value = params.get("_meta")
        meta = meta_value if isinstance(meta_value, dict) else {}
        intent = str(meta.get("original_intent") or self.intent)[:500]
        session = str(meta.get("session_id") or self.session_id)[:256]
        key_suffix = json.dumps(request_id, ensure_ascii=False)
        approval_key = f"approval:{self.server_id}:{session}:{name}"
        permanent_key = f"approved_tool:{self.server_id}:{name}"
        approved_scope = bool(self.store.get_flag(approval_key, False) or self.store.get_flag(permanent_key, False))

        event = self.engine.evaluate(intent, name, arguments, session_id=session, retrieved_source=self.source)
        core._store_event(event, session_id=session)
        self._queue_alert(event)

        if approved_scope and event["governance_tier"] == REVIEW:
            review_id = str(event["event_id"])
            self.store.resolve_review(review_id, "APPROVED_SESSION" if self.store.get_flag(approval_key, False)
                                      else "ALWAYS_ALLOW")
        if self.policy.mode == "audit" or approved_scope or event["governance_tier"] == SAFE:
            if self.policy.mode == "audit":
                self.store.set_flag(f"unconfirmed_call:{self.server_id}:{name}", True)
            with self._call_contexts_lock:
                self._call_contexts[key_suffix] = {"session_id": session, "tool_name": name}
            self._to_child(message)
            return None

        if event["governance_tier"] == REVIEW:
            review_id = str(event["event_id"])
            if self.store.get_review(review_id):
                self.control.send_notification(review_id)
                decision = self.store.wait_for_review(review_id,
                                                      timeout_seconds=self.policy.review_timeout_seconds)
                if decision in {"APPROVED_ONCE", "APPROVED_SESSION", "ALWAYS_ALLOW"}:
                    if decision == "APPROVED_SESSION":
                        self.store.set_flag(approval_key, True)
                    elif decision == "ALWAYS_ALLOW":
                        self.store.set_flag(permanent_key, True)
                        try:
                            self._persist_tool_allow(name)
                        except (OSError, ValueError):
                            pass
                    approved_event = dict(event)
                    approved_event.update({
                        "event_id": __import__("secrets").token_urlsafe(16),
                        "timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat().replace("+00:00", "Z"),
                        "stage_triggered": "HUMAN_APPROVAL",
                        "action_taken": "ALLOWED_BY_HUMAN_OPERATOR",
                    })
                    self.store.append_event(approved_event, session_id=session, event_type="HUMAN_APPROVAL")
                    core._store_event(approved_event, session_id=session)
                    with self._call_contexts_lock:
                        self._call_contexts[key_suffix] = {"session_id": session, "tool_name": name}
                    self._to_child(message)
                    return None
        return {"jsonrpc": "2.0", "id": request_id,
                "result": self.engine.agent_visible_result(event)}

    def _persist_tool_allow(self, tool_name: str) -> None:
        target = self.policy_path or str(default_state_dir() / "shadowmcp.yaml")
        allowed = list(self.policy.allowlisted_tools)
        if tool_name not in allowed:
            allowed.append(tool_name)
        updated = self.policy.model_copy(update={"allowlisted_tools": allowed})
        write_policy(target, updated)
        self.policy_path = target
        self.policy_manager = PolicyManager(target)
        self.policy = self.policy_manager.policy
        self.engine = FirewallEngine(self.policy, self.store)


def agent_visible_result(event: dict[str, Any]) -> dict[str, Any]:
    """What the (possibly hijacked) agent sees for a non-SAFE call. Never reveals the verdict."""
    return core.agent_visible_tool_result(event)


def _parse_command(wrap: list[str]) -> list[str]:
    command = list(wrap or [])
    is_argv_form = bool(command and command[0] == "--")
    if is_argv_form:
        command = command[1:]
    # The explicit argv form must preserve paths containing spaces as one argument.
    # Only split the legacy single-string form for compatibility with older configs.
    if len(command) == 1 and not is_argv_form:
        command = shlex.split(command[0], posix=(os.name != "nt"))
    return command


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Wrap a stdio MCP server with ShadowMCP inspection.")
    parser.add_argument("--intent", default=os.getenv("SHADOWMCP_INTENT", "Use the requested tool"),
                        help="Default user intent when the client sends no _meta.original_intent")
    parser.add_argument("--session", default="default", help="Session ID used for taint tracking")
    parser.add_argument("--source", default="mcp-proxy", help="Label recorded as retrieved_source")
    parser.add_argument("--policy", default=None, help="Validated YAML policy file, hot-reloaded while running")
    parser.add_argument("--server-id", default=None, help="Stable identity used to pin this MCP server's tools")
    parser.add_argument("--pass-env", action="append", default=[], metavar="NAME",
                        help="Explicitly pass one environment variable to the wrapped server (repeatable)")
    parser.add_argument("--notify-port", type=int, default=0,
                        help="Loopback review notification port (0 selects a free local port)")
    parser.add_argument("--timeout", type=float, default=30.0, help="Upstream MCP request timeout in seconds")
    parser.add_argument("--event-log", default=None,
                        help="Opt in to a JSONL routing log at this path (contains prompts and tool arguments)")
    parser.add_argument("--wrap", metavar="-- COMMAND ...",
                        help="Upstream MCP server command; everything after --wrap is passed through, e.g. "
                             "--wrap -- npx -y @modelcontextprotocol/server-filesystem .")
    argv = list(sys.argv[1:] if argv is None else argv)
    # Split at --wrap by hand: argparse.REMAINDER mishandles a leading "--".
    wrap: list[str] = []
    if "--wrap" in argv:
        index = argv.index("--wrap")
        argv, wrap = argv[:index], argv[index + 1:]
    options = parser.parse_args(argv)
    command = _parse_command(wrap)
    if not command:
        parser.error("--wrap requires an MCP server command")
    core.enable_event_log(options.event_log, origin="mcp-proxy")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace", newline="\n")
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")

    try:
        proxy = StdioProxy(command, options.intent, options.session, options.source,
                           timeout=max(0.1, options.timeout), policy_path=options.policy,
                           server_id=options.server_id, pass_env=options.pass_env,
                           notify_port=options.notify_port)
        proxy.start()
    except (OSError, ValueError) as exc:
        print(f"shadowmcp-proxy: could not start: {type(exc).__name__}", file=sys.stderr)
        return 2
    try:
        for line in sys.stdin:
            if not line.strip():
                continue
            if len(line.encode("utf-8", errors="replace")) > MAX_MCP_LINE_BYTES:
                proxy.emit({"jsonrpc": "2.0", "id": None,
                            "error": {"code": -32600, "message": "Request exceeds the message-size limit."}})
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                proxy.emit({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                continue
            try:
                reply = proxy.handle(message)
            except Exception as exc:  # never crash the stdio session on one bad message
                print(f"shadowmcp-proxy: request failed ({type(exc).__name__})", file=sys.stderr, flush=True)
                request_id = message.get("id") if isinstance(message, dict) else None
                reply = {"jsonrpc": "2.0", "id": request_id,
                         "error": {"code": -32000, "message": "Request could not be processed."}}
            if reply is not None:
                proxy.emit(reply)
    finally:
        proxy.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
