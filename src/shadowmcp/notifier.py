"""Authenticated loopback notifications and SSRF-safe, redacted webhooks."""

from __future__ import annotations

import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx

from .judge import redact_payload
from .network import post_json, public_endpoint
from .storage import SQLiteStore, default_state_dir, issue_ipc_token


def validate_webhook_url(url: str) -> None:
    public_endpoint(url)


def webhook_payload(event: dict[str, Any]) -> dict[str, Any]:
    summary = str(event.get("drift_reasoning", "Security policy decision"))[:500]
    return {
        "event_id": str(event.get("event_id", ""))[:128],
        "tool_name": str(redact_payload(str(event.get("tool_called", ""))))[:256],
        "governance_tier": str(event.get("governance_tier", ""))[:64],
        "risk_score": min(1.0, max(0.0, float(event.get("risk_score", 0) or 0))),
        "summary": redact_payload(summary),
    }


def send_webhook(url: str, event: dict[str, Any], *, timeout: float = 3.0) -> bool:
    """Send only a redacted metadata summary to an HTTPS destination."""
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
            payload = webhook_payload(event)
            payload["summary"] = "A protected tool call requires operator attention."
            host = httpx.URL(url).host
            if host in {"hooks.slack.com", "discord.com", "discordapp.com"}:
                payload = {"text" if host == "hooks.slack.com" else "content": json.dumps(payload, ensure_ascii=True).replace("@", "")}
            response = post_json(client, url, payload, {})
            response.raise_for_status()
        return True
    except httpx.HTTPError:
        return False


class LocalControlServer:
    """Loopback-only IPC receiver with authenticated review actions."""

    def __init__(self, store: SQLiteStore | None = None, *, host: str = "127.0.0.1", port: int = 8502,
                 token: str | None = None):
        if host != "127.0.0.1":
            raise ValueError("local control server must bind to 127.0.0.1")
        self.store = store or SQLiteStore()
        self.host = host
        self.port = int(port)
        self.token = token
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._notifications: list[str] = []
        self._lock = threading.Lock()

    def _handler_class(self):
        owner = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "ShadowMCP-Local/1"
            sys_version = ""

            def setup(self) -> None:
                super().setup()
                self.connection.settimeout(2.0)

            def log_message(self, _format: str, *_args: Any) -> None:
                return

            def _reject(self, code: int = 403) -> None:
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def _authorized(self) -> bool:
                host = self.headers.get("Host", "").casefold()
                allowed_hosts = {f"127.0.0.1:{owner.port}", f"localhost:{owner.port}"}
                if host not in allowed_hosts:
                    self._reject(403)
                    return False
                origin = self.headers.get("Origin")
                if (origin is not None and origin != "http://" + host) or any(
                        len(self.headers.get_all(field, [])) > 1 for field in ("Host", "Origin", "Authorization", "Content-Length")):
                    self._reject(403)
                    return False
                supplied = self.headers.get("Authorization", "")
                expected = f"Bearer {owner.token}"
                if not hmac.compare_digest(supplied.encode(), expected.encode()):
                    self._reject(401)
                    return False
                return True

            def do_POST(self) -> None:
                if not self._authorized():
                    return
                if self.path not in {"/internal/notify"} and not self.path.startswith("/internal/reviews/"):
                    self._reject(404)
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._reject(400)
                    return
                if length < 0 or length > 8192:
                    self._reject(413)
                    return
                try:
                    body = json.loads(self.rfile.read(length) or b"{}")
                except (ValueError, UnicodeDecodeError, RecursionError):
                    self._reject(400)
                    return
                if not isinstance(body, dict):
                    self._reject(400)
                    return
                if self.path == "/internal/notify":
                    event_id = str(body.get("event_id", ""))[:128]
                    with owner._lock:
                        owner._notifications.append(event_id)
                        del owner._notifications[:-1000]
                    self.send_response(204)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                event_id = self.path.removeprefix("/internal/reviews/")[:128]
                decision = str(body.get("decision", ""))
                try:
                    resolved = owner.store.resolve_review(event_id, decision, str(body.get("note", "")))
                except ValueError:
                    self._reject(400)
                    return
                self.send_response(200 if resolved else 409)
                self.send_header("Content-Length", "0")
                self.end_headers()

        return Handler

    def start(self) -> None:
        if self._httpd is not None:
            return
        self._httpd = ThreadingHTTPServer((self.host, self.port), self._handler_class())
        self._httpd.daemon_threads = True
        self.port = int(self._httpd.server_address[1])
        try:
            self.token = self.token or issue_ipc_token()
            self.store.set_flag("ipc_port", self.port)
            self._thread = threading.Thread(target=self._httpd.serve_forever,
                                            name="shadowmcp-local-control", daemon=True)
            self._thread.start()
        except Exception:
            self._httpd.server_close()
            self._httpd = None
            self._thread = None
            self.token = None
            raise

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None

    def recent_notifications(self) -> list[str]:
        with self._lock:
            return list(self._notifications)

    def send_notification(self, event_id: str) -> bool:
        if self._httpd is None or not self.token:
            return False
        try:
            with httpx.Client(timeout=0.3, follow_redirects=False, trust_env=False) as client:
                response = client.post(f"http://127.0.0.1:{self.port}/internal/notify",
                                       headers={"Authorization": f"Bearer {self.token}"},
                                       json={"event_id": event_id})
            return response.status_code == 204
        except httpx.HTTPError:
            return False

def notify_console(event_id: str, port: int) -> bool:
    """Only send a wake-up signal. Decisions always come from the database."""
    try:
        token_path = default_state_dir() / "ipc.token"
        if token_path.is_symlink() or not token_path.is_file():
            return False
        token = token_path.read_text(encoding="ascii").strip()
        with httpx.Client(timeout=.3, follow_redirects=False, trust_env=False) as client:
            response = client.post(f"http://127.0.0.1:{port}/internal/notify",
                                   headers={"Authorization": f"Bearer {token}"}, json={"event_id": event_id})
            return response.status_code == 204
    except (OSError, ValueError, httpx.HTTPError):
        return False
