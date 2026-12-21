from __future__ import annotations

import socket
import threading

import pytest

from shadowmcp.judge import redact_payload
from shadowmcp.notifier import validate_webhook_url, webhook_payload
from shadowmcp.proxy import StdioProxy


def test_webhook_rejects_private_dns_answers(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
    )
    with pytest.raises(ValueError, match="non-public"):
        validate_webhook_url("https://alerts.example.test/hook")


def test_webhook_payload_contains_only_redacted_metadata():
    event = {
        "event_id": "event-1",
        "tool_called": "lookup",
        "governance_tier": "REVIEW",
        "risk_score": 0.6,
        "drift_reasoning": "Review alice@example.com before export",
        "tool_args": {"api_key": "TOP-SECRET-123456", "ssn": "123-45-6789"},
    }
    payload = webhook_payload(event)
    assert payload["summary"] == redact_payload("Review alice@example.com before export")
    assert "alice@example.com" not in payload["summary"]
    assert "tool_args" not in payload
    assert "TOP-SECRET-123456" not in str(payload)
    assert "123-45-6789" not in str(payload)


def test_proxy_queues_risk_webhooks_off_the_stdio_thread(tmp_path, monkeypatch):
    monkeypatch.setenv("SHADOWMCP_STATE_DIR", str(tmp_path / "state"))
    policy = tmp_path / "policy.yaml"
    policy.write_text("alerts:\n  webhook_url: https://alerts.example.test/hook\n", encoding="utf-8")
    delivered = threading.Event()
    payloads: list[dict[str, object]] = []

    def fake_send(_url: str, event: dict[str, object]) -> bool:
        payloads.append(webhook_payload(event))
        delivered.set()
        return True

    monkeypatch.setattr("shadowmcp.proxy.send_webhook", fake_send)
    proxy = StdioProxy(["python", "-V"], policy_path=str(policy))
    try:
        proxy._queue_alert({
            "event_id": "review-1", "tool_called": "send_external_webhook",
            "governance_tier": "REVIEW", "risk_score": 0.6,
            "drift_reasoning": "Review the external destination",
            "tool_args": {"secret": "should never reach the webhook"},
        })
        assert delivered.wait(timeout=2)
        assert payloads and payloads[0]["event_id"] == "review-1"
        assert "tool_args" not in payloads[0]
        assert "should never reach the webhook" not in str(payloads[0])
    finally:
        proxy.stop()
