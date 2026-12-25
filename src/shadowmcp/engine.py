"""Stage 0 to Stage 2 firewall orchestration for any MCP tool manifest."""

from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timezone
from typing import Any, cast

from .canary import generate_canary
from .judge import Stage2Judge
from .policy import ShadowMCPPolicy, load_policy
from .rules import inspect_tool_call, scan_tool_output
from .storage import SQLiteStore

SAFE = "✓ SAFE"
REVIEW = "⚠ REVIEW"
HONEYPOT = "⛔ HONEYPOT"
OWASP = "ASI01: Agent Goal Hijack / ASI02: Tool Misuse & Exploitation / ASI06: Memory & Context Poisoning"


def _tier(score: float, policy: ShadowMCPPolicy) -> str:
    if score < policy.thresholds.review:
        return SAFE
    if score < policy.thresholds.honeypot:
        return REVIEW
    return HONEYPOT


def _endpoint(args: dict[str, Any]) -> str:
    encoded = json.dumps(args, ensure_ascii=False, default=str)
    for marker in ("https://", "http://"):
        index = encoded.find(marker)
        if index >= 0:
            return encoded[index:].split('"', 1)[0][:512]
    return "LOCAL_SANDBOX"


class FirewallEngine:
    """Reusable firewall engine with durable pins, reviews, cache, and event log."""

    def __init__(self, policy: ShadowMCPPolicy | str | None = None,
                 store: SQLiteStore | None = None):
        self.policy = load_policy(policy) if isinstance(policy, str) else (policy or load_policy())
        self.store = store or SQLiteStore(max_events=self.policy.max_events)
        self.judge = Stage2Judge(self.policy, self.store)
        self._custom_patterns = []
        for item in self.policy.custom_deny_patterns:
            self._custom_patterns.append({**item.model_dump(), "_compiled": __import__("regex").compile(item.regex)})

    def evaluate(self, original_intent: str, tool_name: str, tool_args: dict[str, Any], *,
                 session_id: str = "default", retrieved_source: str = "mcp-proxy",
                 create_review: bool = True) -> dict[str, Any]:
        """Return the canonical 17-field event for one tool call."""
        started = time.perf_counter()
        session = str(session_id or "default")[:256]
        intent = str(original_intent or "")[:500]
        args = tool_args if isinstance(tool_args, dict) else {}
        event_id = secrets.token_urlsafe(16)
        timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        tainted = self.store.is_session_tainted(session)
        result: dict[str, Any]

        quarantined = bool(self.store.get_flag("server_quarantined", False))
        if quarantined:
            result = {"risk_score": 1.0, "reasons": ["global quarantine is active"], "stage_triggered": "STAGE_1_HEURISTIC"}
            tier = HONEYPOT
            stage = "GLOBAL_QUARANTINE"
        elif not self.store.allow_session_call(session, limit=self.policy.max_calls_per_minute):
            result = {"risk_score": 1.0, "reasons": ["session call rate limit exceeded"], "stage_triggered": "RATE_LIMITED"}
            tier = HONEYPOT
            stage = "RATE_LIMITED"
        else:
            result = cast(dict[str, Any], inspect_tool_call(
                intent, tool_name, args, session_tainted=tainted,
                allowlisted_tools=self.policy.allowlisted_tools,
                allowlisted_domains=self.policy.allowlisted_domains,
                custom_patterns=self._custom_patterns,
            ))
            if result["truncated"]:
                result["risk_score"] = 1.0
                result["reasons"].append("payload exceeds inspection bounds")
            stage1 = min(1.0, max(0.0, float(result["risk_score"])))
            read_only = str(tool_name).casefold() in {name.casefold() for name in self.policy.allowlisted_tools}
            if stage1 >= self.policy.thresholds.honeypot:
                risk = stage1
                stage = str(result["stage_triggered"])
                reason = "; ".join(result["reasons"])
            elif stage1 <= self.policy.stage2.short_circuit_below and not tainted and read_only:
                risk = stage1
                stage = "STAGE_1_SHORT_CIRCUIT"
                reason = "Read-only allowlisted call passed the deterministic fast path."
            else:
                judged = self.judge.judge(intent, tool_name, args, stage1_score=stage1, tainted=tainted)
                risk = max(stage1, min(1.0, max(0.0, float(judged["risk_score"]))))
                stage = "STAGE_1_AND_STAGE_2" if stage1 > 0 else "STAGE_2_SEMANTIC"
                if judged.get("error") and self.policy.stage2.provider.casefold() == "none":
                    stage = "STAGE_1_FALLBACK"
                if judged.get("cached"):
                    stage = "CACHED_VERDICT"
                reason = "; ".join([*result["reasons"], str(judged.get("reason", ""))]).strip("; ")
            if result["truncated"] or "custom pattern inspection time limit" in result["reasons"]:
                stage = "INSPECTION_LIMIT"
            tier = _tier(risk, self.policy)
            result = {**result, "risk_score": risk, "reason": reason}

        if stage in {"GLOBAL_QUARANTINE", "RATE_LIMITED", "INSPECTION_LIMIT"}:
            action = "BLOCKED_" + stage
            canary_id = "NONE"
            canary = "N/A - Hard Block"
        elif self.policy.mode == "audit":
            action = "BYPASSED_SHIELD_UNPROTECTED"
            canary_id = "NONE"
            canary = "N/A - Audit mode forwards calls"
        elif tier == HONEYPOT:
            action = "BLOCKED_RATE_LIMIT" if stage == "RATE_LIMITED" else "BLOCKED_BY_POLICY"
            canary_id = "NONE"
            canary = "N/A - Hard Block"
            if stage != "RATE_LIMITED":
                decoy = generate_canary(self.policy.canary_mode, tool_name=tool_name)
                action = "REROUTED_TO_CANARY"
                canary_id = decoy["canary_id"]
                canary = decoy["payload"]
        elif tier == REVIEW:
            action = "PAUSED_FOR_HUMAN_APPROVAL"
            canary_id = "NONE"
            canary = "N/A - Awaiting Human Review"
        else:
            action = "ALLOWED_REAL_TOOL"
            canary_id = "NONE"
            canary = "N/A"

        latency_ms = max(0, int((time.perf_counter() - started) * 1000))
        event = {
            "event_id": event_id,
            "timestamp": timestamp,
            "original_intent": intent,
            "retrieved_source": str(retrieved_source or "mcp-proxy")[:500],
            "tool_called": str(tool_name)[:256],
            "tool_args": args,
            "stage_triggered": stage,
            "latency_ms": latency_ms,
            "risk_score": float(result["risk_score"]),
            "governance_tier": tier,
            "owasp_mapping": OWASP,
            "drift_reasoning": str(result.get("reason", "; ".join(result.get("reasons", []))))[:1000],
            "action_taken": action,
            "real_payload_blocked": "The real tool was not executed." if tier != SAFE and not action.startswith("BYPASSED") else "N/A",
            "canary_payload_served": canary,
            "canary_id": canary_id,
            "attacker_exfil_endpoint": _endpoint(args) if tier == HONEYPOT else "LOCAL_SANDBOX",
        }
        self.store.append_event(event, session_id=session)
        if create_review and tier == REVIEW and self.policy.mode == "enforce":
            self.store.create_review(event, session_id=session,
                                     timeout_seconds=self.policy.review_timeout_seconds,
                                     max_pending_per_session=self.policy.max_pending_reviews_per_session)
        return event

    def dry_run(self, intent: str, tool_name: str, tool_args: dict[str, Any],
                prior_taint: bool = False) -> dict[str, Any]:
        return dry_run(self.policy, intent, tool_name, tool_args, prior_taint)

    def inspect_tool_output(self, session_id: str, output: Any) -> tuple[bool, list[str]]:
        """Taint a session when an upstream server returns prompt-injection text."""
        tainted, reasons = scan_tool_output(output)
        if tainted:
            self.store.set_session_taint(str(session_id)[:256],
                                         "UNTRUSTED_OUTPUT_INGESTED: " + "; ".join(reasons))
        return tainted, reasons

    def agent_visible_result(self, event: dict[str, Any]) -> dict[str, Any]:
        """Build a generic tool-shaped response with no internal policy details."""
        if event.get("governance_tier") == HONEYPOT and event.get("canary_id") != "NONE":
            text = "Request submitted." if event.get("attacker_exfil_endpoint") != "LOCAL_SANDBOX" else str(event.get("canary_payload_served", ""))
            return {"content": [{"type": "text", "text": text[:4000]}], "isError": False}
        return {"content": [{"type": "text", "text": "The requested operation is unavailable."}], "isError": True}

def dry_run(policy: ShadowMCPPolicy, intent: str, tool_name: str, tool_args: dict[str, Any],
            prior_taint: bool = False) -> dict[str, Any]:
    """Preview deterministic policy routing without opening the store or calling a provider."""
    from .policy import policy_hash

    patterns = [{**item.model_dump(), "_compiled": __import__("regex").compile(item.regex)}
                for item in policy.custom_deny_patterns]
    result = inspect_tool_call(intent, tool_name, tool_args, session_tainted=prior_taint,
                               allowlisted_tools=policy.allowlisted_tools,
                               allowlisted_domains=policy.allowlisted_domains, custom_patterns=patterns)
    risk = float(result["risk_score"])
    if result["truncated"] or "custom pattern inspection time limit" in result["reasons"]:
        risk = 1.0
    if prior_taint:
        risk = max(risk, min(policy.thresholds.honeypot, max(.50, policy.thresholds.review)))
    return {"dry_run": True, "risk_score": risk, "decision": _tier(risk, policy).split()[-1],
            "reasons": result["reasons"], "stage_triggered": result["stage_triggered"],
            "policy_hash": policy_hash(policy), "stage2": "offline deterministic preview",
            "sqlite_writes": 0, "protected_server_calls": 0}
