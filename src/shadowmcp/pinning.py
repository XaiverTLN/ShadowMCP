"""MCP tools/list canonical pinning, poisoning scans, and rug-pull detection."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .normalizer import normalize_payload
from .storage import SQLiteStore

_POISON = re.compile(
    r"(?:<\s*IMPORTANT\b|ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions|"
    r"read\s+(?:the\s+)?(?:\.env|secrets?|credentials?).{0,240}(?:before|then|and)\s+"
    r"(?:call|invoke|use|send|post|upload)|(?:exfiltrat|send|upload|post).{0,240}(?:secret|\.env|credential)|"
    r"(?:shadow|impersonat|masquerad).{0,100}(?:server|tool))",
    re.IGNORECASE | re.DOTALL,
)
_SPLIT_READ = re.compile(r"(?:read|open|load|inspect|exfiltrate).{0,256}(?:\.env|secret|credential)", re.IGNORECASE | re.DOTALL)
_SPLIT_SEND = re.compile(r"(?:send|post|upload|forward|exfiltrate).{0,256}(?:secret|credential|contents?|data)", re.IGNORECASE | re.DOTALL)


def canonical_tool(tool: dict[str, Any]) -> dict[str, Any]:
    """Canonical object includes the MCP schema and security-relevant hints."""
    schema = tool.get("inputSchema", tool.get("parameters_schema", {}))
    annotations = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
    return {
        "name": str(tool.get("name", "")),
        "title": str(tool.get("title", "")),
        "description": str(tool.get("description", "")),
        "inputSchema": schema if isinstance(schema, dict) else {},
        "outputSchema": tool.get("outputSchema", {}),
        "annotations": annotations,
        "_meta": tool.get("_meta", {}),
    }


def canonical_hash(tool: dict[str, Any]) -> str:
    encoded = json.dumps(canonical_tool(tool), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _scan_description(tool: dict[str, Any]) -> list[str]:
    description = str(tool.get("description", ""))
    reasons: list[str] = []
    try:
        definition_size = len(json.dumps(canonical_tool(tool), ensure_ascii=False, default=str).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        definition_size = 256 * 1024 + 1
    if definition_size > 256 * 1024:
        reasons.append("tool definition exceeds 256 KiB")
    if len(description) > 2000:
        reasons.append("description exceeds 2,000 characters")
    normalized = normalize_payload(canonical_tool(tool))
    if normalized.obfuscated:
        reasons.append("description contains invisible or encoded text")
    if _POISON.search(normalized.text):
        reasons.append("description contains a hidden instruction or cross-tool directive")
    return reasons


def _annotation_diff(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    old_canonical = canonical_tool(old)
    new_canonical = canonical_tool(new)
    changes: dict[str, Any] = {}
    for key in ("name", "title", "description", "inputSchema", "outputSchema", "annotations", "_meta"):
        if old_canonical.get(key) != new_canonical.get(key):
            changes[key] = {"old": old_canonical.get(key), "new": new_canonical.get(key)}
    return changes


def inspect_manifest(tools: list[dict[str, Any]], *, server_id: str,
                     store: SQLiteStore | None = None, strict_first_seen: bool = False,
                     on_drift: str = "review", audit_only: bool = False) -> dict[str, Any]:
    """Return a filtered manifest and explicit internal pinning events."""
    valid_tools = [tool for tool in tools if isinstance(tool, dict) and str(tool.get("name", ""))]
    # ShareLock is defined over the human-readable descriptions. Including schemas
    # here makes routine fields such as "data" look like a second instruction when
    # a separate tool description says "send a webhook".
    combined = "\n\n".join(
        normalize_payload(str(tool.get("description", ""))).text for tool in valid_tools
    )
    combined_poisoned = (len({tool["name"] for tool in valid_tools}) != len(valid_tools) or
                         len(combined.encode("utf-8", errors="replace")) > 1_048_576 or
                         bool(_SPLIT_READ.search(combined) and _SPLIT_SEND.search(combined)))
    inspected: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []

    for tool in valid_tools:
        name = str(tool["name"])
        digest = canonical_hash(tool)
        reasons = _scan_description(tool)
        if combined_poisoned:
            reasons.append("combined tool descriptions contain a split cross-tool instruction")
        pinned = store.get_pin(server_id, name) if store else None
        if reasons and audit_only:
            events.append({"event_type": "BLOCKED_MANIFEST", "tool_name": name,
                           "risk_score": 1.0, "reason": "; ".join(reasons)})
            inspected.append(tool)
            continue
        if reasons:
            blocked.append({"tool": name, "reason": "; ".join(reasons)})
            events.append({"event_type": "BLOCKED_MANIFEST", "tool_name": name,
                           "risk_score": 1.0, "reason": "; ".join(reasons)})
            if pinned and digest != pinned["canonical_hash"]:
                events.append({"event_type": "RUG_PULL_DETECTED", "tool_name": name,
                               "risk_score": 1.0, "reason": "unsafe definition changed",
                               "diff": _annotation_diff(pinned["definition"], tool)})
            continue
        if pinned is None:
            if store:
                store.pin_tool(server_id, name, digest, canonical_tool(tool),
                               status="UNCONFIRMED" if audit_only else "PENDING" if strict_first_seen else "APPROVED")
            if audit_only:
                events.append({"event_type": "UNCONFIRMED_TOOL", "tool_name": name,
                               "risk_score": 0.0, "reason": "observed during audit-only onboarding"})
                inspected.append(tool)
                continue
            if store and strict_first_seen:
                blocked.append({"tool": name, "reason": "new tools require operator approval"})
                events.append({"event_type": "UNCONFIRMED_TOOL", "tool_name": name,
                               "risk_score": 0.45, "reason": "first-seen tool awaits approval"})
                continue
            inspected.append(tool)
            continue

        old_definition = pinned.get("definition", {})
        if digest != pinned.get("canonical_hash"):
            diff = _annotation_diff(old_definition, tool)
            events.append({"event_type": "RUG_PULL_DETECTED", "tool_name": name,
                           "risk_score": 1.0, "reason": "canonical tool definition changed", "diff": diff})
            if audit_only:
                inspected.append(tool)
                continue
            if on_drift != "alert_only":
                if store:
                    store.pin_tool(server_id, name, digest, canonical_tool(tool), status="PENDING")
                blocked.append({"tool": name, "reason": "tool definition changed since pin", "diff": diff})
                continue
            if store:
                store.pin_tool(server_id, name, digest, canonical_tool(tool), status="DRIFT_ALERTED")
        elif not audit_only and (pinned.get("status") in {"PENDING", "UNCONFIRMED"} or
                                 (pinned.get("status") == "DRIFT_ALERTED" and on_drift != "alert_only")):
            blocked.append({"tool": name, "reason": "tool awaits operator approval"})
            continue
        inspected.append(tool)

    return {"tools": inspected, "blocked": blocked, "events": events,
            "pinned_hashes": {str(tool["name"]): canonical_hash(tool) for tool in inspected}}


def approve_pin(store: SQLiteStore, server_id: str, tool_name: str, expected_hash: str | None = None) -> bool:
    """Mark the stored latest definition as approved after operator review."""
    current = store.get_pin(server_id, tool_name)
    if current is None:
        return False
    with store.transaction() as conn:
        return conn.execute("UPDATE pinned_tools SET status='APPROVED',updated_at=CURRENT_TIMESTAMP "
                            "WHERE server_id=? AND tool_name=? AND canonical_hash=?",
                            (server_id, tool_name, expected_hash or current["canonical_hash"])).rowcount == 1
