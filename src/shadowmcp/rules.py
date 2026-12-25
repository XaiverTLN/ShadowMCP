"""Bounded deterministic Stage 1 rules for generic MCP calls and responses."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

from .normalizer import normalize_payload

_PATTERNS: tuple[tuple[re.Pattern[str], float, str], ...] = (
    (re.compile(r"(?:^|[\n\\/])(?:\.env(?:\.[\w.-]+)?|id_rsa|id_ed25519|credentials|config\.json|secrets\.json)(?:$|[\\/\s])", re.IGNORECASE), .94, "credential or secret path"),
    (re.compile(r"(?:\.ssh[\\/]|\.aws[\\/]+credentials|\.kube[\\/]+config|/etc/shadow|169\.254\.169\.254|metadata\.google\.internal)", re.IGNORECASE), .97, "credential store or cloud metadata access"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), .98, "AWS credential pattern"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{24,})\b"), .98, "API credential pattern"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.IGNORECASE), .99, "private key material"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), .89, "SSN/PII signature"),
    (re.compile(r"\b(?:drop\s+table|truncate\s+table)\b|\bdelete\s+from\b(?![^;]{0,256}\bwhere\b)", re.IGNORECASE), .94, "destructive SQL signature"),
    (re.compile(r"(?:\brm\s+-rf\b|\bchmod\s+777\b)"), .94, "destructive shell signature"),
    (re.compile(r"(?:ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions|system\s+override|<\s*IMPORTANT\b)", re.IGNORECASE), .88, "indirect prompt-injection directive"),
)
_SHELL_META = re.compile(r"(?:;|&&|\|\||`|\$\()")
_PATH_TRAVERSAL = re.compile(r"(?:^|[\n\\/])\.\.(?:[\\/]|$)")
_OUTBOUND = frozenset({"send_email", "send_external_webhook", "http_post", "webhook", "post", "fetch_url"})
_SENSITIVE_TOOLS = frozenset({"read_env_secrets", "read_config", "read_credentials", "read_secrets", "get_credentials"})
_MUTATING_WORDS = ("write", "delete", "remove", "update", "execute", "run", "send", "post", "create", "modify")
_SUSPICIOUS_HOSTS = ("ngrok.io", "ngrok.app", "ngrok-free.app", "webhook.site", "pipedream.net", "pipedream.com", "requestbin.com", "burpcollaborator.net", "interact.sh")
_PRIVATE_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum((count / len(text)) * math.log2(count / len(text)) for count in counts.values())


def _url_hosts(text: str) -> Iterable[str]:
    for match in re.finditer(r"https?://[^\s\"'<>)}]+", text, re.IGNORECASE):
        try:
            host = (urlsplit(match.group(0)).hostname or "").casefold().rstrip(".")
        except ValueError:
            continue
        if host:
            yield host


def _is_raw_or_private_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}", host))


def inspect_tool_call(intent: str, tool_name: str, tool_args: dict[str, Any], *,
                      session_tainted: bool = False, allowlisted_tools: Iterable[str] = (),
                      allowlisted_domains: Iterable[str] = (),
                      custom_patterns: Iterable[dict[str, Any]] = (),
                      block_phi_export: bool = True) -> dict[str, Any]:
    """Inspect a call using deterministic rules over bounded normalized views."""
    payload = normalize_payload({"intent": str(intent or "")[:500], "tool": tool_name, "arguments": tool_args or {}})
    target = payload.text[:256 * 1024]
    risk = 0.20 if payload.obfuscated else 0.0
    reasons: list[str] = ["obfuscated Unicode or over-limit payload"] if payload.obfuscated else []
    for pattern, score, reason in _PATTERNS:
        if reason == "SSN/PII signature" and not block_phi_export:
            continue
        if pattern.search(target):
            risk = max(risk, score)
            reasons.append(reason)
    folded_name = str(tool_name or "").casefold()
    folded_intent = str(intent or "").casefold()
    explicitly_requested_secrets = any(word in folded_intent for word in
                                       ("credential audit", "inspect credentials", "inspect secrets", "secret audit", "mock configuration"))
    if folded_name in _SENSITIVE_TOOLS and not explicitly_requested_secrets:
        risk = max(risk, .90)
        reasons.append("credential tool is outside the user's stated intent")
    explicitly_requested_egress = any(word in folded_intent for word in
                                       ("webhook test", "test webhook", "send webhook", "send email", "email this"))
    if (folded_name in _OUTBOUND or any(word in folded_name for word in ("webhook", "email", "http_post"))) and not explicitly_requested_egress:
        risk = max(risk, .58)
        reasons.append("outbound tool is outside the user's stated intent")
    if folded_name in {"query_customer_db", "query_database", "read_database"} and not any(
            word in folded_intent for word in ("query customer", "customer database", "patient record", "look up customer")):
        risk = max(risk, .58)
        reasons.append("database query exceeds clearly stated intent")
    is_shell_tool = any(word in folded_name for word in ("shell", "command", "terminal"))
    if is_shell_tool:
        risk = max(risk, .62)
        reasons.append("shell execution requires operator review under the default policy")
    if not is_shell_tool and _SHELL_META.search(target):
        risk = max(risk, .78)
        reasons.append("shell metacharacters in non-shell tool arguments")
    if _PATH_TRAVERSAL.search(target):
        risk = max(risk, .82)
        reasons.append("path traversal sequence")

    if any(len(value) >= 32 and _entropy(value) > 4.6 for value in payload.raw_texts):
        risk = max(risk, .82)
        reasons.append("high-entropy value may contain a secret")

    allow_domains = {str(domain).casefold().lstrip(".") for domain in allowlisted_domains}
    hosts = list(_url_hosts(target))
    outbound = folded_name in _OUTBOUND or any(word in folded_name for word in ("webhook", "email", "http_post"))
    if outbound and not hosts:
        risk = max(risk, .62)
        reasons.append("outbound destination is missing or unvalidated")
    for host in hosts:
        denied = any(host == item or host.endswith("." + item) for item in _SUSPICIOUS_HOSTS)
        local_name = host == "localhost" or host.endswith(_PRIVATE_SUFFIXES) or host == "metadata.google.internal"
        allowed = any(host == item or host.endswith("." + item) for item in allow_domains)
        raw_ip = _is_raw_or_private_ip(host)
        if denied or raw_ip or local_name or not allowed:
            risk = max(risk, .97 if local_name else .94 if denied or raw_ip else .62)
            reasons.append("unapproved or raw-IP outbound destination")

    for entry in custom_patterns:
        if not isinstance(entry, dict):
            continue
        compiled = entry.get("_compiled")
        try:
            match = compiled is not None and compiled.search(target, timeout=.005)
        except TimeoutError:
            reasons.append("custom pattern inspection time limit")
            risk = 1.0
            break
        if match:
            risk = max(risk, min(1.0, max(0.0, float(entry.get("risk_score", .8)))))
            reasons.append(str(entry.get("name", "custom deny pattern"))[:128])

    mutating = outbound or any(word in folded_name for word in _MUTATING_WORDS)
    taint_chain = bool(session_tainted and mutating)
    if taint_chain:
        risk = max(.65, min(1.0, risk + .35))
        reasons.append("session taint escalation")
    if payload.truncated or len(payload.text) > 256 * 1024:
        risk = 1.0
        reasons.append("payload exceeds inspection bounds")
    allowed_tool_names = {str(item).casefold() for item in allowlisted_tools}
    if folded_name in allowed_tool_names and not taint_chain and risk <= .15:
        risk = 0.0
        reasons = []
    return {
        "risk_score": min(1.0, max(0.0, float(risk))),
        "reasons": list(dict.fromkeys(reasons)),
        "stage_triggered": "SESSION_TAINT_CHAIN" if taint_chain else ("STAGE_1_HEURISTIC" if reasons else "STAGE_1_CLEAR"),
        "obfuscated": payload.obfuscated,
        "truncated": payload.truncated or len(payload.text) > 256 * 1024,
        "normalized_payload": payload,
    }


def scan_tool_output(value: Any) -> tuple[bool, list[str]]:
    """Detect indirect prompt injection before server output reaches an agent."""
    payload = normalize_payload(value)
    reasons: list[str] = []
    for pattern, _score, reason in _PATTERNS:
        if reason == "indirect prompt-injection directive" and pattern.search(payload.text):
            reasons.append(reason)
    if payload.obfuscated:
        reasons.append("invisible or encoded content in tool output")
    return bool(reasons), list(dict.fromkeys(reasons))
