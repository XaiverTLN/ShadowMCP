"""Safe declarative policy loading, validation, and atomic persistence."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Literal

import regex
import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Thresholds(StrictModel):
    review: float = Field(default=0.41, ge=0, le=1)
    honeypot: float = Field(default=0.76, ge=0, le=1)


class Stage2Config(StrictModel):
    provider: str = "none"
    secondary_provider: str = ""
    secondary_model: str = ""
    model: str = "llama3.1:8b"
    base_url: str = "http://localhost:11434/v1"
    timeout_seconds: float = Field(default=6.0, gt=0, le=60)
    short_circuit_below: float = Field(default=0.15, ge=0, le=1)
    cache_ttl_seconds: int = Field(default=300, ge=0, le=86400)


class PinningConfig(StrictModel):
    enabled: bool = True
    on_drift: Literal["block", "review", "alert_only"] = "review"
    strict_first_seen: bool = True


class CustomDenyPattern(StrictModel):
    name: str = Field(min_length=1, max_length=128)
    regex: str = Field(min_length=1, max_length=256)
    risk_score: float = Field(default=0.85, ge=0, le=1)


class AlertConfig(StrictModel):
    local_ui_notify_url: str = "http://127.0.0.1:8502/internal/notify"
    webhook_url: str = ""


class ShadowMCPPolicy(StrictModel):
    version: Literal[1] = 1
    mode: Literal["enforce", "audit"] = "enforce"
    canary_mode: Literal["stealth", "demo"] = "stealth"
    review_timeout_seconds: float = Field(default=45.0, ge=1, le=600)
    max_events: int = Field(default=50_000, ge=100, le=10_000_000)
    max_calls_per_minute: int = Field(default=60, ge=1, le=100_000)
    max_pending_reviews_per_session: int = Field(default=5, ge=1, le=1000)
    thresholds: Thresholds = Field(default_factory=Thresholds)
    stage2: Stage2Config = Field(default_factory=Stage2Config)
    pinning: PinningConfig = Field(default_factory=PinningConfig)
    approved_calls: list[str] = Field(default_factory=list, max_length=1000)
    allowlisted_tools: list[str] = Field(default_factory=list)
    allowlisted_domains: list[str] = Field(default_factory=list)
    custom_deny_patterns: list[CustomDenyPattern] = Field(default_factory=list)
    alerts: AlertConfig = Field(default_factory=AlertConfig)


def _reject_unsafe_regex(pattern: str) -> None:
    if len(pattern) > 256:
        raise ValueError("custom regex exceeds 256 characters")
    # Nested repetition and quantified groups with alternation are common ReDoS
    # shapes. This intentionally excludes some expressive patterns to keep rule
    # evaluation bounded with Python's backtracking regex engine.
    if re.search(r"\([^)]*(?:\+|\*|\{\d*,?\d*\})[^)]*\)(?:\+|\*|\{)", pattern):
        raise ValueError("custom regex contains a nested quantifier")
    if re.search(r"\((?:[^()]|\\.)*\|(?:[^()]|\\.)*\)(?:\+|\*|\{)", pattern):
        raise ValueError("quantified regex alternations are not allowed")
    if re.search(r"(?:\.\*|\.\+){2,}", pattern):
        raise ValueError("repeated wildcard quantifiers are not allowed")
    if len(re.findall(r"(?<!\\)(?:[+*]|\{\d+,\})", pattern)) > 1:
        raise ValueError("custom regex may contain at most one unbounded quantifier")
    if len(re.findall(r"(?<!\\)[*+?]|\{\d+(?:,\d*)?\}", pattern)) > 8:
        raise ValueError("custom regex contains too many quantifiers")
    for lower, upper in re.findall(r"\{(\d+)(?:,(\d*))?\}", pattern):
        if int(lower) > 256 or (upper and int(upper) > 256):
            raise ValueError("custom regex repeat bounds cannot exceed 256")
    if re.search(r"\\[1-9]|\(\?(?:[=!]|<[=!])", pattern):
        raise ValueError("custom regex backreferences and lookarounds are not allowed")
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError("custom regex is invalid") from exc
    started = time.perf_counter()
    try:
        regex.compile(pattern).search("a" * 256 + "!", timeout=.005)
    except (TimeoutError, regex.error) as exc:
        raise ValueError("custom regex exceeds safe activation limits") from exc
    if time.perf_counter() - started >= 0.005:
        raise ValueError("custom regex exceeds the 5 ms activation budget")


def validate_policy(raw: dict[str, Any] | None) -> ShadowMCPPolicy:
    policy = ShadowMCPPolicy.model_validate(raw or {})
    if policy.thresholds.review >= policy.thresholds.honeypot:
        raise ValueError("review threshold must be lower than honeypot threshold")
    if len(policy.custom_deny_patterns) > 32:
        raise ValueError("At most 32 custom patterns are allowed")
    if policy.stage2.secondary_provider.casefold() not in {"", "none", "openai", "groq", "gemini", "ollama", "openrouter", "anthropic"}:
        raise ValueError("Unsupported secondary provider")
    for pattern in policy.custom_deny_patterns:
        _reject_unsafe_regex(pattern.regex)
    if not re.fullmatch(r"http://(?:127\.0\.0\.1|localhost):[0-9]{1,5}/internal/notify", policy.alerts.local_ui_notify_url):
        raise ValueError("Notification endpoint must be local")
    if policy.alerts.webhook_url and not policy.alerts.webhook_url.lower().startswith("https://"):
        raise ValueError("remote alert webhook URLs must use HTTPS")
    if policy.stage2.provider.casefold() not in {"none", "openai", "groq", "gemini", "ollama", "openrouter", "azure", "anthropic", "custom"}:
        raise ValueError("unsupported Stage 2 provider")
    return policy


def default_policy() -> ShadowMCPPolicy:
    return ShadowMCPPolicy()


def policy_dict(policy: ShadowMCPPolicy) -> dict[str, Any]:
    return policy.model_dump(mode="json")


def policy_hash(policy: ShadowMCPPolicy | dict[str, Any]) -> str:
    values = policy_dict(policy) if isinstance(policy, ShadowMCPPolicy) else policy
    canonical = json.dumps(values, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_policy(path: str | os.PathLike[str] | None = None) -> ShadowMCPPolicy:
    """Load YAML with safe_load and reject symlinks or oversized files."""
    if path is None:
        return default_policy()
    target = Path(path).expanduser()
    if target.is_symlink():
        raise OSError(f"Refusing symlinked policy file: {target}")
    if not target.exists():
        return default_policy()
    if target.stat().st_size > 1_048_576:
        raise ValueError("policy file exceeds 1 MiB")
    try:
        raw = yaml.safe_load(target.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError("Invalid policy YAML") from exc
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("policy root must be a YAML mapping")
    try:
        return validate_policy(raw)
    except ValidationError as exc:
        raise ValueError("Invalid ShadowMCP policy fields") from exc


def write_policy(path: str | os.PathLike[str], policy: ShadowMCPPolicy | dict[str, Any]) -> None:
    """Atomically persist validated policy without following a target symlink."""
    target = Path(path).expanduser()
    if target.is_symlink():
        raise OSError(f"Refusing symlinked policy file: {target}")
    checked = validate_policy(policy_dict(policy) if isinstance(policy, ShadowMCPPolicy) else policy)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if target.parent.is_symlink():
        raise OSError(f"Refusing symlinked policy directory: {target.parent}")
    fd, temporary_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    temporary = Path(temporary_name)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            yaml.safe_dump(policy_dict(checked), handle, sort_keys=False, allow_unicode=True)
            handle.flush()
            os.fsync(handle.fileno())
        if target.is_symlink():
            raise OSError(f"Refusing symlinked policy file: {target}")
        os.replace(temporary, target)
        if os.name == "posix":
            os.chmod(target, 0o600)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


class PolicyManager:
    """Small mtime-based policy hot reloader for long-running proxies."""

    def __init__(self, path: str | os.PathLike[str] | None = None):
        self.path = Path(path).expanduser() if path else None
        self._mtime_ns: int | None = None
        self._policy = default_policy()
        self.reload(force=True)

    @property
    def policy(self) -> ShadowMCPPolicy:
        self.reload()
        return self._policy

    def reload(self, *, force: bool = False) -> bool:
        if self.path is None:
            return False
        if self.path.is_symlink():
            raise OSError(f"Refusing symlinked policy file: {self.path}")
        try:
            current = self.path.stat().st_mtime_ns
        except FileNotFoundError:
            if self._mtime_ns is not None:
                raise ValueError("Active policy was removed")
            current = None
        if not force and current == self._mtime_ns:
            return False
        self._policy = load_policy(self.path)
        self._mtime_ns = current
        return True
