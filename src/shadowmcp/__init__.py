"""Installable public API for ShadowMCP.

The original facade remains in ``shadow_mcp.py`` for compatibility. New code should import from
``shadowmcp``; the wrapper preserves the six documented facade names and optional adapters.
"""

from .core import (
    adk_shadow_mcp_after_tool_callback,
    adk_shadow_mcp_before_tool_callback,
    evaluate_and_route_tool_call,
    export_protected_mcp_config,
    format_plain_english_receipt,
    get_dashboard_state,
    handle_mcp_jsonrpc_request,
    resolve_human_review,
    run_custom_redteam_prompt,
    run_preset_scenario,
    shadow_mcp_guard,
    verify_mcp_tool_manifest,
)
from .engine import FirewallEngine
from .normalizer import NormalizedPayload, normalize_payload
from .policy import ShadowMCPPolicy, load_policy, validate_policy
from .storage import SQLiteStore

__version__ = "1.0.2"

__all__ = [
    "FirewallEngine",
    "NormalizedPayload",
    "SQLiteStore",
    "ShadowMCPPolicy",
    "__version__",
    "adk_shadow_mcp_after_tool_callback",
    "adk_shadow_mcp_before_tool_callback",
    "evaluate_and_route_tool_call",
    "export_protected_mcp_config",
    "format_plain_english_receipt",
    "get_dashboard_state",
    "handle_mcp_jsonrpc_request",
    "load_policy",
    "normalize_payload",
    "resolve_human_review",
    "run_custom_redteam_prompt",
    "run_preset_scenario",
    "shadow_mcp_guard",
    "validate_policy",
    "verify_mcp_tool_manifest",
]
