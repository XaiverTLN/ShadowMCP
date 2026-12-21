# ShadowMCP v1.0 Upgrade Record

This file records work on the original ShadowMCP checkout against the supplied PDF. The existing
program was upgraded in place. The synthetic healthcare target remains under
`examples/rag_healthcare_agent/`; no replacement application was created.

## Existing components and current roles

| Path | Current v1.0 role |
|---|---|
| `src/shadowmcp/core.py` | Compatibility facade, canonical 17-field events, dashboard/demo APIs, taint and persisted state integration. |
| `src/shadowmcp/proxy.py` | stdio MCP firewall, paginated manifest inspection, review wait, child environment scrub, output taint scan. |
| `src/shadowmcp/engine.py` | Stage 0 to Stage 2 routing engine, rate limits, canary routing, raise-only judge floor. |
| `src/shadowmcp/normalizer.py`, `rules.py` | Bounded NFKC/URL/path/Base64/hex/IP views and deterministic security checks. |
| `src/shadowmcp/policy.py`, `storage.py` | Validated YAML, guarded regexes, SQLite WAL state, review queue, cache, pins, hash chain. |
| `src/shadowmcp/pinning.py`, `judge.py` | Canonical manifest pins and drift checks; universal OpenAI-compatible Stage 2 provider adapter. |
| `src/shadowmcp/notifier.py`, `keyring_store.py`, `canary.py` | Authenticated loopback control, environment/keyring credentials, inert synthetic decoys. |
| `src/shadowmcp/cli.py`, `dashboard.py`, `nicegui_dashboard.py`, `app.py` | CLI, existing Streamlit SOC demo, and NiceGUI live operator console. |
| `src/shadowmcp/adapters/`, `shadow_mcp.py` | Existing Python/ADK integrations and backwards-compatible import shim. |
| `examples/rag_healthcare_agent/` | Separate synthetic vulnerable demo target. |

## Completed work

- [x] Inspected the original project and mapped the PDF requirements to its existing components.
- [x] Recorded security and product invariants in `AGENTS.md`.
- [x] Moved the existing package to `src/shadowmcp` and updated package metadata and optional UI dependencies.
- [x] Preserved the original facade and 17-field event contract.
- [x] Added Stage 0 normalization and Stage 1 deterministic tool and output rules.
- [x] Added SQLite WAL persistence, review queue, runtime flags, verdict cache, pins and audit hash chain.
- [x] Added safe policy loading, validation, hot reload and atomic policy writes.
- [x] Added canonical manifest hashes, poisoning/drift checks and pagination in the stdio proxy.
- [x] Added provider judging, keyring lookup, inert canaries and authenticated loopback notifications.
- [x] Connected dashboard review decisions to the shared proxy review queue; approval is explicit and timeout blocks.
- [x] Added the NiceGUI operator console with live events, pending review actions, canary metadata, and persistent quarantine control.
- [x] Added CLI entry points for proxy, dashboard, policy, audit, pin approval, quarantine and self-check.
- [x] Added a synthetic Stage 0/Stage 1 latency benchmark and scheduled dependency audit/package build CI.
- [x] Updated README, setup guide, security and architecture documentation.

## Release validation

- [x] Review the implementation areas against the PDF checklist and preserve the existing ShadowMCP facade.
- [x] Run the complete suite: 76 passed.
- [x] Run Ruff, mypy, Bandit, `pip check`, and `pip-audit`; no source findings or vulnerable installed dependencies.
- [x] Build the 1.0.0 wheel and sdist, install the wheel into an isolated target, and run its self-test.
- [x] Start the wheel-installed NiceGUI console and verify an HTTP 200 response and console title.
- [x] Exercise the Stage 1 cold-path latency bound, including startup of the persistent SQLite reader.
- [ ] Validate third-party MCP-client configuration in a separate installation; no external MCP server/client was available in this environment.
- [ ] Publish the first PyPI release after the repository owner configures PyPI Trusted Publishing for this GitHub workflow. Until then, the documented Git URL install is available after the repository push.

The current product is a local MCP firewall and operator console. Centralized SSO, multi-tenant hosting,
and remote fleet management remain outside the documented v1.0 threat model.

## Useful continuation commands

```powershell
cd C:\Users\nealx\.vscode\ML+CYBS\ShadowMCP
git status --short
python -m pip install "shadowmcp[ui] @ git+https://github.com/XaiverTLN/ShadowMCP.git"
```
