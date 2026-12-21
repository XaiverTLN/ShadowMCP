# ShadowMCP Engineering Contract

Maintain the existing ShadowMCP application in this repository. The vulnerable
healthcare target stays under `examples/` and is never imported by the generic
security primitives at module import time.

## Security invariants

- Keep stdio MCP JSON-RPC output on stdout only. Diagnostics go to stderr.
- Stage 2 may raise, never lower, the deterministic Stage 1 risk score.
- Client-facing blocked results must not disclose internal policy, risk, or
  canary metadata.
- Review decisions fail closed after a bounded timeout.
- SQLite uses WAL, a busy timeout, autocommit connections, and
  `BEGIN IMMEDIATE` for writes.
- Never persist API keys or IPC tokens in policy files, event records, or logs.
- Wrapped child processes receive no ShadowMCP credentials unless an operator
  explicitly passes a named variable.
- Local control listeners bind to loopback, validate Host and Origin, and
  authenticate state-changing requests with a per-run token.
- Normalize bounded, untrusted payloads before deterministic rules or cloud
  judging. Redact secrets and PII before external calls.
- Do not follow webhook redirects or send raw arguments to external alert
  services. Canaries remain inert synthetic values and never phone home.
- Preserve the 17-field `InterceptedEvent` contract and existing security
  behavior when extending the facade.

## Product boundaries

- Keep the core install small; dashboard, desktop, ADK, and development tools
  belong in optional dependency groups.
- Use `yaml.safe_load`; reject unsafe regular expressions and symlinked state
  files.
- Never tune rules against a locked benchmark holdout corpus.
- Keep the healthcare RAG example synthetic and bound to localhost.
