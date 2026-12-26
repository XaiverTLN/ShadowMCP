# ShadowMCP architecture

The local pilot uses the installed `shadowmcp.proxy` module as a stdio child of the MCP client. It starts the operator-selected server with a separate argument vector and a filtered environment. stdout carries JSON-RPC only. The console, CLI and proxy coordinate through one private SQLite database.

```text
MCP client → stdio proxy → inspect tools/list and tools/call → approved server
                 │                            ↑
                 ├─ pending review → SQLite ← operator console
                 ├─ retained events → CLI / console / export
                 └─ optional redacted judge or alert delivery
```

## Enforcement path

1. `proxy.py` reads bounded frames and fetches the tool list, following pagination with limits on pages, tools and bytes. `pinning.py` checks canonical definitions individually and scans combined descriptions. Default server identity is a hash of the launch arguments. The server executable is outside this integrity check.
2. `normalizer.py` builds bounded representations of untrusted strings. `rules.py` applies deterministic checks. `engine.py` enforces quarantine, call rate, inspection limits and risk thresholds. It records a 17-field event. Very large or malformed frames may be rejected before an event exists.
3. `judge.py` optionally checks a redacted call against intent. The deterministic score is a floor. Cache entries depend on policy, intent, name, arguments and session taint. Network requests use `network.py`. No remote provider is enabled by default.
4. Under enforcement, eligible calls proceed. Ambiguous calls wait on a database review until decision or deadline. The proxy rechecks the definition and policy after approval. An expired, changed or quarantined request fails closed. High-risk calls normally receive synthetic content from `canary.py`. Audit mode deliberately skips risk-based enforcement.
5. Tool output is checked before delivery and may taint the session. Unknown protocol methods and independent server activity fall outside the tool-call filter. The proxy cannot undo a server action.
6. `nicegui_dashboard.py` consumes new SQLite rows by sequence. `console_auth.py` gates HTTP and WebSocket access. `notifier.py` provides a local wake-up channel and optional metadata alerts. A lost notification does not approve a request. The proxy continues enforcing while the console is closed.

## State and credentials

The default profile is `~/.shadowmcp`. Set `SHADOWMCP_STATE_DIR` to a dedicated directory. Legacy `SHADOWMCP_HOME` is a fallback. Explicit `SHADOWMCP_DB` and `SHADOWMCP_POLICY` override individual paths. Keep the console, client and CLI on the same profile. Use a local filesystem and restrict it to the operator.

SQLite stores `events`, `pending_reviews`, `verdict_cache`, `pinned_tools`, `runtime_flags`, `audit_checkpoints` and `schema_version`. Writes use immediate transactions with WAL. The retained event chain links the prior digest, event ID, time and serialized payload. Verification checks sequence continuity against the prune checkpoint and high-water mark, plus selected indexed fields. Other tables and every metadata column are not covered. A separate review-decision event records whether forwarding was authorized. It cannot establish successful execution by the server.

The YAML file stores policy and exact-call fingerprints. API keys come from the environment or OS keyring. Checkout `.env` loading requires an explicit `SHADOWMCP_LOAD_DOTENV=1` for legacy demos. Webhook URLs can contain secrets. The web session and IPC bearer use different random tokens. Neither should be shared with the child.

## Compatibility surfaces

`shadow_mcp` re-exports the original facade and adapters. The NiceGUI simulator has its own simulation controls, legacy LLM router and operator passcode. The intentionally vulnerable healthcare example is under `examples/rag_healthcare_agent/`. The packaged `rehearsal` command instead uses a fixed inert MCP fixture and a temporary default policy. Use the [setup guide](SETUP_GUIDE.md) to exercise the stdio boundary. See [limitations](../THREAT_MODEL.md) before connecting other servers.
