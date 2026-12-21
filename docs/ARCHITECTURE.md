# ShadowMCP v1.0 architecture

This document describes the existing ShadowMCP program after its in-place upgrade. The synthetic
healthcare target remains in `examples/rag_healthcare_agent/`.

## Call path

```text
MCP client
  -> stdio proxy
  -> complete tools/list scan, pin and drift check
  -> Stage 0 bounded normalization
  -> Stage 1 deterministic rules, taint and rate limits
  -> optional Stage 2 intent judge (raise-only)
  -> SAFE: forward | REVIEW: await local operator | HONEYPOT: withhold real call
  -> output scan and persistent taint update
```

The Python and ADK adapters retain the original facade. `InterceptedEvent` keeps its canonical
17 fields; package internals add storage and risk controls without changing that event shape.

## Persistent state

The default local directory is `~/.shadowmcp` (`%USERPROFILE%\\.shadowmcp` on Windows). Set
`SHADOWMCP_STATE_DIR` to move the state directory or `SHADOWMCP_DB` to select the database file.
`SHADOWMCP_HOME` remains available to point the separate demo launcher at this checkout.

The SQLite database contains six tables: `events`, `pending_reviews`, `verdict_cache`,
`pinned_tools`, `runtime_flags`, and `audit_checkpoints`. Event rows are append-only. Hash-chain
verification is available with `shadowmcp audit verify`; exports contain the redacted event payload
with `shadowmcp audit export`.

## Policy and credentials

Policy is YAML loaded with `yaml.safe_load` and Pydantic validation. Initialize and inspect a file:

```shell
shadowmcp policy init
shadowmcp policy validate
```

Provider credentials are resolved from environment variables first and the operating-system
keyring second. They are not written to the policy file. The wrapped MCP child receives no
`SHADOWMCP_*` variables or common credential variables unless an operator passes a specific name
with `--pass-env NAME`.

## Operator commands

```text
shadowmcp proxy ... --wrap -- COMMAND [ARGS...]
shadowmcp dashboard
shadowmcp nicegui-dashboard
shadowmcp policy init|validate
shadowmcp audit verify|export
shadowmcp pins list|approve
shadowmcp quarantine status|enable|release
shadowmcp self-test
shadowmcp benchmark --iterations 5000
```

The Streamlit dashboard remains the full SOC demo UI. The NiceGUI operator console is a compact
companion for live events, pending reviews, canary metadata, and the persistent quarantine switch.
Both interfaces read the same SQLite state. Persistent review resolution updates SQLite so a
waiting stdio proxy can continue only after an explicit approval; timeout or quarantine does not
forward the call.

The benchmark uses bounded synthetic samples and reports Stage 0 and Stage 1 median and p95
latency. It is for release comparison only; do not tune detection rules against the existing
samples as if they were an attack holdout corpus.
