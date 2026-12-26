# ShadowMCP threat model

## Protected assets

- Credentials, personal data, and local files visible to the wrapped MCP server.
- Integrity of the server's tool manifest and tool-call arguments.
- Agent instructions and retrieved context across a session.
- Operator approval state and the audit history.

## Trust boundaries

1. The MCP client and its intent metadata are untrusted input.
2. The wrapped MCP server, its tool descriptions, arguments, and results are untrusted.
3. The local firewall process and private SQLite directory are trusted components.
4. A configured Stage 2 provider is an external recipient of redacted intent and arguments.
5. The operator UI and IPC endpoint are local-only surfaces; remote access is outside the supported boundary.

## Controls

- Stage 0 normalizes bounded JSON strings before deterministic checks. Depth, item, string, and decoding limits prevent unbounded inspection.
- Stage 1 checks secret paths and patterns, PII, destructive SQL and shell actions, path traversal, prompt injection, suspicious outbound destinations, and session taint.
- Stage 2 is optional and raise-only. It receives redacted, nonce-delimited untrusted data. Provider failures cannot reduce Stage 1 risk.
- Tool definitions are canonically pinned. Poisoned descriptions are withheld, and manifest drift is recorded and blocked or reviewed according to policy.
- Reviews expire after 45 seconds by default and fail closed. Approval scopes are once, an exact request for the proxy session, or a persisted fingerprint of that request. Definition, policy, intent or parameter changes invalidate reuse. Taint disables reuse. The default proxy ignores client-supplied intent.
- Tool results are scanned for prompt injection and can taint later mutating calls.
- The stdio proxy forwards protocol traffic on stdout only. Child processes receive a scrubbed environment unless a variable is explicitly passed.
- State uses SQLite WAL, immediate write transactions, private file permissions where supported, bounded retention, and a chained event log.
- Local IPC checks loopback binding, Host, Origin, and a per-process bearer token. Webhooks require HTTPS and public DNS answers, reject redirects, and carry redacted metadata.
- Canary output is synthetic and makes no network connections.

## Assumptions and limits

- ShadowMCP runs with the operating-system rights of its user. It is not a process sandbox and cannot undo a call after a human approves it.
- A wrapped MCP server can make its own network requests. Host-level egress controls remain necessary for hard network isolation.
- The proxy's stdio transport is the enforcement boundary. An agent that can bypass the proxy can bypass these controls.
- Local database access by the same operating-system account is trusted. Hash chaining detects edits but does not protect against an attacker who can rewrite the database and recompute the full chain.
- Cloud Stage 2 analysis may expose redacted context to that provider. Use a local provider or disable Stage 2 where policy forbids external processing.
- Remote provider and webhook calls validate DNS results and connect to a checked public address with the original TLS hostname. Restrict network egress separately for the wrapped server.
- Rules and scores are defense-in-depth signals, not a certification or guarantee that all malicious calls will be detected.

## Operator risks

- Audit mode permits risky operations. Keep enforcement enabled and inspect every new definition. Pinning cannot detect server behavior changes behind an unchanged description.
- The browser and local computer are trusted. Other applications running as the same user can read profile files. Use a dedicated account and avoid untrusted local services, shared or synced folders and remote browser forwarding.
- The review screen shows a bounded, redacted preview. Deny requests when missing context could affect the decision. Redaction cannot identify every business secret.
- Synthetic success responses can influence downstream agent behavior. Check the audit log before trusting an apparent result. A global stop prevents new forwards through this profile and cannot cancel work already dispatched.
- Only the stdio proxy enforces the full path. Legacy adapters and the NiceGUI simulator have separate settings. Keep the demo isolated from pilot state and follow [the dependency guidance](SECURITY.md).

## Out of scope

- Preventing compromise of the host, Python interpreter, MCP client, or operator account.
- Sandboxing tools after approval.
- Enforcing organization identity, SSO, centralized policy distribution, or multi-tenant authorization.
