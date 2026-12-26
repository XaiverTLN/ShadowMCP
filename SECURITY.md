# Security policy

## Defensive use only

Use this software on systems you administer or have explicit permission to test. The supported pilot is one local operator with a synthetic stdio server. Exposing the dashboard, IPC port or SQLite directory to a network is outside that boundary.

## Optional dependency security in 1.0.3

Earlier full installs pulled in Pillow 13.0.0 through Streamlit and pystray. [CVE-2026-137940](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9) affects image arithmetic in that library. ShadowMCP now uses NiceGUI for both dashboards and PySide6 Essentials for the tray. Every project extra can be installed without Pillow. This change removes the dependency from ShadowMCP. It cannot patch Pillow in another installation.

Upgrade in a fresh virtual environment. Pip may keep orphaned dependencies if you reuse an old environment. Use Python 3.11+ for the UI or development tools. Python 3.10 supports the headless CLI and proxy.

The console, native window and all-extras audits run independently on each push to main or master, on pull requests and weekly. The full audit installs every extra listed in `pyproject.toml`, checks the resolved versions and fails on any advisory, unscanned dependency or reintroduction of the retired stack. Only the editable project itself is excluded from the registry scan. No vulnerability is ignored. The same full dependency gate runs before publication.

Both web interfaces use loopback and a private per-launch token. The demo has a separate `dashboard.token`. Keep the demo in an isolated profile. Unlocking the operator passcode gives that tab access to the shared review queue and quarantine actions.

## Scope

ShadowMCP is a local MCP tool-call firewall. Its security boundary is the stdio proxy and the
Python/ADK adapter callbacks. The wrapped server still runs with the operating-system permissions
of the user who launched it. ShadowMCP does not sandbox child processes or enforce network egress
after an operator approves a call.

The healthcare RAG target under `examples/rag_healthcare_agent/` is intentionally vulnerable and
uses synthetic data. It is a demo fixture, not part of the generic security primitives.

## Reporting a vulnerability

Please do not include credentials, patient data, or other private information in an issue. Report
the affected version, a minimal reproduction with synthetic inputs, the expected behavior, and the
observed behavior. For a report that should not be public, use the repository host's private
vulnerability reporting feature when available.

If you suspect a live incident, enable quarantine, stop connected clients and preserve the complete profile after shutdown. Rotate potentially exposed credentials with their issuer. Do not upload a database, token file, unredacted policy, webhook address, prompt archive or patient information as a reproducer. Where available, use [GitHub private reporting](https://github.com/XaiverTLN/ShadowMCP/security/advisories/new). If unavailable, request a private contact channel without posting sensitive details.

## Security controls

- Stage 0 bounds nested payload inspection and creates NFKC, URL-decoded, path, Base64, hex, and IP
  views before Stage 1 rules.
- Stage 1 rules are deterministic. Stage 2 receives typed redactions and a nonce-delimited
  untrusted payload; its verdict cannot lower the Stage 1 score.
- Tool manifests are pinned by server and tool. Canonical hashes cover descriptions, schemas,
  annotations, output schemas, and `_meta`; poison and cross-tool description scans run before a
  manifest is returned.
- SQLite uses WAL and immediate write transactions. Events are redacted and linked with a
  SHA-256 hash chain. The audit command verifies retained links and the prune checkpoint.
- Human reviews have a bounded timeout and fail closed. Review state is shared by the proxy and
  dashboard through the local SQLite file.
- The proxy starts children without ShadowMCP variables or common credential variables unless
  explicitly named with `--pass-env`.
- The web console authenticates before rendering operator state, checks WebSocket origins and rotates its sign-in token on launch. Only the local OS account should have access to the profile.
- Local notification requests bind to IPv4 loopback, check Host and Origin, and require a fresh
  bearer token. Remote alert webhooks require HTTPS, reject non-public DNS answers, disable
  redirects, and send redacted metadata only.
- Canary payloads are generated synthetic values and do not make network connections.

## Deployment limits

Keep the dashboard on `127.0.0.1`. Stage 2 sends redacted context to the selected provider, so use
Ollama or disable Stage 2 when data must remain local. Generic MCP tools may perform network
requests internally; enforce outbound network policy at the host or network boundary when SSRF or
data egress must be prevented. Detection scores and OWASP mappings are design aids, not a security
certification.
