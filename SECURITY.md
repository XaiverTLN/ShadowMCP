# Security policy

## Defensive use only

Use this software on systems you administer or have explicit permission to test. The supported pilot is one local operator with a synthetic stdio server. Exposing the dashboard, IPC port or SQLite directory to a network is outside that boundary.

## Dependency advisory for 1.0.2

The full optional dependency audit reported Pillow 13.0.0 under [GHSA-rr9w-vmjp-9cg9](https://osv.dev/vulnerability/GHSA-rr9w-vmjp-9cg9), with no fixed build available from PyPI at the time of testing. [Pillow lists 13.1.0 as the patched version](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9). The Streamlit and tray extras pull in Pillow. The affected operation involves arithmetic on image data. ShadowMCP does not need it. In 1.0.2 those dedicated UI processes refuse imports of `PIL.ImageMath` and `PIL._imagingmath` on affected versions. They refuse startup if those modules are already loaded. This containment applies only to those processes. It does not patch the installed library or clear the audit.

Keep the tray, Streamlit and all-extras installs out of the pilot. Install the core, `[console]` or `[native]` in a clean environment. Python 3.10 is supported for the headless program only. Its older UI stack resolves vulnerable Pillow and [orjson](https://osv.dev/vulnerability/PYSEC-2026-4404) builds. Use Python 3.11 or newer for UI and full development environments. The current NiceGUI requirement avoids that orjson dependency. The development profile also requires filelock 4.3 or newer.

The console, native and full dependency audits run independently on every push to main or master, on pull requests and weekly. The full audit also runs before publishing. An all-extras failure remains a release blocker. No vulnerability is exempted. When the fixed Pillow build is available, verify the resolved version, run the full audit and repeat the desktop and Streamlit tests before promotion.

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
