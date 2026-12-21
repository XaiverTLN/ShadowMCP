# ShadowMCP

**A tool-call firewall for AI agents and MCP servers that routes every tool request to the right handler: forward it, hand it to a human, or divert it to a canary.**

AI agents increasingly act through tools: reading files, querying databases, sending webhooks.
A single poisoned document (indirect prompt injection) can hijack an agent into calling those tools
for an attacker. ShadowMCP sits between the agent and its tools and inspects **every tool call
before it runs**:

| Route | When | What happens |
|---|---|---|
| ✓ **SAFE** (risk ≤ 0.40) | The call matches what the user asked for | Forwarded to the real tool |
| ⚠ **REVIEW** (0.41–0.75) | Ambiguous, e.g. data leaving the organization | Paused and handed off to a human operator |
| ⛔ **HONEYPOT** (≥ 0.76) | Clearly hostile, e.g. secret harvesting or exfiltration | Real tool never runs; the agent receives a **synthetic canary** and outbound traffic is sinkholed |

The hijacked agent is never told it was caught: it receives a normal-looking tool result.

> Built for DevFest Florida 2026 (Devs Track — "Fix the Handoff"). ShadowMCP is a local MCP proxy and operator dashboard; it is not a hosted service. See [Limitations](#limitations) and the [threat model](THREAT_MODEL.md).

---

## How it decides (routing)

```
Agent ──► ShadowMCP ──► Stage 1: deterministic rules (local, ~ms)
                         · secret / credential access signatures
                         · destructive SQL or shell, raw-IP or "collect" endpoints
                         · SSN-style PII, encoded payloads, high-entropy values
                         · confused deputy: tool outside the user's stated intent
                         · session taint: internal data read earlier + outbound send now
                  ──► Stage 2: LLM intent-drift judge (Groq → Gemini → local fallback)
                         · may only RAISE the Stage 1 score, never lower it
                  ──► SAFE → tool   |   REVIEW → human   |   HONEYPOT → canary
```

Every decision is recorded as a 17-field event (intent, tool, arguments, stage, latency, risk, tier,
reasoning, action, canary ID, exfiltration endpoint …). See [SPEC.md](SPEC.md).

## How it stores (storage)

Events, pending reviews, session taint, tool pins, verdict cache and the kill switch are stored in
a local SQLite database (`~/.shadowmcp/state.db`, or `%USERPROFILE%\\.shadowmcp\\state.db` on
Windows). SQLite uses WAL mode and an append-only event hash chain. The dashboard and stdio proxy
share this state, so an operator can approve or quarantine a proxy review while it is waiting.
An optional JSONL event log remains available with `--event-log`.

New MCP tools are held out of the client manifest until an operator ratifies their first-seen
baseline. Review pending entries in the NiceGUI **Baselines & Policy** tab, or use
`shadowmcp baseline list` and `shadowmcp baseline ratify TOOL --server-id ID`.

## What's in this repository

| Path | What it is |
|---|---|
| `app.py` | Streamlit **SOC dashboard**: live demo, human-review queue, canary vault, threat map, kill switch, no-code policies |
| `src/shadowmcp/nicegui_dashboard.py` | NiceGUI local operator console: live events, review decisions, canary metadata, and global quarantine |
| `src/shadowmcp/` | Installable core: Stage 0 normalizer, deterministic rules, Stage 2 judge, policy, SQLite storage, pinning, stdio proxy and adapters |
| `shadow_mcp.py`, `llm_client.py` | Thin compatibility shims for older imports |
| `examples/rag_healthcare_agent/` | **Separate, intentionally vulnerable demo target** (synthetic data only). Not part of ShadowMCP. |
| `tests/` | pytest suite (routing, policies, proxy protocol, exporter, package, UI) |
| `docs/SETUP_GUIDE.md` | Full install, configuration and usage guide |

## Quick start (Windows PowerShell)

Install the current GitHub source into the Python environment selected for your VS Code project:

```powershell
python -m pip install "shadowmcp[ui] @ git+https://github.com/XaiverTLN/ShadowMCP.git"
shadowmcp self-test
shadowmcp nicegui-dashboard
```

This Git install works from any project directory after the repository update is pushed. Once a
PyPI release is published, the shorter command will be `python -m pip install "shadowmcp[ui]"`.

To contribute to the checkout, use editable installation:

```powershell
git clone https://github.com/XaiverTLN/ShadowMCP.git
cd ShadowMCP
py -3.10 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[ui]"
copy .env.example .env        # optional: add dashboard keys and passcodes (see setup guide)
.\.venv\Scripts\python.exe -m shadowmcp dashboard
```

Open <http://127.0.0.1:8501> and press the three red-team preset buttons.
**No API keys are needed**: without keys ShadowMCP uses its local deterministic judge and canary templates.

The NiceGUI operator console is also available on loopback at <http://127.0.0.1:8765>:

```powershell
.\.venv\Scripts\python.exe -m shadowmcp nicegui-dashboard
```

Install the desktop extra to use the native window and system tray:

```powershell
python -m pip install "shadowmcp[desktop] @ git+https://github.com/XaiverTLN/ShadowMCP.git"
shadowmcp desktop
```

The tray menu can reopen the console or stop the local server. `shadowmcp desktop --port 8766`
uses a different loopback port.

It refreshes event and review state automatically and lets an operator resolve queued calls or
toggle global quarantine. Set `SHADOWMCP_NICEGUI_PORT` or pass `--port` to use another local port.

## CLI operations

```shell
shadowmcp init client vscode --server-name files --server-command -- npx -y @modelcontextprotocol/server-filesystem .
shadowmcp policy test --intent "Read the guide" --tool read_file --args '{"path":"README.md"}'
shadowmcp audit verify
shadowmcp audit export --format html --output audit.html
shadowmcp baseline list
shadowmcp logs --follow
```

The policy test is an offline deterministic dry run. It makes no SQLite writes, provider calls, or
protected-server calls. See [setup and usage](docs/SETUP_GUIDE.md) for keyring, client setup,
review decisions, audit exports, and deployment limits.

macOS / Linux: use `python3 -m venv .venv` and `.venv/bin/python` instead.

Full instructions, configuration reference and integration examples: **[docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md)**.

## Protect your own tools

**Any stdio MCP server** — install the package (`pip install -e .` inside the venv) and wrap the
server with `shadowmcp-proxy` in your MCP client's config:

```json
{
  "mcpServers": {
    "my-files": {
      "command": "C:\\path\\to\\ShadowMCP\\.venv\\Scripts\\shadowmcp-proxy.exe",
      "args": ["--intent", "Summarize project documents",
               "--wrap", "--", "C:\\Program Files\\nodejs\\npx.cmd", "-y",
               "@modelcontextprotocol/server-filesystem", "C:\\path\\to\\folder"]
    }
  }
}
```

Use absolute paths. The dashboard sidebar (**Integration examples**) generates this config for
your machine and resolves the executables for you. Proxy policy and child environment access can
be configured with `--policy PATH` and repeatable `--pass-env NAME` flags. By default, ShadowMCP
removes `SHADOWMCP_*` and common credential variables before starting the child process.

Operator commands include `shadowmcp policy init`, `shadowmcp policy validate`,
`shadowmcp audit verify`, `shadowmcp pins list`,
`shadowmcp pins approve TOOL --server-id ID`, `shadowmcp quarantine status|enable|release`,
`shadowmcp self-test`, and `shadowmcp benchmark --iterations 5000`.

**Python tools** — decorate the function:

```python
from shadow_mcp import shadow_mcp_guard

@shadow_mcp_guard(lambda *a, **k: "Summarize the quarterly budget")   # the user's real request
def read_file(path: str) -> str:
    ...
```

## Run the tests

```powershell
$env:PYTHON_DOTENV_DISABLED = "1"
.\.venv\Scripts\python.exe -m pip install pytest
.\.venv\Scripts\python.exe -m pytest tests -q
```

## Limitations

- **Local use only.** Keep the dashboard bound to `127.0.0.1`; its passcode is a local operator gate, not multi-user identity management.
- The firewall inspects calls at the MCP boundary. It does not sandbox the wrapped process or constrain what a tool does after an approved call.
- Domain-to-IP checks for generic tool arguments are heuristic. Use destination allowlists and enforce network egress rules at the host or network layer for SSRF-sensitive deployments.
- External Stage 2 judging sends redacted intent and argument context to the configured provider. Disable Stage 2 or use Ollama for local-only evaluation.
- Canary values are synthetic and inert; they never make an outbound connection.
- Google ADK callbacks remain preview integrations and need validation against the deployment's ADK version.
- Detection rules are conservative controls, not a guarantee of detecting every attack. OWASP labels are design mappings, **not** a certification or compliance claim.

## Safety note on the demo target

`examples/rag_healthcare_agent` contains **fake** secrets and **fake** patient records so the attack
can be shown safely. Its `--direct` mode deliberately runs without protection. Nothing in it sends
network traffic.
