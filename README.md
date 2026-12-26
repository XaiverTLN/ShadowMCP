# ShadowMCP

ShadowMCP is a local firewall for Model Context Protocol (MCP) tools. It runs between a client such as VS Code and a server launched over **stdio**. It checks tool descriptions and arguments, asks a human about ambiguous calls, and can return an inert decoy while withholding the real operation.

**1.0.4 pilot** · Start with one operator, one workstation and synthetic data. The recommended install is the CLI with the NiceGUI web console. The [release audit](PLANS.md) lists remaining gaps. The optional dashboard and tray now install without Pillow. Use a fresh environment when upgrading from an earlier version.

[Setup and first rehearsal](docs/SETUP_GUIDE.md) · [Threat model](THREAT_MODEL.md) · [Security and disclosure](SECURITY.md) · [Benchmarks](BENCHMARK.md) · [Changes](CHANGELOG.md)

## Try it from the VS Code terminal

Use a new project folder, Python 3.11 or newer and Git. Python 3.10 remains supported for the headless CLI and proxy. These commands install directly from this GitHub repository. No API key or separate MCP server is needed for the exercise.

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install "shadowmcp[console] @ git+https://github.com/XaiverTLN/ShadowMCP.git@main"
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\shadowmcp.exe self-test
```

### macOS or Linux

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install "shadowmcp[console] @ git+https://github.com/XaiverTLN/ShadowMCP.git@main"
python -m pip check
shadowmcp self-test
```

You should see `"ok": true` and zero external provider calls. [Continue with the two-terminal rehearsal](docs/SETUP_GUIDE.md#2-start-the-operator-console) to test actual tool discovery, approval, denial and audit history in an isolated profile.

The Git branch changes over time. Replace `@main` with a reviewed full commit SHA to reproduce a specific build. Plain `pip install shadowmcp` from PyPI is unverified. For a checkout use `python -m pip install ".[console]"`. Omit `[console]` for the headless CLI.

![Live console showing three synthetic calls with different decisions](docs/console.png)

For a native window on Windows, install the `[native]` extra in place of `[console]` and run `shadowmcp ui --native`. This profile uses the same authenticated console without the system tray. Install `[desktop]` for the Qt tray and launch `shadowmcp desktop`. [Check the tray and notification banners](docs/SETUP_GUIDE.md#check-the-desktop-tray) on each workstation. Install `[ui]` for the synthetic dashboard and launch `shadowmcp dashboard`. The [profile guide](docs/SETUP_GUIDE.md#choosing-a-profile) covers sign-in and migration from Streamlit.

## What happens to a request

| Default result | How ShadowMCP responds |
| --- | --- |
| New or changed tool | Withholds the definition until an operator inspects and approves it in **Pinned tools**. Dangerous definitions stay blocked. |
| SAFE, score below 0.41 | Forwards the tool call to the wrapped server. |
| REVIEW, 0.41 to below 0.76 | Pauses for a decision. Denial or a 45-second timeout prevents execution. |
| HONEYPOT, 0.76 or above | Withholds the call and normally returns a synthetic result. Agent-visible success can be a decoy. |
| Quarantine, rate limit or inspection limit | Blocks the operation even in audit mode. |

The default policy uses local rules. Optional semantic analysis can raise the score. A sensitive read or suspicious tool output can increase risk on later requests. Approving a definition only makes that tool available for inspection. It does not approve every invocation.

## Operate it

| Task | Command in an activated environment |
| --- | --- |
| Launch the local console | `shadowmcp ui` at `http://127.0.0.1:8765` |
| Check a policy without running a tool | `shadowmcp policy test --tool read_env_secrets --args '{}'` |
| See new tool definitions | `shadowmcp baseline list` |
| Watch requests | `shadowmcp logs --follow` |
| Stop new tool calls across this database | `shadowmcp quarantine enable` |
| Check audit records | `shadowmcp audit verify` |
| Export up to 5,000 records | `shadowmcp audit export --format html --output review.html` |

## Where protection ends

Only calls routed through this proxy receive these checks. Disable duplicate direct connections. The server runs with the user's operating-system permissions and can open files or network connections independently. Restrict those permissions separately. Keep the console on loopback, protect the state directory and treat even redacted exports as sensitive. Audit mode forwards risky requests. Do not use it with customer records.

The existing `shadow_mcp` facade, Python adapters, simulation dashboard and [synthetic healthcare example](examples/rag_healthcare_agent/) remain available. Their behavior differs from the protected stdio path. See [architecture](docs/ARCHITECTURE.md) and [contributing](CONTRIBUTING.md). Distributed under the [MIT license](LICENSE).
