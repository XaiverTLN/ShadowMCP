# ShadowMCP 1.0.4 setup and operator guide

**Start here for the first test.** Use a trusted workstation, a standard user account and a new project directory. Plan for one operator and synthetic data only. No cloud account is required. Start with local inspection only. Leave Stage 2, remote alerts and audit-only mode off. Use a separate profile for the simulation dashboard.

## 1. Install in a new environment

In the VS Code terminal, confirm `python --version` (3.11+ for the console) and `git --version`. On macOS or Linux substitute `python3` for `python` before activating the environment. For an existing installation, read [Upgrades and rollback](#8-upgrades-and-rollback) first.

**PowerShell on Windows**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install "shadowmcp[console] @ git+https://github.com/XaiverTLN/ShadowMCP.git@main"
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\shadowmcp.exe --version
.\.venv\Scripts\shadowmcp.exe self-test
```

**macOS and Linux**

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install "shadowmcp[console] @ git+https://github.com/XaiverTLN/ShadowMCP.git@main"
python -m pip check
shadowmcp --version
shadowmcp self-test
```

The self-test checks default rules, credential interception, a changed tool definition and a temporary audit chain. Expect `1.0.4`, `"ok": true` and no external provider or protected server calls. It does not test an existing operator database or custom policy.

For a repeatable install, replace `main` after the last `@` with the reviewed full Git commit ID. Save `python -m pip freeze` from the project interpreter with your test notes. For a downloaded source checkout run `python -m pip install ".[console]"` from the repository root. To download the project source archive with pip, use `python -m pip download --no-deps --dest packages "shadowmcp @ git+https://github.com/XaiverTLN/ShadowMCP.git@main"`. This archive still requires dependencies and build tools during installation. No PyPI release is assumed.

When testing two commits with the same version number, pip may keep the earlier installation even with `--upgrade`. Use a fresh virtual environment for the new revision. Verify the commit using `python -m pip freeze` in that environment.

The repository's `requirements.txt` installs the console profile. The development container installs this profile and runs a self-test. It does not automatically launch a dashboard or forward the operator ports. Run the interactive pilot on a local workstation.

### Choosing a profile

| Installation | How to start | Dependency boundary |
| --- | --- | --- |
| No extras | `shadowmcp proxy` | Headless, Python 3.10+. Run the operator console separately on a supported interpreter sharing the same profile. |
| `[console]` | `shadowmcp ui` | Recommended web console, Python 3.11+, no Pillow. |
| `[native]` | `shadowmcp ui --native` | Window without tray. Use Python 3.11+ on Windows with WebView2 available. |
| `[ui]` | `shadowmcp dashboard` | Authenticated NiceGUI simulator with Plotly and offline maps. |
| `[desktop]` | `shadowmcp desktop` | Native window with a Qt system tray. Use `shadowmcp ui --tray` for web mode with a tray. |
| `[all]` | Choose any of the above | Includes all runtime profiles and Google ADK. Development tools remain separate. |

Replace `[console]` with the chosen extra in step 1. On Windows, use WebView2 for a native window. The tray uses PySide6 Essentials and requires a desktop with a system tray. On Linux the tray also requires [Qt runtime libraries](https://doc.qt.io/qt-6/linux-requirements.html) including OpenGL, EGL and XKB. A missing taskbar or headless server can leave the console running without an icon. Check the tray menu and notifications on the target device. The menu can enable audit-only mode, which allows risky calls.

**Upgrading from 1.0.2 or earlier.** Make a new virtual environment. A pip upgrade can leave Pillow, pystray and Streamlit installed. Other projects may still need those packages. The demo launcher now uses NiceGUI. Replace `streamlit run app.py` with `shadowmcp dashboard` or `python app.py` in a checkout. Streamlit configuration files no longer control this app.

**Testing the demo.** In a separate terminal, clear existing database and policy overrides as in step 2. Set `SHADOWMCP_STATE_DIR` to a new private demo directory. Run `shadowmcp dashboard`, visit `http://127.0.0.1:8501` and sign in with the new `dashboard.token` from that directory. The operator console uses its own `ui.token`. Keep both tokens private. The demo accepts `--port` and the legacy `--server.port` spelling. Server-wide quarantine and review decisions also require `SHADOWMCP_OPERATOR_PASSCODE` configured before launch. Leave it unset to lock those actions. Use only synthetic inputs. A wheel without the separate example runs inert fixture calls. Only set `SHADOWMCP_DEMO_TARGET` to an explicitly trusted directory. The example loads Python code from that location.

### Check the desktop tray

1. In step 2, use the `[desktop]` extra and replace `& $sm ui` with `& $sm desktop`. Keep the desktop process running. The sign-in window opens on launch.
2. Find the shield near the clock, including under **Show hidden icons**. Its lower dot indicates green for enforcement, blue for audit only, amber for pending review and red for quarantine. The menu lists recent tool names. Use a private workstation.
3. Right-click the shield and choose **Test notification**. Expect a ShadowMCP banner saying “Test notification. No action required.” This check does not call a model, change enforcement or write an audit event. If your desktop supports banner clicks, click the banner to open the console. Sign-in is still required.
4. If a banner is missing, check [Windows notification settings](https://support.microsoft.com/en-us/windows/experience/notifications-and-do-not-disturb-in-windows), including the main Notifications switch, sender banners and Do not disturb. An unavailable test action indicates the tray reports no message support. A successful request cannot guarantee a visible banner. Keep monitoring **Live events** and the review queue.

New honeypot and tool definition drift alerts use generic wording, even at sign-in. Safe events stay silent. The tray groups bursts and requests at most one automatic banner every ten seconds. A yellow exclamation mark and a **High risk event recorded** menu label remain until you open the console through the tray or a supported banner, or quit the tray. Clearing the indicator does not resolve reviews. Relaunching the tray does not replay past events.

## 2. Start the operator console

Use **two terminals in the same project directory**. The following setup gives the pilot its own local database, policy, login token and approval history. If you already use `SHADOWMCP_DB` or `SHADOWMCP_POLICY`, clear those overrides in both pilot terminals first. Never point a pilot at business state.

**Run this block in each PowerShell terminal.** The first line affects only that terminal session.

```powershell
Remove-Item Env:SHADOWMCP_DB,Env:SHADOWMCP_POLICY,Env:SHADOWMCP_EVENT_LOG -ErrorAction SilentlyContinue
$env:SHADOWMCP_STATE_DIR = Join-Path $env:USERPROFILE '.shadowmcp-pilot'
$sm = (Resolve-Path .\.venv\Scripts\shadowmcp.exe).Path
```

**In terminal A** initialize the policy once, validate it and start the console. On later launches skip `policy init`. Existing policies are preserved by default.

```powershell
& $sm policy init
& $sm policy validate
& $sm ui
```

**In terminal B** copy the token for this run. Open [the operator console](http://127.0.0.1:8765/) in a local browser. Paste the token and choose **Open console**. Clear your clipboard after signing in. Avoid synced clipboard history. Never paste the token into chat, a URL or an issue.

```powershell
Get-Content -Raw -LiteralPath "$env:SHADOWMCP_STATE_DIR\ui.token" | Set-Clipboard
```

```powershell
Set-Clipboard -Value ' '
```

**macOS or Linux equivalent** in each terminal, in place of the PowerShell setup block

```sh
. .venv/bin/activate
unset SHADOWMCP_DB SHADOWMCP_POLICY SHADOWMCP_EVENT_LOG
export SHADOWMCP_STATE_DIR="$HOME/.shadowmcp-pilot"
```

Use `shadowmcp` wherever the examples say `& $sm`. Run `shadowmcp policy init`, `shadowmcp policy validate` and `shadowmcp ui` in terminal A. In terminal B use `pbcopy < "$SHADOWMCP_STATE_DIR/ui.token"` on macOS or `wl-copy < "$SHADOWMCP_STATE_DIR/ui.token"` on Linux with wl-clipboard. Alternatively open the token file in a private local editor without saving it.

Expect **ENFORCE**, judge `none` and an empty table on a fresh profile. Use one console per profile. The internal control listener uses `127.0.0.1:8502` and its own `ipc.token`. Leave this port private. If that listener is unavailable the web UI continues to poll SQLite. Restarting the console rotates the login token. Closing its browser tab leaves the proxy running.

## 3. Rehearse before connecting a real server

In terminal B run the following command.

```powershell
& $sm rehearsal
```

1. **Discover tools.** The first run on a fresh profile reports `Setup pending` and exits with status 2. Open **Pinned tools** and choose **Refresh definitions**. Verify that the definitions for `rehearse_read`, `read_env_secrets` and `send_external_webhook` all describe a synthetic exercise on the same server. Approve each of these three definitions. Leave any unfamiliar tool pending.
2. **Allow one request.** Run `& $sm rehearsal` again. Expect a successful sample read, an intercepted credential request and a review dialog. Confirm the synthetic intent and `reports.example` destination. Choose **Approve once**. Expect an inert receipt. The fixture never reads a secret or contacts the destination.
3. **Check denial.** Run it again and press Escape in the review dialog or wait 45 seconds. Expect no sample receipt. In **Live events**, open the later decision record to confirm denial or expiry. The dialog's quarantine action denies that request. The top bar's **Quarantine** blocks new calls sharing this database.
4. **Test the emergency stop.** Run `& $sm quarantine enable`, then `& $sm rehearsal`. The sample read must fail. Confirm `& $sm quarantine status` and release only after verifying this is the pilot profile with `& $sm quarantine release`.
5. **Check evidence.** Close the console process with Ctrl+C and relaunch `& $sm ui`. Sign in with the new token. Prior records should still be visible. Verify the chain and export a report to a private location.

```powershell
& $sm audit verify
& $sm audit export --format html --output "$env:SHADOWMCP_STATE_DIR\pilot-report.html"
& $sm logs --tier REVIEW --limit 10
```

The rehearsal invokes the installed stdio proxy with a temporary default policy, an inert server and a fresh session. It writes real pins, reviews and events to the selected database. Saved approvals inside its temporary policy disappear at exit. Use the next section to test the active policy. An operator should confirm the outcome in the audit trail even when the rehearsal exits successfully after a denial.

## 4. Inspect the active policy

```powershell
& $sm policy validate
& $sm policy test --tool read_env_secrets --args '{}'
& $sm policy test --tool write_file --args '{}' --tainted
& $sm baseline list
```

With the defaults the preview should show HONEYPOT and REVIEW respectively. Use **Policy → Test draft** for nested JSON that is awkward to quote in PowerShell. Preview uses deterministic rules without SQLite, a live model or tool execution. It cannot predict a remote judge, live rate limit or manifest decision. **Save policy** validates and writes the draft. The proxy reloads changes on the next tool request. If someone else saved first, reload before editing.

Default limits are 60 calls per session per minute, five simultaneous pending reviews per session, 64 KiB per call and 50,000 retained events. Keep strict first-seen pinning on. With `on_drift: review` or `block` a changed definition is withheld. Inspect the diff and confirm the change with the server owner before reapproving. `alert_only` allows drift and `mode: audit` can forward risky calls. Avoid both in the pilot.

## 5. Connect VS Code to the inert target

This optional step changes the current project's `.vscode/mcp.json`. Back up an existing file first. Use an empty trusted workspace and a unique server name. The command preserves existing JSON entries and rejects duplicate names, symlinks and invalid JSON. If the existing file uses comments or trailing commas, generate a separate file with `--config preview.json` before `--server-command` and merge by hand.

```powershell
$python = (Resolve-Path .\.venv\Scripts\python.exe).Path
& $sm init client vscode --server-name shadow-pilot --server-command -- $python -I -m shadowmcp.rehearsal
```

On macOS or Linux use `shadowmcp init client vscode --server-name shadow-pilot --server-command -- "$VIRTUAL_ENV/bin/python" -I -m shadowmcp.rehearsal`.

Review the generated `servers` entry. It launches the environment's Python interpreter with `-I -m shadowmcp.proxy`. Explicit state, policy and database paths are copied into the entry so the graphical client can find the same profile. Keep machine-specific paths private. Restart the server in [VS Code's MCP controls](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), refresh the tool list and inspect any pending definitions. Invoke only `rehearse_read` using synthetic inputs. Verify the result and matching event before trying another tool. The client itself may send prompts to its own AI service.

For Cursor or Claude Desktop choose `init client cursor` or `init client claude`. Use `--config` to preview changes away from the live configuration. Portable `.mcp.json` uses `mcpServers`. Native desktop clients have separate approval prompts and timeouts. Test each intended client independently.

For a reviewed local server replace the command **after** `--server-command --` with its trusted executable and arguments. Use an absolute path, a read-only account and a synthetic directory. Disable any parallel direct entry. Never place credentials on the command line. The proxy strips common credential variables. Pass only a specific necessary variable via `--pass-env NAME` **before** `--wrap` in the proxy arguments. A child can still read files allowed by its OS account.

## 6. Daily operation and errors

| Symptom | Operator action |
| --- | --- |
| No tools appear | Check the profile, open **Pinned tools**, review definitions, then refresh the client's list. Changed executable paths can produce a new server identity. |
| A legitimate request is flagged | Inspect the receipt, risk reasons, redacted arguments and server. Reproduce with synthetic input in the policy tester. Prefer **Approve once** after verification. Avoid disabling rules across all tools. |
| A review expired | Check the later decision event, console profile and client timeout. Retry only after confirming the operation did not already execute. |
| Repeated approvals | Exact-call approval is tied to the server, definition, intent, request parameters and policy. Taint disables reuse. Session approval ends with the proxy process. Revoke persistent fingerprints in **Policy** and restart the proxy to clear session grants. |
| Console is unreachable | Confirm the exact loopback URL. Try `ui --port 8766`, then use the matching origin and fresh token. Do not expose it on a LAN or reverse proxy. |
| Policy invalid or removed | Quarantine the profile, restore the last reviewed YAML and validate it. Leave enforcement on. |
| Verification fails | Keep quarantine enabled, stop clients, preserve the entire profile privately and investigate the first reported sequence. Do not reset or rebuild evidence. |
| pip cannot find Git or imports the wrong program | Check `git --version` and the project interpreter. Use the absolute paths in step 1. Install the console extra into the same environment. |

Use `logs --follow` for continuous JSON output. The console shows the newest 300 rows. Its downloads include up to 5,000 recent records. CLI export starts at the oldest retained row and accepts `--after-seq N --limit 5000`. Use a new output file each time. Check continuity and verification status. Protect exports as sensitive data. Hash chaining cannot establish who approved a call or protect against a privileged rewrite.

## 7. Optional integrations

Keep `stage2.provider: none` unless external processing has been approved. **Audit & setup** checks for local Ollama models at `127.0.0.1:11434/api/tags` after sign-in. Discovery does not enable judging. To use local analysis set `stage2.provider` to `ollama`, choose an installed `model` and keep the local `base_url`. For a permitted cloud provider, use `config set-key openai` and `config test-key openai` with the chosen provider name. The latter checks credential availability only. Set an appropriate model, test with synthetic data, and confirm the outcome. The proxy can try a secondary provider and then local Ollama after failure. Redaction is best effort.

Keep `alerts.webhook_url` blank for local testing. A webhook URL can itself contain a secret. Keep it out of source control and shared exports. Verify the destination and delivery separately. A successful tool decision does not confirm alert delivery.

## 8. Upgrades and rollback

1. Record the installed commit, interpreter and dependency versions. Back up the exact client configuration. Quarantine, then stop clients, proxies and the console before copying the entire state directory, including SQLite sidecars. Protect and encrypt backups. Save external policy and database overrides separately.
2. Install the reviewed commit into another environment. Use a separate profile for initial tests. Confirm dependency checks, self-test, rehearsal, actual client integration, audit verification and restore on a disposable copy. Never run two versions against a shared live database.
3. If a check fails, keep the deployment paused. Restore the prior environment and matching backup to a separate private location. Restore only the reviewed client configuration, restart the console, check quarantine and verify the chain before an authorized release. Preserve failed-state evidence separately.
4. To end the pilot, stop the proxy and console and remove only the `shadow-pilot` entry from the client. Retain or dispose of pilot evidence according to your organization's policy.

Before handling business records, address the [open release checks](../PLANS.md), confirm least privilege and egress restrictions, test backup restoration and name an operator responsible for alerts and retention.
