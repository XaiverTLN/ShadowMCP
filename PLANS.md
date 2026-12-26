# ShadowMCP 1.0.4 release audit and handoff

Reviewed 25 December 2026 against all 33 pages of the supplied **ShadowMCP v1.0 engineering specification**. This tracks the original repository and its existing public API. It records implementation differences and evidence rather than treating a passing unit test as proof of a deployment.

**Recommendation** Start a synthetic, single-operator pilot with `[console]`. Verify the target desktop and client before a general business rollout. See [setup](docs/SETUP_GUIDE.md), [security](SECURITY.md), [benchmark](BENCHMARK.md) and [live CI history](https://github.com/XaiverTLN/ShadowMCP/actions).

## Requirements and verification

| Specification | Delivered and checked | Remaining limits or differences |
| --- | --- | --- |
| Pages 1–8, 29–30 · M1 package and compatibility | `src/shadowmcp`, MIT license, scripts and extras, original `shadow_mcp` facade, 17-field events, separate synthetic example. `test_package.py`, `test_shadowmcp.py`, `test_exporter.py` and clean wheel checks. | Existing module and test names retained where practical. Python and ADK callbacks are compatibility surfaces. No end-to-end Google ADK deployment verified. |
| Pages 15–18, 20–21, 30 · M2 state and policy | SQLite WAL, autocommit, immediate writes and retry, schema version 1, six functional tables plus migration history, pruning and chain verification. `test_business.py` runs four writers and two readers, checks retention and tail deletion. YAML validation, safe loading, atomic saves, reload and bounded custom patterns. | Same-user local database. No remote signing or independent immutable checkpoint. Schema version 1 cannot open newer databases. Test restore against a copy of any pre-existing deployment. |
| Pages 9, 11–12, 30 · M3 inspection | Bounded Unicode, URL, file path, Base64, hex and IP views. Rules for secret material, destructive commands, traversal, suspicious URLs and indirect instructions. Persisted taint for sensitive reads and suspicious output. Hypothesis checks, synthetic deterministic latency and multi-destination regressions. | Heuristics can miss unusual tools and misclassify benign calls. The latency benchmark excludes models, storage, child execution and operator waits. |
| Pages 10–11, 30 · M4 tool changes | Paginated discovery, canonical SHA-256 over name, title, descriptions, schemas, annotations and metadata, per-definition and combined description checks. First-seen and changed definitions withheld, diffs and explicit approval. `test_proxy.py` and `test_business.py`. | Changes surface in Pinned tools and alerts. A changed definition cannot be released from a normal call approval dialog. Client refresh may be required. |
| Pages 12–15, 30–31 · M5 optional judge | Environment/keyring lookup, OpenAI-compatible and Anthropic request formats, local Ollama discovery, secondary model, expiry cache, nonce-delimited redacted arguments, strict verdict, 429 cooldown and deterministic risk floor. Tests use simulated providers and local fixtures. | No paid provider, production webhook, deployment-specific Azure route, live Ollama generation or price claim verified. Credential presence is distinct from successful API access. Local discovery requires opt-in configuration for actual use. |
| Pages 18–21, 31 · M6 stdio | Framing, bounded request size, environment scrubbing, pinned calls, strict onboarding, audit observations, review expiry, scoped approvals, passive decoys, quarantine and output scan. Real Python MCP SDK against an inert server, synthetic healthcare scenario and CLI rehearsal. | Only stdio tool calls are governed. Audit mode forwards even risky requests. Remembered grants bind to the exact request and context. No unlimited tool grants. The domain allowlist is shared across the policy. |
| Pages 21–26, 31–32 · M7 operator workflow | CLI and authenticated NiceGUI web console. Incremental event rows, filters, inspector, policy preview, pin diffs, decoy history, integrity exports, live review queue and countdown, contrast and executive views, Qt tray and a second NiceGUI dashboard for the simulation. Headless Chrome exercised sign-in, refresh, pin approval, review, quarantine, editor, audit and CSV. | Console defaults to 8765 and demo to 8501. The demo and tray frameworks changed to eliminate Pillow. Local IPC uses 8502. Windows tray registration and status changes were verified. Validate physical menu clicks, focus and OS banners on each workstation. No global Enter-to-approve. Draft tests stay offline. Logs use JSON. No formal accessibility audit, guaranteed alert latency or independent proof that every decoy is indistinguishable. |
| Pages 26–29, 32 · M7 hardening | See the eight control groups below and `test_business.py`, `test_notifier_release.py`, `test_cli_release.py` and `test_operator_integration.py`. | Test the actual endpoint OS permissions and network boundary. Every optional dependency must pass its release audit. |
| Pages 29–33 · M8 release gates | Fixed 10/14 dev/holdout split of 24 original synthetic cases, checksum, Wilson intervals and three latency trials. Python 3.10–3.13 OS matrix, pinned actions, static checks, build, fresh console wheel install, audit and tag-based OIDC release workflow. | Internal regression cases only. Two of twelve benign examples flagged. PyPI publishing and attestations require a configured trusted publisher and a passing release run. No release tag or registry publication made. |

## Eight safety control groups

1. **Local interface.** Authenticated web sign-in with a per-launch token, HttpOnly same-site session, HTTP and WebSocket origin checks and loopback binding. Internal notifications and review endpoints use a separate bearer token.
2. **Child process.** Separate argv, no shell, explicit environment exceptions. Generated clients isolate proxy imports from the working directory. The wrapped process retains OS rights.
3. **Policy.** Safe YAML, schema checks, regex limits, activation tests and runtime timeouts. A missing active policy causes a request error.
4. **Local files.** Private default POSIX directory, private files, link checks and atomic token and policy replacement. Windows uses inherited account ACLs. No guarantee against a hostile account controlling parent directories.
5. **Outbound traffic.** Public-address checks and IP pinning with TLS hostname validation for remote judges and webhooks. No redirects. Typed redaction and metadata-only alerts. Tool-initiated network traffic requires OS restrictions.
6. **Resource use.** Per-session limits, bounded pending reviews, inspection limits, bounded alert queue and retention with a checkpoint. Monitor total disk use separately.
7. **Inert deception.** Synthetic addresses, invalid identifying numbers, random internal IDs and no active beacons. Synthetic lab stays separate. The console can redact decoy text as well as real secrets.
8. **Supply chain.** Full commit pins on workflow actions, least workflow permissions, static analysis and dependency audits, OIDC publishing with attestations, private disclosure guidance. All-extras audit is intentionally strict.

## Follow-up on security and platform checks

- Python 3.10 retains the proxy, CLI and SDK compatibility tests. The graphical profiles require Python 3.11+ because the last compatible 3.10 UI dependencies have published advisories. Only UI-specific integration tests are excluded from the headless job. The suite also verifies unsupported GUI startup is refused.
- The web console and tray-free native window use NiceGUI 4.2 or newer. Both have dedicated security checks. The dashboard and desktop profiles now use NiceGUI and Qt without Pillow. Streamlit and pystray were replaced to resolve the optional dependency advisory. The installation and launch changes are in the setup guide.
- Push and pull request jobs use macOS 15 Intel to avoid ARM64 runner allocation cancellations. Weekly and manual runs check Apple Silicon. All four Python versions remain in the matrix with Windows and Linux. Revisit the macOS Intel label before GitHub retires the image.
- See the latest [security and package builds](https://github.com/XaiverTLN/ShadowMCP/actions/workflows/security-build.yml) and [platform results](https://github.com/XaiverTLN/ShadowMCP/actions/workflows/ci.yml) for evidence on a given commit.

## 1.0.4 Windows tray verification

- With a disposable Windows 11 profile, the real desktop window reached sign-in. The shell assigned the tray icon a rectangle and the application supplied green, amber, red and blue states. A synthetic honeypot event requested a single generic warning while signed out. The indicator survived mode changes. The audit chain verified and the tray process exited cleanly.
- The Windows notification service reported `DisabledForUser` during the test. No visible banner was confirmed. Physical menu clicks and foreground activation remain unverified. The Qt tests cover the menu, notification text, click signal and opening the console. See the [workstation checks](docs/SETUP_GUIDE.md#check-the-desktop-tray).

## 1.0.3 optional dependency verification

- A clean Windows installation with every runtime and development extra passed pip check and the registry dependency audit. The local scanner reported 148 entries including the editable project. It found no Pillow, Streamlit or pystray. The project itself is checked separately through static analysis and tests.
- A local headless Chrome session covered the demo login, motion and contrast controls, three presets, receipt views, offline and interactive maps, event summary, second-session isolation, review approval, quarantine and MCP configuration download.
- Tray rendering and signal handling can be exercised offscreen. Physical system-tray visibility, notification delivery and OS focus behavior remain workstation checks. The old Streamlit launcher and its configuration are retired.

## Recorded 1.0.1 pilot results

- Windows, Python 3.10 and 3.14. All 103 tests passed on each interpreter. The 3.14 run treated resource warnings as errors and measured 62% in-process line coverage. Subprocess and browser exercises are separate.
- The built 1.0.1 wheel passed an installed CLI exercise with an isolated profile and Chrome. Tested initial discovery with the console closed, manual pin actions, one-time approval, Escape, 45-second expiry, global quarantine, launch via the generated VS Code command, three export formats and a stopped database restore. The original and restored audit checks both verified 17 records. The VS Code editor itself was not driven.
- GitHub pip installation and source download succeeded. Checked package contents, reviewed links and ran the installed self-test outside the checkout. The dependency scanner could not look up the unpublished ShadowMCP version itself. The console dependencies were clean. The complete optional set reported Pillow 13.0.0. Both profiles remain subject to independent CI checks.
- Ruff, mypy, Bandit, source and wheel builds passed locally. Refer to GitHub Actions for results on the exact revision, including any queued macOS runners. No native desktop, live third-party service or regulatory certification is implied.

## Checks to repeat before promoting a build

- Run the commands in [CONTRIBUTING.md](CONTRIBUTING.md) from an isolated environment and inspect each OS result on the exact commit. Check the dependency audit separately from the test matrix.
- Install the reviewed Git commit in a fresh environment and run the [operator rehearsal](docs/SETUP_GUIDE.md#3-rehearse-before-connecting-a-real-server). Check approval, timeout, quarantine, restart and backup restore on the intended workstations.
- Require a complete all-extras audit before publishing. Verify old packages were not carried over during upgrades. On the target workstation test the visible Qt tray, built-in notifications, window activation and quit action.
- Validate the exact MCP clients, optional providers, desktop notifications and any webhook receivers using synthetic inputs. Review false positives and missed calls against a separate representative dataset. Do not optimize against the locked test split.
- Have the deployment owner establish access control, file permissions, outbound restrictions, incident response and retention. This repository does not implement multi-tenant authorization, SSO, remote policy distribution or host isolation.
