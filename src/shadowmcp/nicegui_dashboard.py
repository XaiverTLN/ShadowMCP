"""NiceGUI operator dashboard for the existing ShadowMCP runtime."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
import webbrowser
from collections.abc import Sequence
from importlib.util import find_spec
from pathlib import Path
from typing import Any

from .console_auth import ConsoleAuth
from .notifier import LocalControlServer
from .policy import PolicyManager, policy_hash, write_policy
from .storage import SQLiteStore, default_state_dir, issue_ipc_token
from .ui_safety import require_ui_python, restrict_image_math


def _short(value: Any, limit: int = 160) -> str:
    text = str(value if value is not None else "")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def main(argv: Sequence[str] | None = None) -> int:
    """Launch the loopback NiceGUI dashboard; ``--native`` uses a desktop window."""
    parser = argparse.ArgumentParser(prog="shadowmcp nicegui-dashboard")
    parser.add_argument("--port", type=int, default=int(os.getenv("SHADOWMCP_NICEGUI_PORT", "8765")))
    parser.add_argument("--native", action="store_true", help="open a native window without the tray (native extra)")
    parser.add_argument("--tray", action="store_true", help="add a system-tray menu (requires the desktop extra)")
    parser.add_argument("--mode", choices=("web", "desktop"), default="web")
    parser.add_argument("--host", choices=["127.0.0.1"], default="127.0.0.1")
    options = parser.parse_args(None if argv is None else list(argv))
    if options.mode == "desktop":
        options.native = options.tray = True
    if not 1024 <= options.port <= 65535:
        parser.error("--port must be between 1024 and 65535")

    require_ui_python()
    if options.native and find_spec("webview") is None:
        parser.error("Native windows require the native or desktop extra")
    if options.tray:
        if find_spec("pystray") is None:
            parser.error("The tray requires the desktop extra. Use --native for a window without a tray.")
        restrict_image_math()

    try:
        from nicegui import app, ui
    except ImportError as exc:
        raise RuntimeError(
            "NiceGUI is not installed. Install ShadowMCP with `pip install 'shadowmcp[console] @ git+https://github.com/XaiverTLN/ShadowMCP.git@main'`."
        ) from exc

    from . import __version__
    state_path = default_state_dir()
    policy_path = Path(os.getenv("SHADOWMCP_POLICY") or state_path / "shadowmcp.yaml")
    store = SQLiteStore()
    token = issue_ipc_token(state_path / "ui.token")
    app.add_middleware(ConsoleAuth, port=options.port, token=token)
    control = LocalControlServer(store)
    try:
        control.start()
    except OSError:
        print("Notification port unavailable. Using local database polling.", file=sys.stderr)
    print(f"Console token file: {state_path / 'ui.token'}", file=sys.stderr)
    tray_icon = _start_tray(options.port, native_window=options.native, store=store,
                            policy_path=policy_path) if options.tray else None

    @ui.page("/")
    def operator_console() -> None:
        ui.colors(primary="#38bdf8", secondary="#a78bfa", accent="#34d399")
        ui.add_head_html("""<style>
            body { background: #080d18; color: #f8fafc; }
            body.shadowmcp-high-contrast { background: #000; color: #fff; }
            body.shadowmcp-high-contrast .q-card { border: 2px solid #fff !important; }
            :focus-visible { outline: 3px solid #facc15 !important; outline-offset: 2px; }
            @media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation-duration: .01ms !important; transition-duration: .01ms !important; } }
        </style>""")

        ui.add_head_html("""<style>
        body,.q-page,.q-tab-panels{background:#0b1120;font-family:system-ui,sans-serif}
        .q-card{background:#111827!important;border:1px solid #334155;border-radius:12px}
        .q-table td,code,pre{font-family:ui-monospace,monospace;font-variant-numeric:tabular-nums}
        .shadowmcp-high-contrast *{color:white!important;background-color:black!important;border-color:white!important}
        .q-table tbody tr{cursor:pointer} .q-tab{min-height:50px} .q-tab--active{color:#7dd3fc}
        </style>""")
        rows = store.get_events(latest=True, limit=300)
        pending_id = ""
        expires = 0.0
        last_pin_refresh = 0.0
        configuration = PolicyManager(policy_path)
        ui.colors(primary="#7dd3fc", negative="#fb7185", positive="#34d399")
        ui.add_head_html("""<style>
          .q-btn-toggle .bg-primary,.q-badge.bg-primary{color:#082f49!important}
          .q-table__container{background:#111827!important;border:1px solid #334155}
          .q-table th{font-weight:600;color:#bae6fd}
          .q-table tbody td{font-size:14px}
          .q-table tbody tr:hover{background:#1f2937}
          .q-table td:nth-child(5){font-weight:bold}
          .tier {padding:3px 7px;border-radius:6px;font-size:13px}
          .tier.safe {color:#6ee7b7;background:#064e3b;border:1px solid #10b981}
          .tier.review {color:#fde68a;background:#451a03;border:2px dashed #f59e0b}
          .tier.block {color:#fecaca;background:#450a0a;border:3px double #ef4444}
          .q-table td:nth-child(6){white-space:normal;max-width:270px}
        </style>""")
        with ui.header().classes("bg-slate-950 items-center gap-4 border-b border-slate-700"):
            ui.icon("shield").classes("text-sky-300 text-3xl")
            ui.label("ShadowMCP").classes("text-xl font-bold")
            ui.badge("v" + __version__).props("outline")
            mode = ui.badge()
            health = ui.label().classes("text-sm text-slate-300")
            ui.space()
            plain = ui.switch("Executive view")
            ui.switch("High contrast", on_change=lambda e: _contrast(e.value, ui))
            def toggle_kill():
                store.set_flag("server_quarantined", not store.get_flag("server_quarantined", False))
                refresh()
            kill = ui.button("Quarantine", icon="lock", on_click=toggle_kill).props("outline color=negative")

        with ui.right_drawer(value=False).props("overlay bordered width=520").classes("bg-slate-950 p-4") as drawer:
            ui.button("Close", icon="close", on_click=drawer.hide).props("flat")
            detail = ui.column().classes("w-full")
        def inspect_event(record):
            event = record["event"]
            detail.clear()
            with detail:
                ui.label(event.get("tool_called", "")).classes("text-2xl font-bold")
                with ui.tabs() as views:
                    for name in ("Receipt", "Risk", "Arguments", "JSON"):
                        ui.tab(name)
                with ui.tab_panels(views, value="Receipt").classes("w-full"):
                    with ui.tab_panel("Receipt"):
                        ui.label(receipt(event))
                        ui.label(event.get("original_intent", ""))
                    with ui.tab_panel("Risk"):
                        ui.label(event.get("stage_triggered", ""))
                        ui.label(event.get("drift_reasoning", ""))
                        tainted = store.is_session_tainted(record["session_id"])
                        ui.label("Session now flagged for sensitive content" if tainted else "Session currently clear")
                        ui.label(f"Session {record['session_id']} · {event.get('latency_ms', 0)} ms")
                    with ui.tab_panel("Arguments"):
                        ui.code(json.dumps(event.get("tool_args"), indent=2))
                        ui.label(event.get("canary_payload_served", ""))
                    with ui.tab_panel("JSON"):
                        ui.code(json.dumps(event, indent=2, ensure_ascii=False), language="json")
            drawer.show()

        def receipt(event):
            action = event.get("action_taken", "")
            if action.startswith("BYPASSED"):
                return "Audit mode allowed this call without enforcement."
            if action.startswith("ALLOWED"):
                return "The firewall allowed this request."
            if action == "PAUSED_FOR_HUMAN_APPROVAL":
                return "The firewall requested a decision. Check the subsequent review record."
            if action == "UNCONFIRMED_TOOL":
                return "A new tool was discovered. Inspect its definition before granting access."
            return "The firewall flagged this request. " + action.replace("_", " ").lower()

        def resolve(decision, key):
            nonlocal pending_id
            if key and key == pending_id:
                if not store.resolve_review(key, decision):
                    ui.notify("Review closed, expired or locked", type="warning")
                modal.close()
                pending_id = ""
                refresh()

        with ui.dialog().props("persistent") as modal, ui.card().classes("w-full max-w-xl") as panel:
            panel.style("border:2px solid #f59e0b")
            with ui.row().classes("items-center w-full"):
                title = ui.label().classes("text-amber-300 font-bold text-xl")
                ui.space()
                timer = ui.circular_progress(value=0, min=0, max=100, show_value=False, color="warning")
                seconds = ui.label()
            summary = ui.label()
            reasoning = ui.label().classes("text-amber-200")
            preview = ui.column().classes("w-full max-h-56 overflow-auto")
            actions = ui.row()
        ui.keyboard(on_key=lambda e: resolve("QUARANTINED", pending_id)
                    if e.action.keydown and e.key.escape and pending_id else None)

        def refresh_review():
            nonlocal pending_id, expires
            reviews = store.pending_reviews()
            if not reviews:
                if pending_id:
                    modal.close()
                    pending_id = ""
                return
            review = reviews[0]
            key = review["event_id"]
            title.set_text(f"Review required  ·  1 of {len(reviews)}")
            locked = bool(store.get_flag("server_quarantined", False))
            if key != pending_id:
                record = store.get_event(key)
                if not record:
                    return
                event = record["event"]
                pending_id = key
                expires = review["expires_at"]
                summary.set_text(f"{review['tool_name']} · risk {review['risk_score']:.2f} · session {review['session_id']} · "
                                 f"{event.get('retrieved_source', '')} · {review['intent_summary']}")
                reasoning.set_text(event.get("drift_reasoning", ""))
                preview.clear()
                with preview:
                    ui.code(review["args_preview"], language="json")
                actions.clear()
                with actions:
                    for label, choice in (("Quarantine · Esc", "QUARANTINED"), ("Approve once", "APPROVED_ONCE"),
                                          ("Exact call this session", "APPROVED_SESSION"),
                                          ("Remember exact call", "ALWAYS_ALLOW")):
                        button = ui.button(label, on_click=lambda d=choice, k=key: resolve(d, k)).props("outline")
                        if choice != "QUARANTINED" and (locked or (choice != "APPROVED_ONCE" and
                                store.is_session_tainted(review["session_id"]))):
                            button.disable()
                modal.open()
                if options.native and getattr(app.native, "main_window", None):
                    app.native.main_window.show()
            left = max(0, expires - time.time())
            seconds.set_text(f"{int(left + .99)} s")
            timer.set_value(min(100, 100 * left / max(1, configuration.policy.review_timeout_seconds)))

        with ui.column().classes("w-full max-w-7xl mx-auto p-4 gap-4"):
            with ui.tabs().classes("w-full justify-start") as tabs:
                for name, icon in (("Live events", "timeline"), ("Policy", "tune"), ("Pinned tools", "fingerprint"),
                                   ("Canary vault", "inventory_2"), ("Audit & setup", "verified_user")):
                    ui.tab(name, icon=icon)
            with ui.tab_panels(tabs, value="Live events").classes("w-full"):
                with ui.tab_panel("Live events"):
                    metrics = ui.label().classes("font-semibold text-lg")
                    with ui.row().classes("items-center gap-2"):
                        for scope in ("Local stdio", "Credentials", "Outbound URLs", "Manifest changes", "SQLite WAL / 2 s"):
                            ui.badge(scope).props("outline color=primary")
                    with ui.row().classes("items-center w-full"):
                        search = ui.input("Search tool or session").classes("grow")
                        filters = ui.toggle(["All", "Threats", "Review", "Safe"], value="All")
                    columns = [{"name": k, "field": k, "label": label, "align": "left", "sortable": True}
                               for k, label in (("when", "Time (UTC)"), ("session", "Session"), ("tool", "Tool"),
                                                ("risk", "Risk"), ("tier", "Decision"), ("action", "Action"))]
                    table = ui.table(columns=columns, rows=[], row_key="seq", pagination=15).classes("w-full")
                    table.add_slot("body-cell-tier", """
                      <q-td :props="props">
                        <span :class="['tier', props.row.severity]">{{ props.value }}</span>
                      </q-td>""")
                    def click_row(e):
                        record = next((r for r in rows if r["seq"] == e.args[1]["seq"]), None)
                        if record:
                            inspect_event(record)
                    table.on("rowClick", click_row)
                    ui.label("Showing the latest 300 records. Select a row to inspect it.").classes("text-slate-400")
                with ui.tab_panel("Policy"):
                    _editor(ui, policy_path)
                with ui.tab_panel("Pinned tools"):
                    @ui.refreshable
                    def pins_panel():
                        from .pinning import approve_pin
                        pins = store.list_pins()
                        ui.label(f"{len(pins)} definitions · inspect the description, schema and annotations before approval.")
                        def ratify(pin):
                            ok = approve_pin(store, pin["server_id"], pin["tool_name"], pin["canonical_hash"])
                            ui.notify("Approved" if ok else "Definition changed. Review it again.")
                            pins_panel.refresh()
                        for pin in pins:
                            with ui.expansion(f"{pin['status']}  ·  {pin['tool_name']}  /  {pin['server_id']}").classes("w-full"):
                                ui.label(pin["canonical_hash"]).classes("break-all font-mono")
                                ui.code(json.dumps(pin["definition"], indent=2))
                                diffs = [r["event"].get("tool_args", {}).get("manifest_detail", {}).get("diff")
                                         for r in reversed(rows) if r["event_type"] == "RUG_PULL_DETECTED" and
                                         r["tool_name"] == pin["tool_name"] and r["event"].get("retrieved_source") == pin["server_id"]]
                                if diffs:
                                    ui.label("Latest changes to the definition")
                                    with ui.grid(columns=2).classes("w-full gap-3"):
                                        for side in ("old", "new"):
                                            with ui.column().classes("min-w-0"):
                                                ui.label("Previous" if side == "old" else "Proposed")
                                                ui.code(json.dumps({k: change.get(side) for k, change in diffs[0].items()
                                                                    if isinstance(change, dict)}, indent=2))
                                if pin["status"] != "APPROVED":
                                    ui.button("Approve this definition", on_click=lambda p=pin: ratify(p)).props("outline")
                    pins_panel()
                    ui.button("Refresh definitions", on_click=pins_panel.refresh).props("flat")
                with ui.tab_panel("Canary vault"):
                    vault = ui.column().classes("w-full")
                with ui.tab_panel("Audit & setup"):
                    status = ui.label("Run verification before exporting evidence.")
                    def verify():
                        result = store.verify_hash_chain()
                        status.set_text(("VALID through record " if result["valid"] else "TAMPERED at record ") + str(result["seq"]))
                        return result
                    ui.button("Verify integrity", on_click=verify).props("outline")
                    def export(fmt):
                        from .cli import _export_records
                        evidence = store.get_events(latest=True, limit=5000)
                        ui.download(_export_records(evidence, fmt, verify()).encode(), f"shadowmcp.{fmt}")
                    ui.label("Download up to 5,000 recent records with verification status")
                    with ui.row():
                        for fmt in ("jsonl", "csv", "html"):
                            ui.button(fmt.upper(), on_click=lambda f=fmt: export(f)).props("outline")
                    ui.label("Provider status").classes("text-xl font-semibold")
                    provider_status = ui.label("Checking local availability")
                    async def probe():
                        from nicegui import run

                        from .judge import local_models
                        from .keyring_store import get_key
                        provider = configuration.policy.stage2.provider.casefold()
                        models = await run.io_bound(local_models)
                        info = "Stage 2 disabled" if provider == "none" else f"Selected provider {provider}"
                        if provider not in {"none", "ollama"}:
                            source = (await run.io_bound(get_key, provider))[1]
                            info += f" / credential source {source} / remote access untested"
                        info += " / Ollama available locally" if models else " / no local Ollama models detected"
                        provider_status.set_text(info)
                    ui.timer(.2, probe, once=True)
                    ui.button("Refresh provider status", on_click=probe).props("outline")
                    ui.label("Connect a client").classes("text-xl font-semibold")
                    client = ui.select(["vscode", "cursor", "claude"], value="vscode", label="Client")
                    cmd = ui.code("")
                    def show_command():
                        cmd.set_content(f"shadowmcp init client {client.value} --server-name protected --server-command -- python server.py")
                    client.on_value_change(show_command)
                    show_command()
                    ui.label("Replace python server.py with your trusted command. Run in the project terminal, restart the client, then inspect Pinned tools.")

        def render():
            query = (search.value or "").casefold()
            filtered = []
            for row in reversed(rows):
                tier = row["governance_tier"]
                if filters.value == "Threats" and "SAFE" in tier:
                    continue
                if filters.value in ("Review", "Safe") and filters.value.upper() not in tier:
                    continue
                if query not in (row["session_id"] + " " + row["tool_name"]).casefold():
                    continue
                severity = "safe" if "SAFE" in tier else "review" if "REVIEW" in tier else "block"
                filtered.append({"severity": severity, "seq": row["seq"], "when": row["timestamp"][:19].replace("T", " "),
                                 "session": _short(row["session_id"], 16), "tool": _short(row["tool_name"], 56),
                                 "risk": f"{row['risk_score']:.2f}", "tier": tier,
                                 "action": receipt(row["event"]) if plain.value else row["action_taken"]})
            table.rows = filtered
            table.update()
            canaries = [r["event"] for r in reversed(rows) if r["event"].get("canary_id") not in (None, "NONE")]
            calls = [r["event"] for r in rows if r["event_type"] == "TOOL_CALL"]
            local = sum(e.get("stage_triggered") not in {"STAGE_1_AND_STAGE_2", "STAGE_2_SEMANTIC"} for e in calls)
            share = f"{100 * local / len(calls):.0f}% local or cached" if calls else "Awaiting calls"
            metrics.set_text(f"Recent records  {len(rows)}   /   Visible  {len(filtered)}   /   Decoys  {len(canaries)}   /   {share}")
            vault.clear()
            with vault:
                ui.label(f"Recent passive decoys · {len(canaries)}").classes("text-xl font-semibold")
                for event in canaries:
                    with ui.expansion(event["tool_called"] + " · " + event["canary_id"]).classes("w-full"):
                        ui.label(event["attacker_exfil_endpoint"])
                        ui.code(event["canary_payload_served"])

        def refresh():
            nonlocal last_pin_refresh
            try:
                policy = configuration.policy
                locked = store.get_flag("server_quarantined", False)
                mode.set_text("QUARANTINED" if locked else policy.mode.upper())
                kill.set_text("Release quarantine" if locked else "Quarantine")
                health.set_text(f"Judge · {policy.stage2.provider}  /  Policy · {policy_hash(policy)[:8]}")
                refresh_review()
                updates = store.get_events(after_seq=rows[-1]["seq"] if rows else 0, limit=300)
                if updates:
                    rows.extend(updates)
                    del rows[:-300]
                    render()
                    if any(r["event_type"] in {"UNCONFIRMED_TOOL", "RUG_PULL_DETECTED"} for r in updates):
                        pins_panel.refresh()
                    if any("HONEYPOT" in r["governance_tier"] for r in updates) and time.monotonic() - last_pin_refresh > 10:
                        last_pin_refresh = time.monotonic()
                        ui.notify("High risk event recorded. Check Live events.", type="warning")
                        if tray_icon and tray_icon.HAS_NOTIFICATION:
                            tray_icon.notify("High risk event recorded. Open the console.")
            except (OSError, ValueError, sqlite3.Error):
                mode.set_text("CHECK STORAGE OR POLICY")
                modal.close()
        for widget in (search, filters, plain):
            widget.on_value_change(render)
        render()
        refresh()
        ui.timer(.5 if options.native else 2.0, refresh)
        seen = control.recent_notifications()
        def wake():
            nonlocal seen
            signals = control.recent_notifications()
            if signals != seen:
                seen = signals
                refresh()
        if options.native:
            ui.timer(.1, wake)

    try:
        ui.run(host="127.0.0.1", port=options.port, title="ShadowMCP Operator Console", dark=True,
               reload=False, show=False, native=options.native)
    finally:
        control.stop()
        store.close()
        if tray_icon is not None:
            tray_icon.stop()
    return 0


def desktop_main(argv: Sequence[str] | None = None) -> int:
    """Launch the native desktop window entry point."""
    options = list(sys.argv[1:] if argv is None else argv)
    return main(["--native", "--tray", *options])


def _start_tray(port: int, *, native_window: bool, store: SQLiteStore, policy_path: Path) -> Any:
    """Start the optional desktop system-tray controller before the webview loop."""
    try:
        import pystray
        from PIL import Image, ImageDraw
    except ImportError as exc:
        raise RuntimeError(
            "System tray support is not installed. Install ShadowMCP with `pip install 'shadowmcp[desktop] @ git+https://github.com/XaiverTLN/ShadowMCP.git@main'`."
        ) from exc

    image = Image.new("RGBA", (64, 64), (8, 13, 24, 255))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((5, 5, 59, 59), radius=14, fill=(14, 40, 61, 255),
                           outline=(56, 189, 248, 255), width=3)
    draw.polygon([(32, 13), (48, 20), (46, 38), (32, 51), (18, 38), (16, 20)],
                 fill=(8, 13, 24, 255), outline=(52, 211, 153, 255))
    draw.line([(25, 31), (30, 36), (40, 25)], fill=(52, 211, 153, 255), width=4)

    def open_console(icon: Any, _item: Any) -> None:
        if native_window:
            try:
                from nicegui import core

                window = getattr(getattr(core.app, "native", None), "main_window", None)
                if window is not None:
                    window.show()
                    return
            except (AttributeError, RuntimeError):
                pass
        webbrowser.open(f"http://127.0.0.1:{port}/", new=1)

    def quit_console(icon: Any, _item: Any) -> None:
        try:
            from nicegui.server import Server

            if hasattr(Server, "instance"):
                Server.instance.should_exit = True
        finally:
            icon.stop()

    def quarantine(icon, item):
        store.set_flag("server_quarantined", not store.get_flag("server_quarantined", False))

    def toggle_mode(icon, item):
        policy = PolicyManager(policy_path).policy
        policy.mode = "audit" if policy.mode == "enforce" else "enforce"
        write_policy(policy_path, policy)

    def recent(index):
        def text(item):
            rows = store.get_events(latest=True, limit=3)
            return "-" if len(rows) <= index else _short(rows[-1-index]["tool_name"], 60)
        return text

    icon = pystray.Icon(
        "ShadowMCP",
        image,
        "ShadowMCP Operator Console",
        menu=pystray.Menu(
            pystray.MenuItem("Open ShadowMCP", open_console, default=True),
            pystray.MenuItem("Quarantine", quarantine, checked=lambda item: bool(store.get_flag("server_quarantined", False))),
            pystray.MenuItem("Audit only (allows risky calls)", toggle_mode,
                             checked=lambda item: PolicyManager(policy_path).policy.mode == "audit"),
            *(pystray.MenuItem(recent(i), None, enabled=False) for i in range(3)),
            pystray.MenuItem("Quit ShadowMCP", quit_console),
        ),
    )
    icon.run_detached()
    from nicegui import app
    def update_status():
        busy = store.pending_reviews(limit=1)
        locked = store.get_flag("server_quarantined", False)
        audit = PolicyManager(policy_path).policy.mode == "audit"
        color = "#ef4444" if locked else "#f59e0b" if busy else "#38bdf8" if audit else "#10b981"
        badge = image.copy()
        ImageDraw.Draw(badge).ellipse((44, 44, 62, 62), fill=color, outline="#111827", width=2)
        icon.icon = badge
        icon.update_menu()
    app.timer(2, update_status)
    return icon


def _contrast(enabled: bool, ui: Any) -> None:
    if enabled:
        ui.query("body").classes(add="shadowmcp-high-contrast")
    else:
        ui.query("body").classes(remove="shadowmcp-high-contrast")


def _editor(ui: Any, path: Path) -> None:
    policy = PolicyManager(path).policy
    revision = policy_hash(policy)
    ui.label("Shared local policy").classes("text-xl font-semibold")
    ui.label(str(path)).classes("text-sm text-slate-300")
    ui.label("Audit mode forwards risky calls. Use only with synthetic inputs.")
    with ui.row().classes("w-full"):
        mode = ui.select(["enforce", "audit"], value=policy.mode, label="Mode").classes("w-40")
        canary = ui.select(["stealth", "demo"], value=policy.canary_mode, label="Decoys").classes("w-40")
        drift = ui.select(["block", "review", "alert_only"], value=policy.pinning.on_drift, label="On drift").classes("w-40")
        strict = ui.switch("Approve new tools first", value=policy.pinning.strict_first_seen)
    with ui.row().classes("w-full"):
        review = ui.number("Review threshold", value=policy.thresholds.review, min=0, max=1, step=.01)
        block = ui.number("Block threshold", value=policy.thresholds.honeypot, min=0, max=1, step=.01)
        timeout = ui.number("Review seconds", value=policy.review_timeout_seconds, min=1, max=600)
    tools = ui.input("Read-only tools, comma separated", value=", ".join(policy.allowlisted_tools)).classes("w-full")
    domains = ui.input("Allowed domains, comma separated", value=", ".join(policy.allowlisted_domains)).classes("w-full")
    revoke = ui.checkbox(f"Revoke all {len(policy.approved_calls)} remembered calls on save")
    def draft():
        from .policy import validate_policy
        data = policy.model_dump()
        data.update(mode=mode.value, canary_mode=canary.value, review_timeout_seconds=timeout.value,
                    thresholds={"review": review.value, "honeypot": block.value},
                    allowlisted_tools=[s.strip() for s in tools.value.split(",") if s.strip()],
                    allowlisted_domains=[s.strip() for s in domains.value.split(",") if s.strip()])
        data["pinning"].update(on_drift=drift.value, strict_first_seen=strict.value)
        if revoke.value:
            data["approved_calls"] = []
        return validate_policy(data)
    def save():
        nonlocal policy, revision
        try:
            if policy_hash(PolicyManager(path).policy) != revision:
                ui.notify("Policy changed elsewhere. Reload before editing.", type="warning")
                return
            updated = draft()
            write_policy(path, updated)
            policy = updated
            revision = policy_hash(updated)
            revoke.set_value(False)
            ui.notify("Policy saved. Proxies reload on the next request.")
        except (OSError, ValueError):
            ui.notify("Check permissions, thresholds and timeout.", type="negative")
    ui.button("Save policy", on_click=save).props("outline")
    ui.separator()
    ui.label("Test the draft without sending a call").classes("font-semibold")
    intent = ui.input("Intent", value="Read the project guide").classes("w-full")
    tool = ui.input("Tool", value="read_file")
    args = ui.textarea("Arguments JSON", value='{"path":"README.md"}').classes("w-full")
    tainted = ui.checkbox("Prior sensitive read or untrusted output")
    result = ui.code("{}")
    def preview():
        from .engine import dry_run
        try:
            payload = json.loads(args.value)
            if not isinstance(payload, dict):
                raise ValueError()
            result.set_content(json.dumps(dry_run(draft(), intent.value, tool.value, payload, tainted.value), indent=2))
        except (ValueError, TypeError):
            ui.notify("Use valid policy values and a JSON object.", type="negative")
    ui.button("Test draft", on_click=preview).props("outline")
