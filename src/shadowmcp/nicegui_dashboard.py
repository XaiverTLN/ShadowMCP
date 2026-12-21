"""NiceGUI operator dashboard for the existing ShadowMCP runtime."""

from __future__ import annotations

import argparse
import json
import os
import sys
import webbrowser
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .core import get_dashboard_state, set_server_quarantine
from .storage import SQLiteStore, default_state_dir


def _short(value: Any, limit: int = 160) -> str:
    text = str(value if value is not None else "")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def main(argv: Sequence[str] | None = None) -> int:
    """Launch the loopback NiceGUI dashboard; ``--native`` uses a desktop window."""
    parser = argparse.ArgumentParser(prog="shadowmcp nicegui-dashboard")
    parser.add_argument("--port", type=int, default=int(os.getenv("SHADOWMCP_NICEGUI_PORT", "8765")))
    parser.add_argument("--native", action="store_true", help="open a native desktop window (requires the desktop extra)")
    parser.add_argument("--tray", action="store_true", help="add a system-tray menu (requires the desktop extra)")
    options = parser.parse_args(None if argv is None else list(argv))
    if not 1024 <= options.port <= 65535:
        parser.error("--port must be between 1024 and 65535")

    try:
        from nicegui import ui
    except ImportError as exc:
        raise RuntimeError(
            "NiceGUI is not installed. Install ShadowMCP with `pip install 'shadowmcp[ui]'`."
        ) from exc

    tray_icon = _start_tray(options.port, native_window=options.native) if options.tray else None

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

        @ui.refreshable
        def overview_panel() -> None:
            state = get_dashboard_state()
            kpis = state.get("kpis", {})
            pending = list(state.get("pending_reviews", []))
            alerts = list(state.get("canary_alerts", []))
            with ui.row().classes("w-full items-stretch"):
                for title, value in (
                    ("Inspected", kpis.get("total_inspected", 0)),
                    ("Mean latency", f"{kpis.get('mean_latency_ms', 0)} ms"),
                    ("Canary alerts", len(alerts)),
                    ("Review queue", len(pending)),
                    ("Judge", state.get("llm_status", "local / offline")),
                    ("Audit storage", "ONLINE" if state.get("storage_available", False) else "UNAVAILABLE"),
                ):
                    with ui.card().classes("min-w-48 grow bg-slate-900 border border-slate-700"):
                        ui.label(str(value)).classes("text-2xl font-bold text-sky-300")
                        ui.label(title).classes("text-sm text-slate-300")
            with ui.card().classes("w-full bg-slate-900 border border-slate-700"):
                with ui.row().classes("w-full items-center justify-between"):
                    with ui.column().classes("gap-0"):
                        ui.label("Runtime control").classes("text-lg font-semibold")
                        ui.label("Quarantine blocks protected calls until an operator releases it.").classes("text-slate-300")
                    ui.switch("Global quarantine", value=bool(state.get("server_quarantined", False)),
                              on_change=lambda event: _set_quarantine(event.value, overview_panel, ui)).props("color=negative")
            breakdown = state.get("latency_breakdown", {})
            ui.label(f"Live calls: {breakdown.get('live_calls', 0)} | "
                     f"Live mean: {breakdown.get('live_mean_ms', 'n/a')} ms | "
                     f"Seeded baseline: {breakdown.get('seeded_calls', 0)} calls").classes("text-sm text-slate-400")

        @ui.refreshable
        def review_panel() -> None:
            state = get_dashboard_state()
            pending = list(state.get("pending_reviews", []))
            approvals_locked = bool(state.get("server_quarantined", False)) or not bool(state.get("storage_available", True))
            if not pending:
                ui.label("No tool calls are waiting for review.").classes("text-slate-300")
                return
            ui.label("Approval is scoped to one call, the current session, or this tool permanently.").classes("text-slate-300")
            for event in pending[:50]:
                event_id = str(event.get("event_id", ""))
                with ui.card().classes("w-full bg-slate-900 border border-amber-600"):
                    ui.label(f"Tool: {_short(event.get('tool_called', 'unknown'), 120)}").classes("font-semibold")
                    ui.label(f"Risk {float(event.get('risk_score', 0.0)):.2f} | "
                             f"{_short(event.get('stage_triggered', ''), 80)} | "
                             f"event {_short(event_id, 18)}").classes("text-sm text-slate-300")
                    with ui.row().classes("flex-wrap"):
                        for label, decision in (("Approve once", "APPROVED_ONCE"),
                                                ("Approve session", "APPROVED_SESSION"),
                                                ("Always allow tool", "ALWAYS_ALLOW"),
                                                ("Quarantine call", "QUARANTINED")):
                            action = ui.button(label, on_click=lambda key=event_id, choice=decision:
                                               _resolve(key, choice, review_panel, ui)).props(
                                                   "color=negative" if decision == "QUARANTINED" else "color=positive outline")
                            if approvals_locked and decision != "QUARANTINED":
                                action.disable()

        @ui.refreshable
        def event_panel() -> None:
            events = list(get_dashboard_state().get("events", []))[:100]
            if not events:
                ui.label("No events have been recorded.").classes("text-slate-300")
                return
            columns = [
                {"name": "timestamp", "label": "Time", "field": "timestamp", "align": "left"},
                {"name": "tool", "label": "Tool", "field": "tool", "align": "left"},
                {"name": "tier", "label": "Decision", "field": "tier", "align": "left"},
                {"name": "risk", "label": "Risk", "field": "risk", "align": "right"},
                {"name": "action", "label": "Action", "field": "action", "align": "left"},
                {"name": "event_id", "label": "Event", "field": "event_id", "align": "left"},
            ]
            rows = [{"event_id": _short(event.get("event_id", ""), 18),
                     "timestamp": _short(event.get("timestamp", ""), 24),
                     "tool": _short(event.get("tool_called", ""), 90),
                     "tier": _short(event.get("governance_tier", ""), 40),
                     "risk": f"{float(event.get('risk_score', 0.0)):.2f}",
                     "action": _short(event.get("action_taken", ""), 80)} for event in events]
            ui.table(columns=columns, rows=rows, row_key="event_id").classes("w-full")
            with ui.expansion("Event inspector (redacted stored records)").classes("w-full"):
                for event in events[:25]:
                    with ui.expansion(f"{_short(event.get('event_id', ''), 18)} — {_short(event.get('tool_called', ''), 90)}"):
                        ui.code(json.dumps(event, ensure_ascii=False, indent=2, default=str), language="json").classes("w-full")

        @ui.refreshable
        def baseline_policy_panel() -> None:
            store = SQLiteStore()
            from .policy import PolicyManager, policy_hash

            configured_path = os.getenv("SHADOWMCP_POLICY", "").strip()
            default_path = default_state_dir() / "shadowmcp.yaml"
            policy_path = configured_path or (str(default_path) if default_path.is_file() else "")
            manager = PolicyManager(Path(policy_path) if policy_path else None)
            policy = manager.policy
            with ui.card().classes("w-full bg-slate-900 border border-slate-700"):
                ui.label("Active policy").classes("text-lg font-semibold")
                ui.label(f"Mode: {policy.mode} | Review: {policy.thresholds.review:.2f} | "
                         f"Canary: {policy.thresholds.honeypot:.2f}").classes("text-slate-300")
                ui.label(f"Policy hash: {policy_hash(policy)}").classes("font-mono text-xs text-slate-400")

            with ui.card().classes("w-full bg-slate-900 border border-slate-700"):
                ui.label("Policy dry run").classes("text-lg font-semibold")
                intent = ui.input("User intent", value="Read the project guide").classes("w-full")
                tool = ui.input("Tool name", value="read_file").classes("w-full")
                arguments = ui.textarea("Arguments JSON", value='{"path":"README.md"}').classes("w-full")
                result_box = ui.code("Run a dry test to inspect deterministic routing.", language="json").classes("w-full")

                def dry_run() -> None:
                    try:
                        from .cli import _policy_dry_run

                        target = Path(policy_path) if policy_path else default_path
                        result_box.set_content(json.dumps(_policy_dry_run(target, intent.value or "", tool.value or "",
                                                                           arguments.value or "{}"), indent=2))
                    except (OSError, ValueError, json.JSONDecodeError) as exc:
                        ui.notify(f"Dry run failed: {_short(exc, 180)}", type="negative")

                ui.button("Test policy", on_click=dry_run).props("outline")

            pins = store.list_pins()
            with ui.card().classes("w-full bg-slate-900 border border-slate-700"):
                ui.label(f"Pinned MCP tool baselines ({len(pins)})").classes("text-lg font-semibold")
                if not pins:
                    ui.label("No tool baselines have been recorded.").classes("text-slate-300")
                for pin in pins[:100]:
                    server_id, tool_name = str(pin.get("server_id", "")), str(pin.get("tool_name", ""))
                    with ui.row().classes("w-full items-center justify-between"):
                        ui.label(f"{_short(server_id, 70)} / {_short(tool_name, 90)} — {pin.get('status', '')}")
                        with ui.row():
                            ui.button("Ratify", on_click=lambda sid=server_id, name=tool_name:
                                      _ratify(sid, name, baseline_policy_panel, ui)).props("outline color=positive")
                            ui.button("Forget", on_click=lambda sid=server_id, name=tool_name:
                                      _forget(sid, name, baseline_policy_panel, ui)).props("outline color=negative")

        @ui.refreshable
        def audit_canary_panel() -> None:
            store = SQLiteStore()
            result = store.verify_hash_chain()
            ui.label(f"Audit chain: {'VALID' if result.get('valid') else 'INVALID'} | "
                     f"{result.get('entries_verified', 0)} events verified").classes(
                         "text-lg font-semibold text-green-300" if result.get("valid") else "text-lg font-semibold text-red-300")
            ui.button("Verify audit chain", on_click=lambda: _verify(audit_canary_panel, ui)).props("outline")
            state = get_dashboard_state()
            alerts = list(state.get("canary_alerts", []))
            with ui.expansion(f"Canary vault metadata ({len(alerts)})").classes("w-full"):
                if alerts:
                    metadata = [{"event_id": item.get("event_id"), "canary_id": item.get("canary_id"),
                                 "endpoint": _short(item.get("endpoint", ""), 120)} for item in alerts[:100]]
                    ui.code(json.dumps(metadata, indent=2, ensure_ascii=False), language="json").classes("w-full")
                else:
                    ui.label("No canary alerts recorded.").classes("text-slate-300")
            ui.label("For signed-off exports, use `shadowmcp audit export --format jsonl|csv|html`.").classes("text-sm text-slate-400")

        with ui.column().classes("w-full max-w-7xl mx-auto p-5 gap-4"):
            with ui.row().classes("w-full items-center justify-between"):
                with ui.column().classes("gap-0"):
                    ui.label("ShadowMCP Operator Console").classes("text-3xl font-bold")
                    ui.label("Review, inspect, and control the local MCP firewall").classes("text-slate-300")
                with ui.column().classes("items-end gap-1"):
                    ui.label("PROTECTED — LOOPBACK ONLY").classes("text-sm font-bold text-green-300")
                    ui.switch("High contrast", on_change=lambda event: _contrast(event.value, ui))
            with ui.tabs().classes("w-full") as tabs:
                ui.tab("overview", label="Overview", icon="dashboard")
                ui.tab("reviews", label="Reviews", icon="rule")
                ui.tab("events", label="Events", icon="receipt_long")
                ui.tab("baselines", label="Baselines & Policy", icon="policy")
                ui.tab("audit", label="Audit & Canaries", icon="verified_user")
            with ui.tab_panels(tabs, value="overview").classes("w-full"):
                with ui.tab_panel("overview"):
                    overview_panel()
                with ui.tab_panel("reviews"):
                    review_panel()
                with ui.tab_panel("events"):
                    event_panel()
                with ui.tab_panel("baselines"):
                    baseline_policy_panel()
                with ui.tab_panel("audit"):
                    audit_canary_panel()
            ui.timer(3.0, lambda: (overview_panel.refresh(), review_panel.refresh(), event_panel.refresh(),
                                   baseline_policy_panel.refresh(), audit_canary_panel.refresh()), active=True)

    try:
        ui.run(host="127.0.0.1", port=options.port, title="ShadowMCP Operator Console", dark=True,
               reload=False, show=False, native=options.native)
    finally:
        if tray_icon is not None:
            tray_icon.stop()
    return 0


def desktop_main(argv: Sequence[str] | None = None) -> int:
    """Launch the native desktop window entry point."""
    options = list(sys.argv[1:] if argv is None else argv)
    return main(["--native", "--tray", *options])


def _start_tray(port: int, *, native_window: bool) -> Any:
    """Start the optional desktop system-tray controller before the webview loop."""
    try:
        import pystray
        from PIL import Image, ImageDraw
    except ImportError as exc:
        raise RuntimeError(
            "System tray support is not installed. Install ShadowMCP with `pip install 'shadowmcp[desktop]'`."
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

    icon = pystray.Icon(
        "ShadowMCP",
        image,
        "ShadowMCP Operator Console",
        menu=pystray.Menu(
            pystray.MenuItem("Open ShadowMCP", open_console, default=True),
            pystray.MenuItem("Quit ShadowMCP", quit_console),
        ),
    )
    icon.run_detached()
    return icon


def _contrast(enabled: bool, ui: Any) -> None:
    if enabled:
        ui.query("body").classes(add="shadowmcp-high-contrast")
    else:
        ui.query("body").classes(remove="shadowmcp-high-contrast")


def _set_quarantine(enabled: bool, refresh: Any, ui: Any) -> None:
    set_server_quarantine(bool(enabled))
    ui.notify("Global quarantine enabled" if enabled else "Global quarantine released",
              type="warning" if enabled else "positive")
    refresh.refresh()


def _resolve(event_id: str, decision: str, refresh: Any, ui: Any) -> None:
    try:
        state = get_dashboard_state()
        if decision in {"APPROVED_ONCE", "APPROVED_SESSION", "ALWAYS_ALLOW"} and (
                state.get("server_quarantined") or not state.get("storage_available", True)):
            raise PermissionError("approvals are locked while quarantine is active or storage is unavailable")
        store = SQLiteStore()
        resolved = store.resolve_review(event_id, decision)
        if not resolved:
            raise KeyError("review is already closed or expired")
    except (KeyError, ValueError, RuntimeError, OSError, PermissionError) as exc:
        ui.notify(f"Review could not be resolved: {_short(exc, 180)}", type="negative")
    else:
        labels = {"APPROVED_ONCE": "approved once", "APPROVED_SESSION": "approved for this session",
                  "ALWAYS_ALLOW": "allowed for this tool", "QUARANTINED": "quarantined"}
        ui.notify(f"Tool call {labels.get(decision, 'updated')}", type="positive")
    refresh.refresh()


def _ratify(server_id: str, tool_name: str, refresh: Any, ui: Any) -> None:
    from .pinning import approve_pin

    try:
        if not approve_pin(SQLiteStore(), server_id, tool_name):
            raise KeyError("baseline not found")
    except (KeyError, OSError, RuntimeError, ValueError) as exc:
        ui.notify(f"Baseline could not be ratified: {_short(exc, 160)}", type="negative")
    else:
        ui.notify("Baseline ratified", type="positive")
    refresh.refresh()


def _forget(server_id: str, tool_name: str, refresh: Any, ui: Any) -> None:
    try:
        if not SQLiteStore().delete_pin(server_id, tool_name):
            raise KeyError("baseline not found")
    except (KeyError, OSError, RuntimeError) as exc:
        ui.notify(f"Baseline could not be forgotten: {_short(exc, 160)}", type="negative")
    else:
        ui.notify("Baseline forgotten", type="positive")
    refresh.refresh()


def _verify(refresh: Any, ui: Any) -> None:
    result = SQLiteStore().verify_hash_chain()
    ui.notify("Audit chain valid" if result.get("valid") else "Audit chain invalid",
              type="positive" if result.get("valid") else "negative")
    refresh.refresh()
