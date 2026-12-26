"""Launch the local demo with a dedicated sign-in token and no remote binding."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from importlib.util import find_spec
from pathlib import Path

from .console_auth import ConsoleAuth
from .storage import default_state_dir, issue_ipc_token
from .ui_safety import require_ui_python


def main(argv: Sequence[str] | None = None) -> int:
    require_ui_python()
    parser = argparse.ArgumentParser(prog="shadowmcp dashboard", allow_abbrev=False)
    parser.add_argument("--port", "--server.port", type=int, default=8501)
    parser.add_argument("--server.headless", dest="headless", nargs="?", const="true", choices=("true", "false"), default="true")
    args = parser.parse_args(argv)
    if not 1024 <= args.port <= 65535:
        parser.error("--port must be between 1024 and 65535")
    if not all(find_spec(name) for name in ("nicegui", "plotly")):
        parser.error("The demo requires the ui extra. Install shadowmcp[ui] in a new environment.")

    from nicegui import app, ui

    from .demo import page

    path = default_state_dir() / "dashboard.token"
    token = issue_ipc_token(path)
    app.add_middleware(ConsoleAuth, port=args.port, token=token, demo=True)
    app.add_static_file(url_path="/maps/world_110m.json", local_file=Path(__file__).with_name("data") / "world_110m.json")
    print(f"Dashboard token file: {path}", file=sys.stderr)
    ui.page("/")(page)
    ui.run(host="127.0.0.1", port=args.port, title="ShadowMCP | Tool-call dashboard",
           dark=True, reload=False, show=args.headless == "false")
    return 0
