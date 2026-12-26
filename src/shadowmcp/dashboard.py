"""Launch the bundled Streamlit dashboard from an installed distribution."""

from __future__ import annotations

import os
import subprocess  # nosec B404
import sys
import tempfile
from collections.abc import Sequence
from importlib.resources import files as package_files
from pathlib import Path

from .ui_safety import require_ui_python


def main(argv: Sequence[str] | None = None) -> int:
    require_ui_python()
    app_resource = package_files("shadowmcp").joinpath("streamlit_app.py")
    if not app_resource.is_file():
        raise RuntimeError("ShadowMCP dashboard module is missing from this installation.")
    env = os.environ.copy()
    # Streamlit's help and startup messages contain Unicode; this matters on Windows consoles
    # whose default code page cannot encode the UI's arrows and status glyphs.
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    forwarded_args = list(sys.argv[1:] if argv is None else argv)
    if any(arg.casefold().startswith(("--server.address", "--server.enablecors", "--server.enablexsrfprotection"))
           for arg in forwarded_args):
        raise ValueError("The demo dashboard requires loopback, CORS and XSRF protection")
    command_prefix = [
        sys.executable, "-m", "streamlit", "run",
    ]
    streamlit_options = [
        "--server.address=127.0.0.1",
        "--server.enableStaticServing=true",
        "--server.enableCORS=true",
        "--server.enableXsrfProtection=true",
        "--client.toolbarMode=viewer",
    ]
    # Keep the package immutable; Streamlit expects static assets next to its script.
    with tempfile.TemporaryDirectory(prefix="shadowmcp-dashboard-") as temp_dir:
        launch_dir = Path(temp_dir)
        launch_app = launch_dir / "app.py"
        launch_app.write_bytes(app_resource.read_bytes())
        static_dir = launch_dir / "static"
        static_dir.mkdir()
        topojson = package_files("shadowmcp").joinpath("data", "world_110m.json")
        (static_dir / "world_110m.json").write_bytes(topojson.read_bytes())
        # Runs the selected Python interpreter with an explicit argv and no shell.
        return subprocess.call(command_prefix + [str(launch_app), *streamlit_options, *forwarded_args],  # nosec B603
                               cwd=str(launch_dir), env=env)
