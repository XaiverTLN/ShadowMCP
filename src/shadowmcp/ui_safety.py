"""Shared interpreter requirement for the optional interfaces."""

import sys


def require_ui_python() -> None:
    if sys.version_info < (3, 11):
        raise SystemExit("The operator interfaces require Python 3.11 or newer. Python 3.10 supports the headless CLI and proxy.")
