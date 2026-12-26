"""Dependency containment for the dedicated Streamlit and system tray processes."""

from __future__ import annotations

import sys
from importlib.metadata import version

_IMAGE_MATH = ("PIL.ImageMath", "PIL._imagingmath")


def require_ui_python() -> None:
    if sys.version_info < (3, 11):
        raise SystemExit("The operator interfaces require Python 3.11 or newer. Python 3.10 supports the headless CLI and proxy.")


def restrict_image_math() -> None:
    """Disallow the optional arithmetic extension on affected Pillow builds.

    Neither interface requires image arithmetic. A None entry in the Python
    module cache rejects subsequent imports. Never install this restriction
    when importing the SDK, running the proxy or using the web console.
    """
    from packaging.version import Version

    if Version(version("Pillow")) >= Version("13.1.0"):
        return
    for name in _IMAGE_MATH:
        if sys.modules.setdefault(name, None) is not None:  # type: ignore[arg-type]
            raise RuntimeError(
                "An affected Pillow image arithmetic module is already loaded. "
                "Restart in a clean environment with the console extra."
            )
