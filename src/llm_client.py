"""Compatibility alias for projects using the original top-level module."""

import sys

from shadowmcp import llm_client as _implementation

sys.modules[__name__] = _implementation
