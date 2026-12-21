"""Backwards-compatible alias for the packaged provider client module."""

import sys

from shadowmcp import llm_client as _implementation

sys.modules[__name__] = _implementation
