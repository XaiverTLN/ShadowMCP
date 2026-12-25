"""Keep the pytest suite hermetic: never call live LLM providers, whatever is in .env.

llm_client loads .env at import time with override=False, so pre-setting empty values here
(before the test module imports it) makes the deterministic offline judge the test baseline.
Tests that need keys set them explicitly with monkeypatch.
"""
import os
import tempfile
from pathlib import Path

import pytest

# The legacy reset hook clears its entire database. Never point it at an
# operator profile, even when tests are launched from an activated shell.
_suite = tempfile.TemporaryDirectory(prefix="shadowmcp-pytest-")
for _name in tuple(os.environ):
    if _name.startswith("SHADOWMCP_"):
        os.environ.pop(_name)
os.environ["SHADOWMCP_STATE_DIR"] = str(Path(_suite.name) / "state")
os.environ["PYTHON_DOTENV_DISABLED"] = "1"


@pytest.fixture(autouse=True)
def _close_facade_store():
    from shadowmcp import core
    yield
    if core._STATE_STORE is not None:
        core._STATE_STORE.close()
        core._STATE_STORE = None


def pytest_runtest_logreport(report):
    if report.failed and os.environ.get("GITHUB_ACTIONS"):
        # Report the test and assertion location without publishing locals.
        crash = getattr(report.longrepr, "reprcrash", None)
        print(f"::error::{report.nodeid} line {getattr(crash, 'lineno', '?')}")

for _name in ("GROQ_API_KEY", "GEMINI_API_KEY", "SHADOWMCP_REQUIRE_BYOK"):
    os.environ[_name] = ""
