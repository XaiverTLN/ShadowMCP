"""Regression tests for audit coverage. The CI checker uses Python 3.11's tomllib."""

from __future__ import annotations

import runpy
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="Release tools run with Python 3.11+")


def test_all_declared_extras_and_transitive_advisories():
    import tomllib
    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    root = Path(__file__).resolve().parents[1]
    gate = runpy.run_path(str(root / "tools" / "check_extras.py"))
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf8"))["project"]
    extras = project["optional-dependencies"]
    assert set(gate["requirement"]()[2:-1].split(",")) == set(extras)
    assert set(extras["all"]) == {req for key in ("console", "native", "desktop", "ui", "adk")
                                  for req in extras[key]}
    requirements = list(project["dependencies"]) + [req for group in extras.values() for req in group]
    packages = {}
    for raw in requirements:
        req = Requirement(raw)
        minimum = next((s.version for s in req.specifier if s.operator == ">="), "1.0")
        name = canonicalize_name(req.name)
        packages[name] = {"name": name, "version": minimum, "vulns": []}
    assert not ({"pystray", "pillow", "streamlit"} & packages.keys())
    report = {"dependencies": list(packages.values())}
    assert gate["problems"](report) == []
    report["dependencies"].append({"name": "pillow", "version": "13.0.0",
                                   "vulns": [{"id": "CVE-2026-137940", "fix_versions": []}]})
    assert any("CVE-2026-137940" in message for message in gate["problems"](report))
    report["dependencies"][-1] = {"name": "transitive", "skip_reason": "unavailable"}
    assert any("not audited" in message for message in gate["problems"](report))
    report["dependencies"].remove(packages["pyside6-essentials"])
    assert any("PySide6-Essentials" in message for message in gate["problems"](report))
