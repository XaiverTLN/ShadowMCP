"""Install and verify the full set of optional dependencies in CI (Python 3.11+)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import tomllib

PROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"


def requirement() -> str:
    extras = tomllib.loads(PROJECT.read_text(encoding="utf8"))["project"]["optional-dependencies"]
    return ".[" + ",".join(sorted(extras)) + "]"


def problems(report: dict) -> list[str]:
    """Refuse partial scans, omitted extras and known vulnerable packages."""
    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    packages = report["dependencies"]
    installed = {}
    issues = []
    for package in packages:
        name = canonicalize_name(package["name"])
        if "skip_reason" in package:
            if name != "shadowmcp" or package["skip_reason"] != "distribution marked as editable":
                issues.append(f"{name} not audited / {package['skip_reason']}")
            continue
        installed[name] = package["version"]
        for issue in package["vulns"]:
            fixes = ", ".join(issue["fix_versions"]) or "none returned by the registry"
            issues.append(f"{name} {package['version']} / {issue['id']} / fixed versions {fixes}")

    project = tomllib.loads(PROJECT.read_text(encoding="utf8"))["project"]
    required = set(project["dependencies"])
    for group in project["optional-dependencies"].values():
        required.update(group)
    for raw in sorted(required):
        req = Requirement(raw)
        if req.marker and not req.marker.evaluate():
            continue
        found = installed.get(canonicalize_name(req.name))
        if found is None or not req.specifier.contains(found, prereleases=True):
            issues.append(f"Full audit missing required dependency {raw}")
    retired = {"pillow", "streamlit", "pystray"}.intersection(installed)
    if retired:
        issues.append("Retired image stack returned to the dependency graph / " + ", ".join(sorted(retired)))
    return issues


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--requirement", action="store_true")
    mode.add_argument("--report", type=Path)
    args = parser.parse_args()
    if args.requirement:
        print(requirement())
    else:
        report = json.loads(args.report.read_text(encoding="utf8"))
        errors = problems(report)
        for error in errors:
            print("::error title=Dependency audit::" + error)
        if errors:
            raise SystemExit(1)
        print(f"Checked every declared extra against {len(report['dependencies'])} audit entries.")
