# Contributing

ShadowMCP changes should keep the original public facade and MCP stdio protocol stable. Security changes must preserve fail-closed review, output secrecy, and the Stage 2 raise-only rule.

## Local setup

Use an isolated development environment. The all-extras audit is a release gate. See [current advisories](SECURITY.md) before installing optional integrations.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e "$(python tools/check_extras.py --requirement)"
```

On macOS and Linux, use `python3 -m venv .venv` and `. .venv/bin/activate`.

For Python 3.10 headless development use `python -m pip install -e ".[test]"` and `python -m pytest tests -q`. The graphical and full development profiles require Python 3.11 or newer. Run the complete audit from the full environment.

## Checks before a change

```shell
python -m pytest tests -q
ruff check src tests tools
mypy src
bandit -q -r src
python -m pip check
pip-audit --skip-editable --progress-spinner off --format json --output build-audit.json
python tools/check_extras.py --report build-audit.json
python benchmarks/run_benchmark.py
python -m build
```

Tests must not call live LLM providers. Use synthetic values only. Add regression coverage for security behavior, especially malformed MCP input, neutral denial messages, and environment scrubbing.

## Pull requests

- Explain the user-visible behavior and security effect.
- Include tests and update `CHANGELOG.md`, setup docs, and the threat model when relevant.
- Keep the `shadowmcp` package, legacy `shadow_mcp` shim, and healthcare demo boundaries intact.
- Do not include API keys, production data, generated databases, or local state files.
