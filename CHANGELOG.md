# Changelog

## 1.0.0 — PDF specification upgrade

- Moved the existing implementation to an installable `src/shadowmcp` package while retaining the legacy `shadow_mcp` import facade.
- Added bounded normalization, deterministic rules, taint tracking, manifest pinning, fail-closed reviews, keyring lookup, local IPC hardening, and chained SQLite audit records.
- Added Streamlit and NiceGUI entry points, local CLI controls, setup/security documentation, and Python package metadata.
- Added package and security workflow coverage. The package has not been published to PyPI by this change.
