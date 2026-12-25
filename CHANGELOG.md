# Changelog

## 1.0.1 - local business pilot

- Added the smaller NiceGUI `console` extra, token sign-in, live event inspector, policy draft testing, pin comparison, approval countdown, emergency stop and audit downloads.
- Added a packaged, synthetic `shadowmcp rehearsal` exercise and strengthened the offline self-test. Improved VS Code setup, client configuration isolation and headless logs.
- Limited remembered approvals to an exact request context. Recheck pins, policy, taint and quarantine before forwarding. Ignore untrusted intent metadata by default.
- Hardened local IPC, outbound connections, shell review, credential redaction, stage limits, child environments, schema handling, audit retention and SQLite locking on POSIX.
- Switched the default requirements and development container to the console. Removed automatic port forwarding and the insecure Streamlit launch. Separated console and full security checks while retaining both on every push.
- Updated tests, dependency checks, packaging and publication workflows. Preserved the original facade and separate demo. Checkout dotenv loading is now opt-in.
- Rewrote the [operator guide](docs/SETUP_GUIDE.md). See [release gates](PLANS.md) and the [optional dependency advisory](SECURITY.md) before enabling extras.

## 1.0.0 — PDF specification upgrade

- Moved the existing implementation to an installable `src/shadowmcp` package while retaining the legacy `shadow_mcp` import facade.
- Added bounded normalization, deterministic rules, taint tracking, manifest pinning, fail-closed reviews, keyring lookup, local IPC hardening, and chained SQLite audit records.
- Added Streamlit and NiceGUI entry points, local CLI controls, setup/security documentation, and Python package metadata.
- Added package and security workflow coverage. The package has not been published to PyPI by this change.
