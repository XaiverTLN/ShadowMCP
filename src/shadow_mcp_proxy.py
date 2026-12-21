"""Compatibility console entry point for the packaged stdio proxy."""

from shadowmcp.proxy import main

if __name__ == "__main__":
    raise SystemExit(main())
