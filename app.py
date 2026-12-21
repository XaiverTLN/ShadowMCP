"""Streamlit source-checkout entry point for ShadowMCP's packaged dashboard."""

import runpy

runpy.run_module("shadowmcp.streamlit_app", run_name="__main__")
