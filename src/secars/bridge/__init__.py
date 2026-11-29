"""Bridges to non-Python tools. SecBrowser is reached via JSON-RPC HTTP."""
from secars.bridge.browser import BrowserRPC, DEFAULT_ENDPOINT, is_running

__all__ = ["BrowserRPC", "DEFAULT_ENDPOINT", "is_running"]
