"""SecBrowser JSON-RPC bridge (the only supported integration boundary).

SecBrowser is a C#/WinUI app and CANNOT be imported into Python. It exposes a
local JSON-RPC 2.0 endpoint over HTTP POST at http://127.0.0.1:8890/.
This client is a thin, stdlib-only wrapper around that documented boundary.

Reference: skills/secbrowser-agent/SKILL.md §0.1. WebSocket is documented as
non-functional; use HTTP POST only. Never replace browser operations with
raw requests/curl — those lack fingerprint evidence (fpLine/reqHash).
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

DEFAULT_ENDPOINT = "http://127.0.0.1:8890/"
TIMEOUT = 30


class BrowserRPC:
    """Minimal JSON-RPC 2.0 client for the running SecBrowser-Agent."""

    def __init__(self, endpoint: str | None = None, timeout: int = TIMEOUT) -> None:
        self.endpoint = endpoint or os.environ.get("SECBROWSER_RPC_URL", DEFAULT_ENDPOINT)
        self.timeout = timeout
        self._id = 0

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send one JSON-RPC call and return the parsed result envelope."""
        self._id += 1
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}},
            ensure_ascii=False,
        ).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=payload,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        # Bypass any ambient proxy — endpoint is loopback only.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as e:
            return {"jsonrpc": "2.0", "id": self._id, "error": {"code": e.code, "message": str(e)}}
        except Exception as e:
            return {"jsonrpc": "2.0", "id": self._id, "error": {"code": -1, "message": str(e)}}

    def status(self) -> dict[str, Any]:
        return self.call("agent.status")

    def navigate_and_capture(self, url: str, *, wait_ms: int = 800, filt: str = "") -> dict[str, Any]:
        params: dict[str, Any] = {"url": url, "waitMs": wait_ms}
        if filt:
            params["filter"] = filt
        return self.call("browser.navigateAndCapture", params)

    def eval_js(self, expression: str) -> dict[str, Any]:
        return self.call("browser.eval", {"expression": expression})


def is_running(endpoint: str | None = None) -> bool:
    """Whether the local SecBrowser-Agent answers agent.status."""
    r = BrowserRPC(endpoint).status()
    return "error" not in r
