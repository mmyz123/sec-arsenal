"""
O7 共享测试设施
- 提供 FakeSession / FakeResponse，用于在不触网情况下驱动模块逻辑
- autouse 网络禁连守卫: 任何测试若意外发起真实网络请求都会被立即拦下并失败
"""
from __future__ import annotations

import socket

import pytest
import requests


class FakeResponse:
    """极简假响应，足以覆盖 alive/waf/fingerprint 的字段读取"""

    def __init__(self, status_code: int = 200, text: str = "", headers: dict | None = None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self._content = text.encode("utf-8", errors="replace")

    def iter_content(self, n: int = 8192):
        yield self._content

    def close(self):
        pass


class FakeSession:
    """默认不会真正联网: get/head 直接抛错，测试需显式注入行为时自行 patch"""

    def head(self, *args, **kwargs):
        raise RuntimeError("real network blocked in tests (head)")

    def get(self, *args, **kwargs):
        raise RuntimeError("real network blocked in tests (get)")

    def mount(self, *args, **kwargs):
        pass


@pytest.fixture(autouse=True)
def _block_real_network(monkeypatch):
    """全局禁连: 真实 requests / 非回环 socket 一律拦下，回环失败按正常异常传播"""

    def _guard_connect(address, *args, **kwargs):
        host = address[0] if isinstance(address, (tuple, list)) else str(address)
        if host in ("127.0.0.1", "localhost", "::1", "0.0.0.0"):
            raise ConnectionRefusedError("no listener in tests")
        raise RuntimeError(f"real network blocked in tests -> {host}")

    monkeypatch.setattr(socket, "create_connection", _guard_connect)
    monkeypatch.setattr(
        requests.Session,
        "get",
        lambda self, *a, **k: (_ for _ in ()).throw(RuntimeError("real network blocked in tests")),
    )
    monkeypatch.setattr(
        requests.Session,
        "head",
        lambda self, *a, **k: (_ for _ in ()).throw(RuntimeError("real network blocked in tests")),
    )
    yield
