"""统一 Session 工厂与响应体读取单测（不发请求，只验证挂载、降级与截断行为）"""
from __future__ import annotations

import logging

import reconbot.core.http as http_mod
from reconbot.core.http import build_session, read_body


def test_build_session_mounts_both_schemes(monkeypatch):
    mounted: list[str] = []

    class _FakeSession:
        def mount(self, prefix, adapter):
            mounted.append(prefix)

    monkeypatch.setattr(http_mod, "HAS_REQUESTS", True)
    monkeypatch.setattr(http_mod.requests, "Session", _FakeSession)

    s = build_session(pool_size=8, retries=2, backoff=0.3, status_forcelist=[500])
    assert isinstance(s, _FakeSession)
    assert mounted == ["http://", "https://"]


def test_build_session_returns_none_without_requests(monkeypatch):
    monkeypatch.setattr(http_mod, "HAS_REQUESTS", False)
    assert build_session() is None


def test_build_session_defaults(monkeypatch):
    captured: dict = {}

    class _FakeSession:
        def mount(self, prefix, adapter):
            captured["adapter"] = adapter

    monkeypatch.setattr(http_mod, "HAS_REQUESTS", True)
    monkeypatch.setattr(http_mod.requests, "Session", _FakeSession)
    build_session()
    adapter = captured["adapter"]
    assert adapter._pool_connections == 20
    assert adapter._pool_maxsize == 20


# ============================================================
# read_body: 由 fingerprint / waf / vulnpass 三处合并而来的统一实现
# ============================================================

def test_read_body_streams_and_caps():
    """优先走 iter_content，且按总字节截断，不依赖单个 chunk 大小"""

    class _Chunked:
        def iter_content(self, n=8192):
            yield b"a" * 100
            yield b"b" * 100
            yield b"c" * 100

        def close(self):
            pass

    assert read_body(_Chunked(), 150) == "a" * 100 + "b" * 50


def test_read_body_falls_back_to_text_without_iter_content():
    class _Plain:
        text = "<html>plain</html>"

    assert read_body(_Plain(), 4096) == "<html>plain</html>"


def test_read_body_keeps_partial_on_error():
    """读一半失败时保留已读部分，且 close 抛错不传播"""

    class _Broken:
        def iter_content(self, n=8192):
            yield b"ok"
            raise RuntimeError("boom")

        def close(self):
            raise OSError("close failed")

    assert read_body(_Broken(), 4096, close=True) == "ok"


def test_read_body_stops_at_empty_chunk():
    class _EmptyThenJunk:
        def iter_content(self, n=8192):
            yield b""
            yield b"should-not-be-read"

    assert read_body(_EmptyThenJunk(), 4096) == ""


def test_read_body_close_false_keeps_connection_open():
    """close=False 时不得关闭响应（vulnpass 读完 body 仍要拿同一 resp 复核 CORS）"""
    closed = []

    class _Resp:
        def iter_content(self, n=8192):
            yield b"body"

        def close(self):
            closed.append(True)

    assert read_body(_Resp(), 4096, close=False) == "body"
    assert closed == []


def test_read_body_close_true_closes_connection():
    closed = []

    class _Resp:
        def iter_content(self, n=8192):
            yield b"body"

        def close(self):
            closed.append(True)

    assert read_body(_Resp(), 4096, close=True) == "body"
    assert closed == [True]


def test_read_body_default_does_not_close():
    """默认 close=False：fingerprint/waf 需要显式声明，避免误关复用中的连接"""

    class _Resp:
        def iter_content(self, n=8192):
            yield b"x"

        def close(self):
            raise AssertionError("默认不应关闭")

    assert read_body(_Resp(), 4096) == "x"


def test_read_body_logs_abort_with_context_prefix(caplog):
    """带 context 时日志前缀带上阶段名，便于定位是哪个探测阶段中断"""

    class _Boom:
        def iter_content(self, _n):
            yield b"partial"
            raise ConnectionAbortedError("reset")

    with caplog.at_level("DEBUG", logger="reconbot"):
        body = read_body(_Boom(), 4096, context="Phase 7")

    assert body == "partial"
    msgs = [r.message for r in caplog.records]
    assert any("Phase 7" in m and "读取中断" in m for m in msgs)


def test_read_body_logs_abort_without_context(caplog):
    class _Boom:
        def iter_content(self, _n):
            yield b"partial"
            raise ConnectionAbortedError("reset")

    with caplog.at_level("DEBUG", logger="reconbot"):
        body = read_body(_Boom(), 4096)

    assert body == "partial"
    msgs = [r.message for r in caplog.records]
    assert any("读取中断" in m and not m.startswith(" ") for m in msgs)


def test_read_body_uses_injected_logger(caplog):
    """传入 logger 时用调用方的 logger，而不是模块级 'reconbot'"""
    custom = logging.getLogger("reconbot.custom_probe")

    class _Boom:
        def iter_content(self, _n):
            raise RuntimeError("nope")

    with caplog.at_level("DEBUG", logger="reconbot.custom_probe"):
        read_body(_Boom(), 4096, logger=custom, context="WAF")

    assert any(r.name == "reconbot.custom_probe" for r in caplog.records)
