"""alive 模块单测: DnsCache + check_alive（全程不触网，FakeSession 驱动）"""
from __future__ import annotations

import reconbot.modules.alive as alive_mod
from tests.conftest import FakeResponse, FakeSession


def test_dns_cache_resolve_and_cache(monkeypatch):
    calls = {"n": 0}

    def fake_gethostbyname(host):
        calls["n"] += 1
        return "1.2.3.4"

    monkeypatch.setattr(alive_mod.socket, "gethostbyname", fake_gethostbyname)
    cache = alive_mod.DnsCache(ttl=3600)
    assert cache.resolve("a.com") == "1.2.3.4"
    # 第二次应命中缓存，不再调用 gethostbyname
    assert cache.resolve("a.com") == "1.2.3.4"
    assert calls["n"] == 1


def test_dns_cache_ttl_expiry(monkeypatch):
    calls = {"n": 0}

    def fake_gethostbyname(host):
        calls["n"] += 1
        return "9.9.9.9"

    monkeypatch.setattr(alive_mod.socket, "gethostbyname", fake_gethostbyname)
    cache = alive_mod.DnsCache(ttl=1)
    # 首次解析 -> 调用 1 次；时间推进到远超 ttl -> 需重新解析
    monkeypatch.setattr(alive_mod.time, "time", lambda: 0.0)
    assert cache.resolve("b.com") == "9.9.9.9"
    monkeypatch.setattr(alive_mod.time, "time", lambda: 100.0)
    assert cache.resolve("b.com") == "9.9.9.9"
    assert calls["n"] == 2


def test_check_alive_fake_session(monkeypatch):
    """注入 FakeSession: head 200 + get 返回带 title 的页面，验证存活与 title 抓取"""
    session = FakeSession()

    def fake_head(url, **kwargs):
        resp = FakeResponse(status_code=200, headers={"Server": "nginx"})
        resp.url = url
        return resp

    def fake_get(url, **kwargs):
        return FakeResponse(status_code=200, text="<title>Hello</title>")

    session.head = fake_head
    session.get = fake_get

    monkeypatch.setattr(alive_mod, "_build_session", lambda: session)

    hosts = alive_mod.check_alive(["example.com"], quick=False)
    assert len(hosts) == 1
    h = hosts[0]
    assert h["host"] == "example.com"
    assert h["status_code"] == 200
    assert h["title"] == "Hello"
    assert h["waf"] == "None"


def test_check_alive_empty():
    assert alive_mod.check_alive([], quick=False) == []


def test_check_alive_returns_sorted_by_host(monkeypatch):
    """as_completed 顺序不确定；结果必须排序，否则报告/smoke/截断都不可复现"""
    session = FakeSession()
    session.head = lambda url, **kw: FakeResponse(status_code=200, headers={})
    session.get = lambda url, **kw: FakeResponse(status_code=200, text="<title>t</title>")
    monkeypatch.setattr(alive_mod, "_build_session", lambda: session)
    monkeypatch.setattr(alive_mod, "cached_dns_resolve", lambda h: "1.1.1.1")

    hosts = [f"h{i}.example.com" for i in (7, 3, 9, 1, 5)]
    out = alive_mod.check_alive(hosts, quick=False)
    assert [h["host"] for h in out] == sorted(hosts)


def test_check_alive_skips_title_get_when_disabled(monkeypatch):
    """开启指纹时由 Phase 4 回填 title，存活阶段不应再发一次 GET"""
    session = FakeSession()
    session.head = lambda url, **kw: FakeResponse(status_code=200, headers={})
    session.get = lambda *a, **kw: (_ for _ in ()).throw(AssertionError("should not GET"))
    monkeypatch.setattr(alive_mod, "_build_session", lambda: session)
    monkeypatch.setattr(alive_mod, "cached_dns_resolve", lambda h: "1.1.1.1")

    out = alive_mod.check_alive(["a.example.com"], quick=False, fetch_title=False)
    assert out[0]["title"] == ""


def test_check_alive_http_fallback_after_https_failure(monkeypatch):
    """https 失败后应回落 http，并抓取 title"""
    session = FakeSession()
    tried: list[str] = []

    def fake_head(url, **kwargs):
        tried.append(url)
        if url.startswith("https://"):
            raise ConnectionError("no https")
        return FakeResponse(status_code=200, headers={})

    session.head = fake_head
    session.get = lambda url, **kw: FakeResponse(status_code=200, text="<title>Fallback</title>")
    monkeypatch.setattr(alive_mod, "_build_session", lambda: session)
    monkeypatch.setattr(alive_mod, "cached_dns_resolve", lambda h: "1.1.1.1")

    out = alive_mod.check_alive(["a.example.com"], quick=False)
    assert len(out) == 1
    assert out[0]["url"].startswith("http://")
    assert out[0]["title"] == "Fallback"
    assert any(u.startswith("https://") for u in tried)


def test_check_alive_dns_fail_excluded(monkeypatch):
    monkeypatch.setattr(alive_mod, "cached_dns_resolve", lambda h: None)
    monkeypatch.setattr(alive_mod, "_build_session", lambda: FakeSession())
    assert alive_mod.check_alive(["nx.example.com"], quick=False) == []


def test_check_alive_non_alive_status_skips_title(monkeypatch):
    """状态码不在存活集合内时不应再发 GET 抓 title"""
    session = FakeSession()
    session.head = lambda url, **kw: FakeResponse(status_code=500, headers={})
    session.get = lambda *a, **kw: (_ for _ in ()).throw(AssertionError("should not GET"))
    monkeypatch.setattr(alive_mod, "_build_session", lambda: session)
    monkeypatch.setattr(alive_mod, "cached_dns_resolve", lambda h: "1.1.1.1")

    out = alive_mod.check_alive(["a.example.com"], quick=False)
    assert len(out) == 1
    assert out[0]["status_code"] == 500
    assert out[0]["title"] == ""


def test_check_alive_without_requests_returns_empty(monkeypatch):
    """requests 不可用时应整体跳过，而不是逐主机抛 AttributeError"""
    monkeypatch.setattr(alive_mod, "HAS_REQUESTS", False)
    monkeypatch.setattr(alive_mod, "_build_session", lambda: None)
    assert alive_mod.check_alive(["a.example.com"], quick=False) == []


# ============================================================
# 真实 _build_session / 降级守卫 / 并发异常兜底
# ============================================================

def test_build_session_real_returns_session(monkeypatch):
    """真实 _build_session（既有测试全用 monkeypatch 替换，从未走到它）"""
    monkeypatch.setattr(alive_mod, "HAS_REQUESTS", True)
    monkeypatch.setattr(alive_mod, "build_session", lambda **kw: kw)
    s = alive_mod._build_session()
    # 参数与 ALIVE_* 常量绑定
    assert s["pool_size"] == alive_mod.ALIVE_POOL_SIZE
    assert s["retries"] == alive_mod.ALIVE_RETRY


def test_build_session_without_requests(monkeypatch):
    monkeypatch.setattr(alive_mod, "HAS_REQUESTS", False)
    assert alive_mod._build_session() is None


def test_check_alive_without_session_warns_and_returns_empty(monkeypatch, caplog):
    """requests 不可用（session=None）→ 告警并整体跳过，而非逐台抛错"""
    monkeypatch.setattr(alive_mod, "_build_session", lambda: None)
    import logging
    with caplog.at_level("WARNING", logger="test_alive"):
        out = alive_mod.check_alive(
            ["a.example.com"], logger=logging.getLogger("test_alive")
        )
    assert out == []
    assert any("requests 不可用" in r.message for r in caplog.records)


def test_probe_host_generic_exception_is_logged_and_skipped(monkeypatch):
    """非网络类异常（如响应对象缺字段）→ 记 warning 后跳过，不中断整批"""
    session = FakeSession()

    def boom_head(url, **kwargs):
        raise ValueError("bad response shape")

    session.head = boom_head
    monkeypatch.setattr(alive_mod, "_build_session", lambda: session)
    monkeypatch.setattr(alive_mod, "cached_dns_resolve", lambda h: "1.1.1.1")

    out = alive_mod.check_alive(["a.example.com"], quick=False)
    assert out == []


def test_probe_host_both_schemes_failing_returns_none(monkeypatch):
    """https 与 http 全失败 → 该主机不进结果（而非抛错）"""
    session = FakeSession()

    def fail_head(url, **kwargs):
        raise ConnectionError("both down")

    session.head = fail_head
    monkeypatch.setattr(alive_mod, "_build_session", lambda: session)
    monkeypatch.setattr(alive_mod, "cached_dns_resolve", lambda h: "1.1.1.1")

    assert alive_mod.check_alive(["a.example.com"], quick=False) == []


def test_futures_exception_recorded_and_survives(monkeypatch, caplog):
    """probe_host 内部未捕获异常（如 DNS 解析抛出）→ 记 warning，其余主机照常"""
    session = FakeSession()
    session.head = lambda url, **kw: FakeResponse(status_code=200, headers={})
    monkeypatch.setattr(alive_mod, "_build_session", lambda: session)

    def flaky(host):
        if host == "bad.example.com":
            raise RuntimeError("resolver exploded")
        return "1.1.1.1"

    monkeypatch.setattr(alive_mod, "cached_dns_resolve", flaky)
    import logging
    with caplog.at_level("WARNING", logger="test_alive"):
        out = alive_mod.check_alive(
            ["bad.example.com", "ok.example.com"], logger=logging.getLogger("test_alive")
        )
    assert [h["host"] for h in out] == ["ok.example.com"]
    assert any("存活检测任务异常" in r.message for r in caplog.records)


def test_progress_and_completion_logs(monkeypatch, caplog):
    """≥20 台时打印进度；结束打印完成统计"""
    session = FakeSession()
    session.head = lambda url, **kw: FakeResponse(status_code=200, headers={})
    monkeypatch.setattr(alive_mod, "_build_session", lambda: session)
    monkeypatch.setattr(alive_mod, "cached_dns_resolve", lambda h: "1.1.1.1")

    import logging
    lg = logging.getLogger("test_alive")
    hosts = [f"h{i:02d}.example.com" for i in range(25)]
    with caplog.at_level("INFO", logger="test_alive"):
        out = alive_mod.check_alive(hosts, logger=lg, quick=False, fetch_title=False)
    assert len(out) == 25
    msgs = [r.message for r in caplog.records]
    assert any("存活检测进度" in m for m in msgs)
    assert any("存活检测完成" in m for m in msgs)
