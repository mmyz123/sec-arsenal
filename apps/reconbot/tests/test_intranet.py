"""内网探测单测: 私有 IP 判定 + 回退存活探测（socket 全部 mock，不触网）"""
from __future__ import annotations

import reconbot.modules.intranet as intranet_mod
from reconbot.core.constants import INTRANET_PORTS


def test_detect_intranet_private_ip_direct():
    hosts = [{"host": "a", "ip": "10.0.0.5"}, {"host": "b", "ip": "8.8.8.8"}]
    got = intranet_mod.detect_intranet(hosts, logger=None)
    assert [h["host"] for h in got] == ["a"]
    assert hosts[0]["intranet"] is True
    assert "intranet" not in hosts[1]


def test_detect_intranet_resolves_private(monkeypatch):
    monkeypatch.setattr(intranet_mod, "cached_dns_resolve",
                        lambda h: "192.168.1.9" if h == "internal.example" else "1.1.1.1")
    hosts = [{"host": "internal.example"}, {"host": "public.example"}]
    got = intranet_mod.detect_intranet(hosts, logger=None)
    assert [h["host"] for h in got] == ["internal.example"]
    assert got[0]["ip"] == "192.168.1.9"


def test_detect_intranet_empty():
    assert intranet_mod.detect_intranet([], logger=None) == []


def test_fallback_alive_detects_open_port(monkeypatch):
    port = INTRANET_PORTS[0]

    class _Conn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_conn(addr, timeout=None):
        host = addr[0]
        if host == "10.0.0.1" and addr[1] == port:
            return _Conn()
        raise ConnectionRefusedError

    monkeypatch.setattr(intranet_mod.socket, "create_connection", fake_conn)
    hosts = [{"host": "10.0.0.1", "ip": "10.0.0.1"}, {"host": "10.0.0.2", "ip": "10.0.0.2"}]
    got = intranet_mod.fallback_alive(hosts, logger=None)
    assert [h["host"] for h in got] == ["10.0.0.1"]


def test_fallback_alive_none_open(monkeypatch):
    def fake_conn(addr, timeout=None):
        raise ConnectionRefusedError

    monkeypatch.setattr(intranet_mod.socket, "create_connection", fake_conn)
    assert intranet_mod.fallback_alive([{"host": "x", "ip": "10.0.0.9"}], logger=None) == []


# ---------- 两条判定路径与回退探测异常兜底 ----------

def test_detect_intranet_covers_both_paths_and_logs(monkeypatch, caplog):
    """直接私有 IP 与 DNS 解析后私有各走一条路径；公有 IP 不计入"""
    import logging

    import reconbot.modules.intranet as intranet_mod

    monkey_dns = {
        "b.example.com": "10.0.0.5",
        "c.example.com": "8.8.8.4",
    }
    monkeypatch.setattr(
        intranet_mod, "cached_dns_resolve", lambda h: monkey_dns.get(h)
    )
    hosts = [
        {"host": "a.example.com", "ip": "192.168.1.10"},
        {"host": "b.example.com", "ip": "8.8.8.8"},
        {"host": "c.example.com", "ip": "8.8.4.4"},
    ]
    with caplog.at_level("INFO", logger="test_intra"):
        out = intranet_mod.detect_intranet(
            hosts, logger=logging.getLogger("test_intra")
        )
    assert [h["host"] for h in out] == ["a.example.com", "b.example.com"]
    assert any("内网探测完成: 2/3" in r.message for r in caplog.records)


def test_fallback_alive_appends_reachable_host_and_logs(monkeypatch, caplog):
    import logging

    import reconbot.modules.intranet as intranet_mod

    monkeypatch.setattr(intranet_mod, "cached_dns_resolve", lambda h: "1.2.3.4")

    class _Conn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(
        intranet_mod.socket, "create_connection", lambda *a, **k: _Conn()
    )
    hosts = [{"host": "a.example.com"}]
    with caplog.at_level("INFO", logger="test_intra"):
        out = intranet_mod.fallback_alive(
            hosts, logger=logging.getLogger("test_intra")
        )
    assert out == hosts
    assert any("回退存活探测: 1/1 存活" in r.message for r in caplog.records)


def test_fallback_alive_logs_task_exception_and_summary(monkeypatch, caplog):
    """单台任务异常（DNS 解析抛出）→ warning 并继续，结果为空但仍汇总"""
    import logging

    import reconbot.modules.intranet as intranet_mod

    monkeypatch.setattr(
        intranet_mod, "cached_dns_resolve",
        lambda h: (_ for _ in ()).throw(RuntimeError("resolver down")),
    )
    with caplog.at_level("INFO", logger="test_intra"):
        out = intranet_mod.fallback_alive(
            [{"host": "a.example.com"}, {"host": "b.example.com"}],
            logger=logging.getLogger("test_intra"),
        )
    assert out == []
    msgs = [r.message for r in caplog.records]
    assert any("回退存活探测任务异常" in m for m in msgs)
    assert any("回退存活探测: 0/2 存活" in m for m in msgs)
