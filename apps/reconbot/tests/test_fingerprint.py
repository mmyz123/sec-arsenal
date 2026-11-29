"""fingerprint 模块单测: 无 requests 透传 + 头/正文/生成器识别（全程不触网）"""
from __future__ import annotations

import reconbot.modules.fingerprint as fp_mod
from reconbot.modules.fingerprint import Fingerprinter


class _Resp:
    def __init__(self, headers: dict | None = None, text: str = ""):
        self.headers = headers or {}
        self.text = text


class _Session:
    def __init__(self, mapping: dict):
        self.mapping = mapping

    def get(self, url, **kwargs):
        v = self.mapping.get(url)
        if isinstance(v, Exception):
            raise v
        if v is None:
            raise RuntimeError(f"no scripted response for {url}")
        return v


def _make(monkeypatch):
    monkeypatch.setattr(fp_mod, "HAS_REQUESTS", False)
    return Fingerprinter()


def _live(mapping):
    f = Fingerprinter()
    f._session = _Session(mapping)
    return f


# ---------- 无 requests 路径 ----------

def test_fingerprint_no_session_passthrough(monkeypatch):
    f = _make(monkeypatch)
    host_info = {"host": "a.com", "url": "https://a.com", "tech": []}
    out = f.fingerprint_host(host_info)
    assert out is host_info
    assert out["tech"] == []


def test_fingerprint_all_empty(monkeypatch):
    f = _make(monkeypatch)
    assert f.fingerprint_all([], logger=None) == []


# ---------- 真实识别逻辑 ----------

def test_fingerprint_server_header():
    f = _live({"https://a.com": _Resp(headers={"server": "nginx/1.24"})})
    out = f.fingerprint_host({"host": "a.com", "url": "https://a.com"})
    assert "nginx" in out["tech"]


def test_fingerprint_body_pattern():
    f = _live({"https://a.com": _Resp(headers={}, text="<link href='/wp-content/themes/x.css'>")})
    out = f.fingerprint_host({"host": "a.com", "url": "https://a.com"})
    assert "WordPress" in out["tech"]


def test_fingerprint_x_generator():
    f = _live({"https://a.com": _Resp(headers={"x-generator": "WordPress 6.4"})})
    out = f.fingerprint_host({"host": "a.com", "url": "https://a.com"})
    assert "WordPress" in out["tech"]


def test_fingerprint_no_signals_empty_tech():
    f = _live({"https://a.com": _Resp(headers={}, text="<html>plain</html>")})
    out = f.fingerprint_host({"host": "a.com", "url": "https://a.com"})
    assert out["tech"] == []


def test_fingerprint_request_exception_degrades():
    f = _live({"https://a.com": RuntimeError("boom")})
    out = f.fingerprint_host({"host": "a.com", "url": "https://a.com"})
    assert out["tech"] == []


def test_fingerprint_backfills_title_from_body():
    """存活阶段跳过 title GET 时，由指纹阶段用已下载正文回填"""
    f = _live({"https://a.com": _Resp(headers={}, text="<title>Admin Console</title>")})
    out = f.fingerprint_host({"host": "a.com", "url": "https://a.com"})
    assert out["title"] == "Admin Console"


def test_fingerprint_keeps_existing_title():
    f = _live({"https://a.com": _Resp(headers={}, text="<title>New</title>")})
    out = f.fingerprint_host({"host": "a.com", "url": "https://a.com", "title": "Old"})
    assert out["title"] == "Old"


def test_fingerprint_all_mixed_hosts():
    f = _live({
        "https://a.com": _Resp(headers={"server": "nginx"}),
        "https://b.com": RuntimeError("boom"),
    })
    hosts = [{"host": "a.com", "url": "https://a.com"}, {"host": "b.com", "url": "https://b.com"}]
    out = f.fingerprint_all(hosts, logger=None)
    assert len(out) == 2
    by_host = {h["host"]: h for h in out}
    assert "nginx" in by_host["a.com"]["tech"]
    assert by_host["b.com"]["tech"] == []


# ---------- generator 与服务端软件关键词（FINGERPRINT_KEYWORDS 分支） ----------

def test_fingerprint_x_generator_service_keyword():
    """x-generator 含服务端软件名（非 CMS 名）→ 走 FINGERPRINT_KEYWORDS 分支"""
    f = _live({"https://a.com": _Resp(headers={"x-generator": "nginx/1.24"})})
    out = f.fingerprint_host({"host": "a.com", "url": "https://a.com"})
    assert "nginx" in out["tech"]


def test_fingerprint_generator_tech_body_pattern_name():
    """generator 直接含 CMS 名（与服务端关键词不同分支）"""
    f = _live({"https://a.com": _Resp(headers={"x-generator": "WordPress 6.4"})})
    out = f.fingerprint_host({"host": "a.com", "url": "https://a.com"})
    assert "WordPress" in out["tech"]


# ---------- 请求类异常走 RequestException 分支 ----------

def test_fingerprint_request_exception_specific_branch(monkeypatch):
    """requests.RequestException（非 RuntimeError）→ debug 分支，仍回填 tech"""
    import requests

    f = _live({"https://a.com": requests.ConnectionError("conn refused")})
    out = f.fingerprint_host({"host": "a.com", "url": "https://a.com"})
    assert out["tech"] == []


# ---------- fingerprint_all: 并发异常兜底 + 完成日志 ----------

def test_fingerprint_all_survives_one_task_raising(monkeypatch, caplog):
    """单台任务抛异常 → 记 warning 并保留该主机，其余照常收集"""
    import logging
    f = _make(monkeypatch)

    def boom(host):
        raise RuntimeError("task exploded")

    monkeypatch.setattr(f, "fingerprint_host", boom)
    lg = logging.getLogger("test_fp")
    with caplog.at_level("WARNING", logger="test_fp"):
        out = f.fingerprint_all(
            [{"host": "a.com"}, {"host": "b.com"}], logger=lg
        )
    assert len(out) == 2
    assert any("指纹识别任务异常" in r.message for r in caplog.records)


def test_fingerprint_all_logs_completion(monkeypatch, caplog):
    f = _make(monkeypatch)
    import logging
    lg = logging.getLogger("test_fp")
    with caplog.at_level("INFO", logger="test_fp"):
        out = f.fingerprint_all(
            [{"host": "a.com", "tech": ["nginx"]}, {"host": "b.com"}], logger=lg
        )
    assert len(out) == 2
    msgs = [r.message for r in caplog.records]
    assert any("指纹识别完成" in m for m in msgs)
