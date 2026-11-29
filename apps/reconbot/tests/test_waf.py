"""waf 模块单测: 无 requests 路径 + 签名/挑战页/封锁状态 + 父域继承（全程不触网）"""
from __future__ import annotations

import reconbot.modules.waf as waf_mod
from reconbot.modules.waf import WafDetector


class _Resp:
    def __init__(self, status_code: int = 200, headers: dict | None = None, text: str = ""):
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text


class _Session:
    def __init__(self, responses):
        self._responses = list(responses)

    def get(self, url, **kwargs):
        if not self._responses:
            raise RuntimeError("no more scripted responses")
        r = self._responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


class _RateLimiter:
    def __init__(self):
        self.detected = 0
        self.cleared = 0

    def on_waf_detected(self):
        self.detected += 1

    def on_clear(self):
        self.cleared += 1


class _BlockDetector:
    def __init__(self):
        self.blocks = 0
        self.blocked = False

    def is_blocked(self):
        return self.blocked

    def record_block(self):
        self.blocks += 1


def _make_detector(monkeypatch):
    # 让模块认为无 requests，确保 _build_session 返回 None，绝不触网
    monkeypatch.setattr(waf_mod, "HAS_REQUESTS", False)
    return WafDetector(rate_limiter=None, block_detector=None)


def _live(monkeypatch, responses, rl=None, bd=None):
    """注入脚本化 session 的检测器（仍不触网）"""
    monkeypatch.setattr(waf_mod.time, "sleep", lambda s: None)
    d = WafDetector(rate_limiter=rl, block_detector=bd)
    d._session = _Session(responses)
    return d


# ---------- 无 requests 路径 ----------

def test_detect_waf_no_session(monkeypatch):
    d = _make_detector(monkeypatch)
    r = d.detect_waf("https://example.com", host="example.com")
    assert r["waf"] == "None"
    assert r["confidence"] == 0


def test_detect_parent_waf_short_domain(monkeypatch):
    d = _make_detector(monkeypatch)
    r = d.detect_parent_waf("com")
    assert r["waf"] == "None"  # parts < 2 直接返回默认


def test_detect_all_empty(monkeypatch):
    d = _make_detector(monkeypatch)
    assert d.detect_all([], logger=None) == []


def test_detect_parent_waf_cache(monkeypatch):
    d = _make_detector(monkeypatch)
    first = d.detect_parent_waf("example.com")
    second = d.detect_parent_waf("example.com")
    # 第二次应命中父域缓存，confidence 标记为继承
    assert second["confidence"] == waf_mod.WAF_CONFIDENCE_INHERITED
    assert first["waf"] == second["waf"]


# ---------- 签名 / 挑战页 / 封锁 ----------

def test_detect_waf_cloudflare_signature(monkeypatch):
    d = _live(monkeypatch, [_Resp(headers={"server": "cloudflare", "cf-ray": "abc123"})])
    r = d.detect_waf("https://a.example.com", host="a.example.com")
    assert r["waf"] == "Cloudflare"
    assert r["confidence"] > 0
    assert r["blocked"] is False
    assert r["details"]


def test_detect_waf_challenge_page(monkeypatch):
    d = _live(monkeypatch, [_Resp(headers={}, text="Please wait, checking your browser...")])
    r = d.detect_waf("https://a.example.com")
    assert r["waf"] == "Unknown WAF"
    assert r["confidence"] == waf_mod.WAF_CONFIDENCE_LOW
    assert any("挑战页面" in x for x in r["details"])


def test_detect_waf_block_status_triggers_backoff(monkeypatch):
    rl, bd = _RateLimiter(), _BlockDetector()
    d = _live(monkeypatch, [_Resp(status_code=403)], rl, bd)
    r = d.detect_waf("https://a.example.com", host="a.example.com")
    assert r["blocked"] is True
    assert r["waf"] == "Possible WAF"
    assert bd.blocks == 1
    assert rl.detected == 1


def test_detect_waf_clean_calls_on_clear(monkeypatch):
    rl = _RateLimiter()
    d = _live(monkeypatch, [_Resp(status_code=200, headers={})], rl)
    r = d.detect_waf("https://a.example.com")
    assert r["waf"] == "None"
    assert rl.cleared == 1
    assert r["recommended_rate"] == 50


def test_detect_waf_early_return_when_blocked(monkeypatch):
    bd = _BlockDetector()
    bd.blocked = True
    d = _live(monkeypatch, [], bd=bd)
    r = d.detect_waf("https://a.example.com")
    assert r["waf"] == "Blocked"
    assert r["blocked"] is True
    assert r["confidence"] == 100


def test_detect_waf_request_exception(monkeypatch):
    import requests

    d = _live(monkeypatch, [requests.RequestException("boom")])
    r = d.detect_waf("https://a.example.com")
    assert any("请求失败" in x for x in r["details"])


def test_detect_waf_generic_exception(monkeypatch):
    d = _live(monkeypatch, [ValueError("weird")])
    r = d.detect_waf("https://a.example.com")
    assert any("检测异常" in x for x in r["details"])


# ---------- detect_all 父域继承 ----------

def test_detect_all_inherits_parent_waf(monkeypatch):
    d = WafDetector()
    monkeypatch.setattr(waf_mod.time, "sleep", lambda s: None)

    def fake_detect(url, host=None):
        return {
            "url": url, "host": host or "", "waf": "Cloudflare", "confidence": 70,
            "details": [], "blocked": False, "waf_headers": {}, "recommended_rate": 10,
        }

    monkeypatch.setattr(d, "detect_waf", fake_detect)
    hosts = [
        {"host": "a.example.com", "url": "https://a.example.com"},
        {"host": "b.example.com", "url": "https://b.example.com"},
    ]
    out = d.detect_all(hosts, logger=None)
    assert len(out) == 2
    assert all(r["waf"] == "Cloudflare" for r in out)
    assert all(r["confidence"] == waf_mod.WAF_CONFIDENCE_INHERITED for r in out)




def test_detect_all_without_parent_waf_detects_each_host(monkeypatch):
    """父域无 WAF（waf == None）时不得走继承分支，必须逐主机真实检测"""
    d = WafDetector()
    monkeypatch.setattr(waf_mod.time, "sleep", lambda s: None)

    calls: list[str] = []

    def fake_detect(url, host=None):
        calls.append(host or "")
        return {
            "url": url, "host": host or "", "waf": "None", "confidence": 0,
            "details": [], "blocked": False, "waf_headers": {}, "recommended_rate": 50,
        }

    monkeypatch.setattr(d, "detect_waf", fake_detect)
    hosts = [
        {"host": "a.example.com", "url": "https://a.example.com"},
        {"host": "b.example.com", "url": "https://b.example.com"},
    ]
    out = d.detect_all(hosts, logger=None)
    assert len(out) == 2
    assert all(r["waf"] == "None" for r in out)
    # 父域 + 两台主机各检测一次（230-231 行主路径已执行）
    assert "a.example.com" in calls
    assert "b.example.com" in calls
    # 无继承置信度
    assert all(r["confidence"] == 0 for r in out)


def test_detect_all_logs_summary_when_logger_present(monkeypatch, caplog):
    """有 logger 时输出父域探测与完成统计"""
    import logging
    d = WafDetector()
    monkeypatch.setattr(waf_mod.time, "sleep", lambda s: None)

    def fake_detect(url, host=None):
        return {
            "url": url, "host": host or "", "waf": "Cloudflare", "confidence": 70,
            "details": [], "blocked": False, "waf_headers": {}, "recommended_rate": 10,
        }

    monkeypatch.setattr(d, "detect_waf", fake_detect)
    lg = logging.getLogger("test_waf")
    hosts = [{"host": "a.example.com", "url": "https://a.example.com"}]
    with caplog.at_level("INFO", logger="test_waf"):
        d.detect_all(hosts, logger=lg)
    msgs = [r.message for r in caplog.records]
    assert any("WAF 检测: 先检测" in m for m in msgs)
    assert any("[WAF]" in m for m in msgs)
    assert any("WAF 检测完成" in m for m in msgs)
