"""vulnpass 模块单测: 纯函数 + CORS/XSS/重定向/敏感文件判定 + 退避状态机（全程不触网）"""
from __future__ import annotations

import logging

import pytest

import reconbot.modules.vulnpass as vp_mod
from reconbot.core.constants import (
    CORS_EVIL_ORIGIN,
    CORS_EXTRA_PATHS,
    SENSITIVE_FILE_SIGNATURES,
    VULNPASS_BACKOFF_MAX,
    VULNPASS_FAILURE_THRESHOLD,
    XSS_TEST_PAYLOAD,
)
from reconbot.modules.vulnpass import VulnPass


class _Resp:
    """极简响应，够 _classify_cors / core.http.read_body 读取"""

    def __init__(self, status_code: int = 200, headers: dict | None = None, text: str = ""):
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text

    def iter_content(self, n: int = 8192):
        yield self.text.encode("utf-8", errors="replace")

    def close(self):
        pass


class _ScriptedSession:
    """按顺序吐响应的假 session；元素为 Exception 时抛出"""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls: list[tuple[str, dict]] = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if not self._responses:
            raise RuntimeError("no more scripted responses")
        r = self._responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


@pytest.fixture
def vp(monkeypatch):
    # 冻结时钟 + 屏蔽 sleep，避免 _throttle 真等 0.3s
    monkeypatch.setattr(vp_mod.time, "sleep", lambda s: None)
    monkeypatch.setattr(vp_mod.time, "time", lambda: 1000.0)
    return VulnPass(auth_scope=["example.com"], logger=logging.getLogger("test_vp"))


def _set_session(vp_obj: VulnPass, responses):
    vp_obj._session = _ScriptedSession(responses)


# ---------- 保留的原有测试 ----------

def test_extract_host():
    assert vp_mod.VulnPass._extract_host("http://a.com/path") == "a.com"
    assert vp_mod.VulnPass._extract_host("https://b.com:8443/x") == "b.com"
    assert vp_mod.VulnPass._extract_host("c.com") == "c.com"


def test_hash_body_deterministic():
    assert vp_mod._hash_body("hello") == vp_mod._hash_body("hello")
    assert vp_mod._hash_body("hello") != vp_mod._hash_body("world")


def test_run_empty(monkeypatch):
    monkeypatch.setattr(vp_mod, "HAS_REQUESTS", False)
    v = VulnPass(auth_scope=["example.com"], logger=None)
    assert v.run([]) == []


# ---------- _classify_cors ----------

def test_classify_cors_clean(vp):
    assert vp._classify_cors(_Resp(headers={}), "u", CORS_EVIL_ORIGIN) == "CLEAN"


def test_classify_cors_reflect_with_acac(vp):
    r = _Resp(headers={
        "access-control-allow-origin": CORS_EVIL_ORIGIN,
        "access-control-allow-credentials": "true",
    })
    assert vp._classify_cors(r, "u", CORS_EVIL_ORIGIN) == "CORS_REFLECT_ACAC"


def test_classify_cors_reflect_without_acac(vp):
    """反射任意 Origin 即使不带凭据也是配置错误，不能标成固定白名单"""
    r = _Resp(headers={"access-control-allow-origin": CORS_EVIL_ORIGIN})
    assert vp._classify_cors(r, "u", CORS_EVIL_ORIGIN) == "CORS_REFLECT_NO_CREDENTIALS"


def test_classify_cors_wildcard_with_acac(vp):
    r = _Resp(headers={
        "access-control-allow-origin": "*",
        "access-control-allow-credentials": "true",
    })
    assert vp._classify_cors(r, "u", CORS_EVIL_ORIGIN) == "CORS_WILDCARD_ACAC"


def test_classify_cors_wildcard_without_acac(vp):
    r = _Resp(headers={"access-control-allow-origin": "*"})
    assert vp._classify_cors(r, "u", CORS_EVIL_ORIGIN) == "CORS_WHITELIST_OK"


def test_classify_cors_fixed_origin_with_acac(vp):
    r = _Resp(headers={
        "access-control-allow-origin": "https://trusted.example",
        "access-control-allow-credentials": "true",
    })
    assert vp._classify_cors(r, "u", CORS_EVIL_ORIGIN) == "CORS_ACAC_ONLY"


def test_classify_cors_fixed_origin_without_acac(vp):
    r = _Resp(headers={"access-control-allow-origin": "https://trusted.example"})
    assert vp._classify_cors(r, "u", CORS_EVIL_ORIGIN) == "CORS_WHITELIST_OK"


# ---------- _verify_cors_multi_path ----------

def _reflect():
    return _Resp(headers={
        "access-control-allow-origin": CORS_EVIL_ORIGIN,
        "access-control-allow-credentials": "true",
    })


def test_cors_multipath_passthrough_non_reflect(vp):
    assert vp._verify_cors_multi_path("https://a", "CLEAN", None) == "CLEAN"


def test_cors_multipath_recheck_not_reflect(vp):
    _set_session(vp, [_Resp(headers={})])
    assert vp._verify_cors_multi_path("https://a", "CORS_REFLECT_ACAC", None) == "CORS_ACAC_ONLY"


def test_cors_multipath_confirmed_by_two_paths(vp):
    # recheck 根反射 + 第一条额外路径反射 → 2 个路径 → 确认
    _set_session(vp, [_reflect(), _reflect()] + [_Resp(headers={})] * (len(CORS_EXTRA_PATHS) - 1))
    assert vp._verify_cors_multi_path("https://a", "CORS_REFLECT_ACAC", None) == "CORS_REFLECT_ACAC"


def test_cors_multipath_root_only_reflect_downgraded(vp):
    # recheck 根反射，但额外路径都不反射 → 保守降级
    _set_session(vp, [_reflect()] + [_Resp(headers={})] * len(CORS_EXTRA_PATHS))
    assert vp._verify_cors_multi_path("https://a", "CORS_REFLECT_ACAC", None) == "CORS_ACAC_ONLY"


# ---------- _match_leak ----------

def test_match_leak_traceback(vp):
    assert vp._match_leak("Traceback (most recent call last):") is True


def test_match_leak_path_disclosure(vp):
    assert vp._match_leak("Warning at /var/www/html/index.php") is True


def test_match_leak_clean(vp):
    assert vp._match_leak("<html>all good</html>") is False


def test_match_leak_empty(vp):
    assert vp._match_leak("") is False


# ---------- _check_reflected_xss ----------

def test_xss_reflected_raw(vp):
    _set_session(vp, [_Resp(headers={"content-type": "text/html"}, text=f"<p>{XSS_TEST_PAYLOAD}</p>")])
    assert vp._check_reflected_xss("https://a.example.com") == (True, True)


def test_xss_not_html_content_type(vp):
    _set_session(vp, [_Resp(headers={"content-type": "application/json"}, text=XSS_TEST_PAYLOAD)])
    # 请求成功发出，因此该类算"已测"，只是未命中
    assert vp._check_reflected_xss("https://a.example.com") == (False, True)


def test_xss_encoded_not_counted(vp):
    _set_session(vp, [_Resp(headers={"content-type": "text/html"},
                          text="&lt;script&gt;alert(1)&lt;/script&gt;")])
    assert vp._check_reflected_xss("https://a.example.com") == (False, True)


def test_xss_no_response(vp):
    _set_session(vp, [RuntimeError("boom")])
    # 无任何响应 → 该类不能算已测
    assert vp._check_reflected_xss("https://a.example.com") == (False, False)


# ---------- _check_open_redirect ----------

def test_open_redirect_external_location(vp):
    """Location 必须真正指向注入的测试域，才证明参数可控"""
    _set_session(vp, [_Resp(status_code=302,
                            headers={"location": "https://evil.example.net/x"})])
    hit, detail, tested = vp._check_open_redirect("https://a.example.com")
    assert hit is True
    assert "redirect" in detail
    assert tested is True


def test_open_redirect_fixed_external_redirect_is_not_reported(vp):
    """站点固定跳转到外部 IdP 不属于开放重定向（此前会误报）"""
    _set_session(vp, [_Resp(status_code=302,
                            headers={"location": "https://accounts.google.com/login"})])
    hit, _, tested = vp._check_open_redirect("https://a.example.com")
    assert hit is False
    assert tested is True


def test_open_redirect_in_scope_not_reported(vp):
    _set_session(vp, [_Resp(status_code=302, headers={"location": "https://example.com/login"})])
    hit, _, _ = vp._check_open_redirect("https://a.example.com")
    assert hit is False


def test_open_redirect_no_3xx(vp):
    _set_session(vp, [_Resp(status_code=200, headers={"location": "https://evil.example.com"})])
    assert vp._check_open_redirect("https://a.example.com")[0] is False


def test_open_redirect_all_requests_failed_not_tested(vp):
    _set_session(vp, [RuntimeError("boom")] * 10)
    hit, _, tested = vp._check_open_redirect("https://a.example.com")
    assert hit is False
    assert tested is False


# ---------- _check_sensitive_files ----------

def test_sensitive_files_catch_all_excluded(vp):
    root = "<html>same page</html>"
    root_hash = vp_mod._hash_body(root)
    _set_session(vp, [_Resp(text=root)] * len(SENSITIVE_FILE_SIGNATURES))
    hits, catch_all, tested = vp._check_sensitive_files("https://a", root, root_hash)
    assert catch_all is True
    assert hits == []
    assert tested is True


def test_sensitive_files_git_head_hit(vp):
    n = len(SENSITIVE_FILE_SIGNATURES)
    responses = [
        _Resp(status_code=200, headers={"content-type": "text/plain"}, text="ref: refs/heads/main"),
        *[_Resp(status_code=404, text="") for _ in range(n - 1)],
    ]
    _set_session(vp, responses)
    hits, catch_all, tested = vp._check_sensitive_files("https://a", "different root", "root-hash")
    assert hits == ["/.git/HEAD"]
    assert catch_all is False
    assert tested is True


def test_sensitive_files_all_requests_failed_not_tested(vp):
    _set_session(vp, [RuntimeError("boom")] * len(SENSITIVE_FILE_SIGNATURES))
    hits, catch_all, tested = vp._check_sensitive_files("https://a", "root", "root-hash")
    assert (hits, catch_all, tested) == ([], False, False)


# ---------- _probe_host 编排 ----------

def test_probe_host_records_all_classes(vp, monkeypatch):
    _set_session(vp, [_Resp(headers={"content-type": "text/html"}, text="<html>root</html>")])
    monkeypatch.setattr(vp, "_check_sensitive_files", lambda *a: ([], False, True))
    monkeypatch.setattr(vp, "_check_open_redirect", lambda *a: (False, "", True))
    monkeypatch.setattr(vp, "_check_reflected_xss", lambda *a: (False, True))
    r = vp._probe_host("a.example.com", "https://a.example.com", {})
    assert set(r["probed_classes"]) == {
        "stack-trace", "CORS", "sensitive-file", "open-redirect", "reflected-xss"
    }


def test_probe_host_only_marks_classes_that_got_responses(vp, monkeypatch):
    """三类探测全部请求失败时，不得把它们标成已测（未测 ≠ 安全）"""
    _set_session(vp, [_Resp(headers={}, text="<html>root</html>")])
    monkeypatch.setattr(vp, "_check_sensitive_files", lambda *a: ([], False, False))
    monkeypatch.setattr(vp, "_check_open_redirect", lambda *a: (False, "", False))
    monkeypatch.setattr(vp, "_check_reflected_xss", lambda *a: (False, False))
    r = vp._probe_host("a.example.com", "https://a.example.com", {})
    assert set(r["probed_classes"]) == {"stack-trace", "CORS"}


def test_probe_host_root_failure_marks_nothing_probed(vp):
    _set_session(vp, [RuntimeError("boom")])
    r = vp._probe_host("a", "https://a", {})
    assert r["probed_classes"] == []


# ---------- run() 跳过逻辑 ----------

def test_run_skips_unreachable_and_blocked(vp, monkeypatch):
    probed: list[str] = []
    monkeypatch.setattr(vp, "_probe_host", lambda h, u, hi: probed.append(h) or {"host": h})
    hosts = [
        {"host": "a", "url": "https://a"},
        {"host": "b", "url": ""},
        {"host": "c", "url": "https://c", "waf": "Blocked"},
        {"host": "d", "url": "https://d", "blocked": True},
    ]
    out = vp.run(hosts)
    assert probed == ["a"]
    assert len(out) == 1


def test_run_concurrent_sorted_and_callback_per_host(vp):
    """并发只影响执行顺序；结果与回调必须覆盖所有主机且最终有序"""
    vp.concurrency = 4
    vp._probe_host = lambda host, url, hi: {"host": host, "url": url, "probed_classes": []}
    seen: list[str] = []
    hosts = [
        {"host": f"h{i}.example.com", "url": f"https://h{i}.example.com"}
        for i in range(9)
    ]
    out = vp.run(hosts, on_result=lambda r: seen.append(r["host"]))
    assert [r["host"] for r in out] == sorted(h["host"] for h in hosts)
    assert sorted(seen) == sorted(h["host"] for h in hosts)


def test_get_returns_none_when_blocked(vp):
    class _BD:
        def is_blocked(self):
            return True

    vp.block_detector = _BD()
    assert vp._get("https://a") is None


# ---------- 退避状态机 ----------

def test_backoff_grows_after_threshold(vp):
    # 达到阈值当次 +0.5，之后每次失败继续 +0.5
    for _ in range(VULNPASS_FAILURE_THRESHOLD):
        vp._on_failure()
    assert vp._current_backoff == pytest.approx(0.5)
    vp._on_failure()
    assert vp._current_backoff == pytest.approx(1.0)
    vp._on_failure()
    assert vp._current_backoff == pytest.approx(1.5)


def test_backoff_capped_at_max(vp):
    for _ in range(VULNPASS_FAILURE_THRESHOLD * 20):
        vp._on_failure()
    assert vp._current_backoff == pytest.approx(VULNPASS_BACKOFF_MAX)


def test_success_resets_backoff(vp):
    for _ in range(VULNPASS_FAILURE_THRESHOLD):
        vp._on_failure()
    vp._on_success()
    assert vp._current_backoff == 0.0
    assert vp._consecutive_failures == 0




# ---------- _probe_host 主流程中的 CORS 复核调用点 ----------

def _cors_reflect_resp():
    """反射 evil Origin 且带凭据的响应（根判定会是 CORS_REFLECT_ACAC）"""
    return _Resp(headers={
        "access-control-allow-origin": CORS_EVIL_ORIGIN,
        "access-control-allow-credentials": "true",
    }, text="<html>root</html>")


def test_probe_host_invokes_cors_multipath_recheck(vp, monkeypatch):
    """根判定为反射时必须走双源多路径复核，而非直接采信根判定"""
    # 排布: 根 + recheck + 4 条 extra path（首条也反射 → 2 路径确认）
    _set_session(vp, [_cors_reflect_resp(), _cors_reflect_resp(), _reflect()] +
                 [_Resp(headers={})] * (len(CORS_EXTRA_PATHS) - 1))
    monkeypatch.setattr(vp, "_check_sensitive_files", lambda *a: ([], False, True))
    monkeypatch.setattr(vp, "_check_open_redirect", lambda *a: (False, "", True))
    monkeypatch.setattr(vp, "_check_reflected_xss", lambda *a: (False, True))
    r = vp._probe_host("a.example.com", "https://a.example.com", {})
    # 结果来自复核（≥2 路径反射）→ 确认
    assert r["cors"] == "CORS_REFLECT_ACAC"
    # 确实发出了根 + recheck + extra 的多次请求（双源法实证）
    assert len(vp._session.calls) >= 3


def test_probe_host_cors_recheck_downgrades_when_extras_not_reflect(vp, monkeypatch):
    """根反射但额外路径全不反射 → 保守降级 ACAC_ONLY（不误标可利用）"""
    # 根反射 + recheck 反射，但 4 条 extra 全部无 CORS 头
    _set_session(vp, [_cors_reflect_resp(), _cors_reflect_resp()] +
                 [_Resp(headers={})] * len(CORS_EXTRA_PATHS))
    monkeypatch.setattr(vp, "_check_sensitive_files", lambda *a: ([], False, True))
    monkeypatch.setattr(vp, "_check_open_redirect", lambda *a: (False, "", True))
    monkeypatch.setattr(vp, "_check_reflected_xss", lambda *a: (False, True))
    r = vp._probe_host("a.example.com", "https://a.example.com", {})
    assert r["cors"] == "CORS_ACAC_ONLY"


def test_probe_host_cors_root_not_reflect_skips_recheck(vp, monkeypatch):
    """根无 CORS 头 → 不触发复核，直接落 CLEAN（走 else 分支）"""
    _set_session(vp, [_Resp(headers={}, text="<html>root</html>")])
    monkeypatch.setattr(vp, "_check_sensitive_files", lambda *a: ([], False, True))
    monkeypatch.setattr(vp, "_check_open_redirect", lambda *a: (False, "", True))
    monkeypatch.setattr(vp, "_check_reflected_xss", lambda *a: (False, True))
    r = vp._probe_host("a.example.com", "https://a.example.com", {})
    assert r["cors"] == "CLEAN"
    # 只发了根请求，没有为复核追加请求
    assert len(vp._session.calls) == 1


# ---------- catch_all 抑制 leak 误报 ----------

def test_probe_host_catch_all_suppresses_leak(vp, monkeypatch):
    """catch-all 兜底页里的"栈帧"是壳页假象 → leak 必须被重置为 False"""
    # 根 body 含栈帧特征（先判 leak=True），随后 catch_all 确认
    _set_session(vp, [_Resp(headers={}, text="Traceback (most recent call last): foo")])
    monkeypatch.setattr(vp, "_check_sensitive_files", lambda *a: ([], True, True))
    monkeypatch.setattr(vp, "_check_open_redirect", lambda *a: (False, "", True))
    monkeypatch.setattr(vp, "_check_reflected_xss", lambda *a: (False, True))
    r = vp._probe_host("a.example.com", "https://a.example.com", {})
    assert r["catch_all"] is True
    assert r["leak"] is False


# ---------- 复核链路的失败守卫 ----------

def test_cors_multipath_recheck_request_fails_returns_clean(vp):
    """复核请求本身失败 → 不能沿用根的反射判定（避免假阳性），落 CLEAN"""
    # 直接调本函数，脚本首个响应即 recheck；让它失败 → _get 返回 None
    _set_session(vp, [RuntimeError("recheck timeout")])
    assert vp._verify_cors_multi_path("https://a", "CORS_REFLECT_ACAC", None) == "CLEAN"


def test_cors_multipath_extra_path_failure_skips_and_counts(vp):
    """某条额外路径请求失败 → 跳过该路径，不因此判失败"""
    # recheck 反射 + 第一条 extra 反射，其余路径无响应（session 耗尽 → None）
    _set_session(vp, [_reflect(), _reflect()])
    assert vp._verify_cors_multi_path("https://a", "CORS_REFLECT_ACAC", None) == "CORS_REFLECT_ACAC"


# ---------- _get 的早退与限速钩子 ----------

def test_get_returns_none_without_session(vp):
    vp._session = None
    assert vp._get("https://a.example.com") is None


def test_get_waits_on_rate_limiter(vp):
    waited: list[bool] = []

    class _RL:
        def wait_if_needed(self):
            waited.append(True)

    vp.rate_limiter = _RL()
    _set_session(vp, [_Resp(headers={})])
    assert vp._get("https://a.example.com") is not None
    assert waited == [True]


# ---------- 作用域内跳转不算开放重定向 ----------

def test_open_redirect_to_authorized_scope_not_reported(vp):
    """重定向目标落在授权域内 → 不报开放重定向（防误报的内层判断）"""
    vp2 = VulnPass(auth_scope=["example.net"], logger=logging.getLogger("test_vp"))
    _set_session(vp2, [_Resp(status_code=302,
                             headers={"location": "https://evil.example.net/x"})])
    hit, _, tested = vp2._check_open_redirect("https://a.example.net")
    assert hit is False
    assert tested is True


def test_extract_host_empty_returns_empty():
    assert VulnPass._extract_host("") == ""
    assert VulnPass._extract_host("   ") == ""
