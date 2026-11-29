"""coverage.py 确定性单元测试（不发请求，直接驱动 build_test_coverage/build_coverage_summary）"""
from reconbot.core.constants import REASON_ENUM, WEB_NOT_TESTED_CLASSES, WEB_TESTED_CLASSES
from reconbot.core.coverage import (
    _extract_detail,
    _extract_result,
    build_coverage_summary,
    build_test_coverage,
)

ALL = {c["class"] for c in WEB_TESTED_CLASSES} | {c["class"] for c in WEB_NOT_TESTED_CLASSES}
TESTED_CLS = {c["class"] for c in WEB_TESTED_CLASSES}


def host(h, url="https://x/", waf="None", blocked=False):
    return {"host": h, "url": url, "waf": waf, "blocked": blocked}


# A: 可达, CORS 命中 + 敏感文件命中(非catch_all)
A_vp = {
    "host": "a.example.com",
    "probed_classes": list(TESTED_CLS),
    "cors": "CORS_REFLECT_ACAC",
    "open_redirect": False,
    "xss": False,
    "sensitive": [".git/HEAD"],
    "leak": False,
    "catch_all": False,
    "redirect_detail": "",
}
# E: 可达, 全阴性 + catch_all 假阳性
E_vp = {
    "host": "e.example.com",
    "probed_classes": list(TESTED_CLS),
    "cors": "CLEAN",
    "open_redirect": False,
    "xss": False,
    "sensitive": [],
    "leak": False,
    "catch_all": True,
    "redirect_detail": "",
}

alive = [
    host("a.example.com"),
    host("b.example.com", url=None),  # 不可达
    host("c.example.com"),  # resume: 前次已测
    host("e.example.com"),
]
vuln_pass = [A_vp, E_vp]
tested_hosts = {"c.example.com"}

cov = build_test_coverage(alive, vuln_pass, tested_hosts=tested_hosts, vulnpass_skipped=False)
cov_nv = build_test_coverage(
    [host("d.example.com")], [], tested_hosts=None, vulnpass_skipped=True
)
allcov = cov + cov_nv


def _get(host):
    return next(c for c in allcov if c["host"] == host)


def test_coverage_count():
    assert len(allcov) == 5


def test_union_is_all_classes_no_overlap():
    for c in allcov:
        tested = {t["class"] for t in c["tested"]}
        not_tested = {n["class"] for n in c["not_tested"]}
        assert tested | not_tested == ALL
        assert not (tested & not_tested)


def test_reason_nonempty_and_in_enum():
    for c in allcov:
        for n in c["not_tested"]:
            assert n.get("reason"), f"{c['host']} {n.get('class')} missing reason"
            assert n["reason"] in REASON_ENUM, f"bad reason {n['reason']}"


def test_a_cors_and_sensitive():
    a = _get("a.example.com")
    a_res = {t["class"]: t["result"] for t in a["tested"]}
    assert a_res.get("CORS") == "CORS_REFLECT_ACAC"
    assert "CORS" in a["results"]
    assert "sensitive-file" in a["results"]


def test_e_catch_all_false_positive():
    e = _get("e.example.com")
    e_sens = next(t for t in e["tested"] if t["class"] == "sensitive-file")
    assert e_sens["result"] == "CATCH_ALL_FALLBACK"


def test_unreachable_all_skipped():
    b = _get("b.example.com")
    assert b["tested"] == []
    assert all(n["reason"] == "skipped_unreachable" for n in b["not_tested"])


def test_resume_host_all_clean():
    c_ = _get("c.example.com")
    assert {t["class"] for t in c_["tested"]} == TESTED_CLS
    assert all(t["result"] == "CLEAN" and "前次" in t["detail"] for t in c_["tested"])


def test_no_vulnpass_not_automated():
    d = next(c for c in cov_nv if c["host"] == "d.example.com")
    assert d["tested"] == []
    for cls in TESTED_CLS:
        reason = next((n["reason"] for n in d["not_tested"] if n["class"] == cls), None)
        assert reason == "not_automated", f"{cls}: {reason}"


def test_summary_self_consistent():
    s = build_coverage_summary(allcov)
    ht = s["hosts_total"]
    for k, v in s["by_class"].items():
        assert v["tested"] + v["not_tested"] == ht, f"class {k}"
    nt_total = sum(len(c["not_tested"]) for c in allcov)
    assert sum(s["untested_reason_breakdown"].values()) == nt_total
    assert s["hosts_with_full_test"] == 3


# ============================================================
# _extract_result / _extract_detail: 判定结论与详情的纯函数分支
# ============================================================

def _res(vp, field):
    return _extract_result(vp, {"class": "x", "field": field})


def test_extract_result_sensitive_catch_all_is_false_positive():
    """命中敏感文件但属 catch-all 兜底页 → FALSE_POSITIVE（误报抑制核心）"""
    vp = {"sensitive": [".git/HEAD"], "catch_all": True}
    assert _res(vp, "sensitive") == "FALSE_POSITIVE"


def test_extract_result_sensitive_clean_when_nothing_hit():
    vp = {"sensitive": [], "catch_all": False}
    assert _res(vp, "sensitive") == "CLEAN"


def test_extract_result_sensitive_joins_hits():
    vp = {"sensitive": [".git/HEAD", ".env"], "catch_all": False}
    assert _res(vp, "sensitive") == ".git/HEAD,.env"


def test_extract_result_sensitive_catch_all_fallback():
    """未命中但兜底页被识别 → CATCH_ALL_FALLBACK（同样是误报抑制）"""
    vp = {"sensitive": [], "catch_all": True}
    assert _res(vp, "sensitive") == "CATCH_ALL_FALLBACK"


def test_extract_result_unknown_field_defaults_clean():
    assert _res({"anything": 1}, "no-such-field") == "CLEAN"


def test_extract_result_cors_passthrough():
    assert _res({"cors": "CORS_ACAC_ONLY"}, "cors") == "CORS_ACAC_ONLY"
    assert _res({}, "cors") == "CLEAN"


def test_extract_result_binary_fields():
    assert _res({"open_redirect": True}, "open_redirect") == "OPEN_REDIRECT"
    assert _res({"open_redirect": False}, "open_redirect") == "CLEAN"
    assert _res({"xss": True}, "xss") == "REFLECTED_XSS"
    assert _res({"xss": False}, "xss") == "CLEAN"
    assert _res({"leak": True}, "leak") == "STACK_TRACE"
    assert _res({"leak": False}, "leak") == "CLEAN"


def test_extract_detail_cors_variants():
    def d(vp):
        return _extract_detail(vp, {"class": "x", "field": "cors"})

    assert d({"cors": "CORS_REFLECT_NO_CREDENTIALS"}) == "反射任意源，但未开启ACAC"
    assert d({"cors": "CORS_ACAC_ONLY"}) == "仅ACAC:true不反射"
    assert d({"cors": "CORS_WILDCARD_ACAC"}) == "ACAO:*+ACAC:true"
    assert d({"cors": "CORS_WHITELIST_OK"}) == "固定白名单"
    assert d({}) == "无CORS头"


def test_extract_detail_open_redirect_falls_back_to_generic():
    """未给 redirect_detail 时回退到通用文案，不留空串"""

    def d(vp):
        return _extract_detail(vp, {"class": "x", "field": "open_redirect"})

    assert d({"open_redirect": True, "redirect_detail": "url=x"}) == "url=x"
    assert d({"open_redirect": True, "redirect_detail": ""}) == "3xx跳转到授权域外"
    assert d({"open_redirect": False}) == "无参数可注入"


def test_extract_detail_sensitive_and_unknown():
    def s(vp):
        return _extract_detail(vp, {"class": "x", "field": "sensitive"})

    assert s({"sensitive": [], "catch_all": False}) == "强签名0命中"
    assert _extract_detail({}, {"class": "x", "field": "nope"}) == ""
