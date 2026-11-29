"""扫描完整性校验 validate_scan_results 单元测试（此前 0% 覆盖）"""
from __future__ import annotations

from reconbot.core.validator import validate_scan_results


def _good_data():
    return {
        "subdomains": ["a.example.com", "b.example.com"],
        "alive_hosts": [{"host": "a.example.com"}],
        "subdomain_sources": {"crtsh": ["a.example.com"], "dnsrecon": ["a.example.com"]},
        "per_domain_sources": {"example.com": {"crtsh": ["a.example.com"], "dnsrecon": ["a.example.com"]}},
        "related_domains": {"example.com": "自有"},
    }


def test_empty_data_fails_source_check():
    r = validate_scan_results({})
    assert r["passed"] is False
    assert len(r["checks"]) == 4
    assert any("全局有效枚举源" in w for w in r["warnings"])


def test_good_data_passes():
    r = validate_scan_results(_good_data())
    assert r["passed"] is True
    assert r["warnings"] == []
    assert r["errors"] == []


def test_single_source_warns():
    d = _good_data()
    d["subdomain_sources"] = {"crtsh": ["a.example.com"]}  # 仅 1 个有效源
    r = validate_scan_results(d)
    assert r["passed"] is False
    assert any("全局有效枚举源" in w for w in r["warnings"])


def test_per_domain_single_source_warns():
    d = _good_data()
    d["per_domain_sources"] = {"example.com": {"crtsh": ["a.example.com"], "dnsrecon": []}}
    r = validate_scan_results(d)
    assert r["passed"] is False
    assert any("example.com" in w for w in r["warnings"])


def test_alive_check_warns_when_subdomains_but_none_alive():
    d = _good_data()
    d["alive_hosts"] = []
    r = validate_scan_results(d)
    # 存活不足只告警，不影响 passed（passed 仅由源数量类决定）
    assert any("存活校验" in w for w in r["warnings"])


def test_alive_check_ok_when_no_subdomains():
    d = _good_data()
    d["subdomains"] = []
    d["alive_hosts"] = []
    r = validate_scan_results(d)
    assert not any("存活校验" in w for w in r["warnings"])


def test_missing_related_domains_warns():
    d = _good_data()
    d["related_domains"] = {}
    r = validate_scan_results(d)
    assert any("关联域名归属表" in w for w in r["warnings"])
