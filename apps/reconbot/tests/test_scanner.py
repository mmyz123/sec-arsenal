"""Scanner 编排与 O6 Phase4/5 并行路径单元测试（此前 0% 覆盖）

重点锁定 O6 的三条契约:
1. opt-in 并行: 指纹与端口写同一批 dict 的不同键，互不丢失
2. 封锁兜底: 已检测到 WAF 封锁时退回串行，遵循退避策略
3. run() 路由: 默认串行逐字节一致，仅 parallel_phases=True 走并行
"""
from __future__ import annotations

import logging

import pytest

from reconbot.core.scanner import Scanner

logger = logging.getLogger("test_scanner")
logger.addHandler(logging.NullHandler())  # 有 handler → setup_logger 幂等守卫直接返回


def _make(**kw):
    kw.setdefault("logger", logger)
    return Scanner(auth_scope=["example.com"], **kw)


class _FakeFingerprinter:
    """写 tech 键，记录调用次数"""

    calls = 0

    def fingerprint_all(self, hosts, lg=None):
        type(self).calls += 1
        for h in hosts:
            h["tech"] = ["FakeTech"]
        return hosts


class _FakePortScanner:
    """写 ports 键，记录调用次数"""

    calls = 0

    def __init__(self, tools_info=None, lg=None):
        pass

    def scan_all(self, hosts):
        type(self).calls += 1
        for h in hosts:
            h["ports"] = [80, 443]
        return hosts


@pytest.fixture
def fake_probes(monkeypatch):
    _FakeFingerprinter.calls = 0
    _FakePortScanner.calls = 0
    monkeypatch.setattr("reconbot.core.scanner.Fingerprinter", _FakeFingerprinter)
    monkeypatch.setattr("reconbot.core.scanner.PortScanner", _FakePortScanner)
    return _FakeFingerprinter, _FakePortScanner


@pytest.fixture
def scanner():
    s = _make(skip_waf=True, skip_vulnpass=True, skip_fingerprint=False, skip_portscan=False)
    s.data["alive_hosts"] = [
        {"host": "a.example.com", "url": "https://a.example.com"},
        {"host": "b.example.com", "url": "https://b.example.com"},
    ]
    return s


# ---------- O6 并行路径 ----------

def test_parallel_writes_disjoint_keys_no_loss(scanner, fake_probes, monkeypatch):
    """两阶段写同一批 dict 的不同键: 两个键都必须存在（无丢失更新）"""
    monkeypatch.setattr(scanner, "_phase_6_classify", lambda: None)
    scanner._phases_4_5_parallel()

    fp, ps = fake_probes
    assert fp.calls == 1
    assert ps.calls == 1
    for h in scanner.data["alive_hosts"]:
        assert h["tech"] == ["FakeTech"]
        assert h["ports"] == [80, 443]


def test_parallel_falls_back_to_serial_when_blocked(scanner, fake_probes, monkeypatch):
    """封锁冷却中: 退回串行，且不创建并行任务"""
    for _ in range(5):
        scanner.block_detector.record_block()  # 触发封锁（真实时间，冷却 30s）
    assert scanner.block_detector.is_blocked() is True

    serial4 = []
    serial5 = []
    monkeypatch.setattr(scanner, "_phase_4_fingerprint", lambda: serial4.append(1))
    monkeypatch.setattr(scanner, "_phase_5_portscan", lambda: serial5.append(1))

    scanner._phases_4_5_parallel()
    assert serial4 == [1] and serial5 == [1]
    assert _FakeFingerprinter.calls == 0  # 未走并行分支
    assert _FakePortScanner.calls == 0


def test_parallel_noop_when_no_alive_hosts(scanner, fake_probes):
    scanner.data["alive_hosts"] = []
    scanner._phases_4_5_parallel()
    assert _FakeFingerprinter.calls == 0
    assert _FakePortScanner.calls == 0


# ---------- run() 路由 ----------

def _patch_all_phases(s, monkeypatch):
    called: list[str] = []
    for name in (
        "_phase_0_tools",
        "_phase_1_subdomains",
        "_phase_2_alive",
        "_phase_3_waf",
        "_phase_4_fingerprint",
        "_phase_5_portscan",
        "_phases_4_5_parallel",
        "_phase_6_classify",
        "_phase_7_vulnpass",
        "_phase_8_report",
    ):
        # B023: 必须用默认参数绑定循环变量，否则闭包在调用时会读到循环末尾的 name
        monkeypatch.setattr(s, name, lambda *a, n=name: called.append(n))
    return called


def test_run_default_is_serial(scanner, monkeypatch):
    called = _patch_all_phases(scanner, monkeypatch)
    scanner.parallel_phases = False
    scanner.run()
    assert "_phase_4_fingerprint" in called
    assert "_phase_5_portscan" in called
    assert "_phases_4_5_parallel" not in called


def test_run_parallel_opt_in(scanner, monkeypatch):
    called = _patch_all_phases(scanner, monkeypatch)
    scanner.parallel_phases = True
    scanner.run()
    assert "_phases_4_5_parallel" in called
    assert "_phase_4_fingerprint" not in called  # 并行路径不单独调串行阶段
    assert "_phase_5_portscan" not in called


def test_run_parallel_ignored_when_both_skipped(scanner, monkeypatch):
    """两端都 skip 时并行无意义，必须退回串行分支（且什么都不跑）"""
    s = _make(logger=logger, skip_waf=True, skip_vulnpass=True,
              skip_fingerprint=True, skip_portscan=True, parallel_phases=True)
    called = _patch_all_phases(s, monkeypatch)
    s.run()
    assert "_phases_4_5_parallel" not in called
    assert "_phase_4_fingerprint" not in called
    assert "_phase_5_portscan" not in called


def test_run_skip_waf_skips_phase3(scanner, monkeypatch):
    called = _patch_all_phases(scanner, monkeypatch)
    scanner.skip_waf = True
    scanner.run()
    assert "_phase_3_waf" not in called


def test_run_calls_phase7_when_not_skipped(monkeypatch):
    """skip_vulnpass=False 时 Phase 7 必须被调用（锁定 _patch_all_phases 记录器对 phase_7 生效）"""
    s = _make(logger=logger, skip_waf=True, skip_vulnpass=False)
    called = _patch_all_phases(s, monkeypatch)
    s.run()
    assert "_phase_7_vulnpass" in called


def test_data_initial_shape(scanner):
    """编排器初始 data 必须带齐下游依赖的键"""
    for key in ("subdomains", "alive_hosts", "waf_results", "test_coverage", "coverage_summary"):
        assert key in scanner.data
    assert scanner.data["quick_mode"] is False


# ---------- 幂等与中断收尾 ----------

def test_classify_is_idempotent(scanner):
    """重复调用 Phase 6 不得让同一主机被重复收录（中断收尾会重跑）"""
    scanner.data["alive_hosts"] = [
        {"host": "api.example.com"},
        {"host": "x.example.com"},
    ]
    scanner._phase_6_classify()
    n1 = len(scanner.data["high_value"]) + len(scanner.data["low_value"])
    scanner._phase_6_classify()
    n2 = len(scanner.data["high_value"]) + len(scanner.data["low_value"])
    assert n1 == n2 == 2


def test_finish_partial_report_skips_completed(scanner, monkeypatch):
    calls: list[int] = []
    monkeypatch.setattr(scanner, "_phase_6_classify", lambda: calls.append(6))
    monkeypatch.setattr(scanner, "_phase_7_vulnpass", lambda *a: calls.append(7))
    monkeypatch.setattr(scanner, "_phase_8_report", lambda *a: calls.append(8))
    scanner._phase6_done = True
    scanner._phase7_done = True
    scanner._phase8_done = False
    scanner.finish_partial_report(1.5)
    assert calls == [8]  # 只补跑未完成的 Phase 8


def test_finish_partial_report_never_resumes_probing(scanner, monkeypatch):
    """Ctrl-C 后只能收尾分类+出报告，不得再启动 Phase 7 发包"""
    calls: list[int] = []
    monkeypatch.setattr(scanner, "_phase_6_classify", lambda: calls.append(6))
    monkeypatch.setattr(scanner, "_phase_7_vulnpass", lambda *a: calls.append(7))
    monkeypatch.setattr(scanner, "_phase_8_report", lambda *a: calls.append(8))
    scanner.skip_vulnpass = False
    scanner.finish_partial_report(2.0)
    assert calls == [6, 8]


def test_finish_partial_report_respects_skip_vulnpass(scanner, monkeypatch):
    calls: list[int] = []
    monkeypatch.setattr(scanner, "_phase_6_classify", lambda: calls.append(6))
    monkeypatch.setattr(scanner, "_phase_7_vulnpass", lambda *a: calls.append(7))
    monkeypatch.setattr(scanner, "_phase_8_report", lambda *a: calls.append(8))
    scanner.skip_vulnpass = True
    scanner.finish_partial_report(2.0)
    assert calls == [6, 8]


def test_phase8_reuses_validation_on_rerun(tmp_path):
    """Phase 8 重跑必须复用已有 validation，不能拿已裁掉 sources 的 data 重新校验"""
    s = _make(
        logger=logger, output_dir=str(tmp_path),
        skip_waf=True, skip_vulnpass=True, skip_fingerprint=True, skip_portscan=True,
    )
    s.data["subdomains"] = ["a.example.com", "b.example.com"]
    s.data["alive_hosts"] = [{"host": "a.example.com", "status_code": 200}]
    s.data["subdomain_sources"] = {
        "crtsh": ["a.example.com"], "dnsrecon": ["a.example.com"],
    }
    s.data["per_domain_sources"] = {
        "example.com": {"crtsh": ["a.example.com"], "dnsrecon": ["a.example.com"]},
    }
    s._phase_8_report(1.0)
    assert s.data["validation"]["passed"] is True
    # 第一次已裁掉 sources；重跑不得误报"源数量不足"
    s._phase_8_report(1.0)
    assert s.data["validation"]["passed"] is True


# ---------- Phase 0-5 编排 ----------

def test_phase0_tools_populates_data(scanner, monkeypatch):
    monkeypatch.setattr(
        "reconbot.core.scanner.check_tools_print",
        lambda lg: {"subfinder": {"available": True, "cmd": "subfinder"}},
    )
    scanner._phase_0_tools()
    assert scanner.data["tools"]["subfinder"]["available"] is True
    assert scanner.tools_info["subfinder"]["cmd"] == "subfinder"


class _FakeEnumerator:
    def __init__(self, domain, tools, logger=None, quick=False):
        self.domain = domain

    def enumerate(self):
        return [f"a.{self.domain}", f"b.{self.domain}"]

    def get_source_results(self):
        return {"subfinder": [f"a.{self.domain}"], "crt.sh": []}


def test_phase1_aggregates_sources(scanner, monkeypatch):
    monkeypatch.setattr("reconbot.core.scanner.SubdomainEnumerator", _FakeEnumerator)
    scanner.auth_scope = ["example.com"]
    scanner._phase_1_subdomains()
    assert scanner.data["subdomains"] == ["a.example.com", "b.example.com"]
    # 只有非空源计入 source_count
    assert scanner.data["source_count"] == 1
    assert scanner.data["subdomain_sources"] == {"subfinder": ["a.example.com"], "crt.sh": []}
    assert set(scanner.data["per_domain_sources"]) == {"example.com"}


def test_phase1_strips_wildcard_prefix(scanner, monkeypatch):
    monkeypatch.setattr("reconbot.core.scanner.SubdomainEnumerator", _FakeEnumerator)
    scanner.auth_scope = ["*.example.com"]
    scanner._phase_1_subdomains()
    assert "example.com" in scanner.data["per_domain_sources"]
    assert "*.example.com" not in scanner.data["per_domain_sources"]


def test_phase2_adds_scheme_and_checked_at(scanner, monkeypatch):
    monkeypatch.setattr(
        "reconbot.core.scanner.check_alive",
        lambda subs, lg, quick, **kw: [{"host": "a.example.com", "url": "https://a.example.com"}],
    )
    scanner.data["subdomains"] = ["a.example.com"]
    scanner._phase_2_alive()
    h = scanner.data["alive_hosts"][0]
    assert h["scheme"] == "https"
    assert "checked_at" in h


def test_phase2_smoke_limits_hosts(scanner, monkeypatch):
    scanner.smoke = 2
    monkeypatch.setattr(
        "reconbot.core.scanner.check_alive",
        lambda subs, lg, quick, **kw: [{"host": f"h{i}.example.com", "url": "https://h"} for i in range(5)],
    )
    scanner.data["subdomains"] = ["x.example.com"]
    scanner._phase_2_alive()
    assert len(scanner.data["alive_hosts"]) == 2


def test_phase2_no_subdomains_skips(scanner, monkeypatch):
    called = []
    monkeypatch.setattr("reconbot.core.scanner.check_alive", lambda *a: called.append(1))
    scanner.data["subdomains"] = []
    scanner.data["alive_hosts"] = []
    scanner._phase_2_alive()
    assert called == []
    assert scanner.data["alive_hosts"] == []


def test_phase3_merges_waf_into_hosts(scanner, monkeypatch):
    class _FakeWaf:
        def __init__(self, rl=None, bd=None):
            pass

        def detect_all(self, hosts, logger=None):
            return [{"host": h["host"], "waf": "Cloudflare", "confidence": 60} for h in hosts]

    monkeypatch.setattr("reconbot.core.scanner.WafDetector", _FakeWaf)
    scanner.rate_limiter.set_rate(5)  # <10 才会写 recommended_rate
    scanner.data["alive_hosts"] = [{"host": "a.example.com"}]
    scanner._phase_3_waf()
    h = scanner.data["alive_hosts"][0]
    assert h["waf"] == "Cloudflare"
    assert h["recommended_rate"] == 5
    assert scanner.data["waf_results"][0]["waf"] == "Cloudflare"


def test_phase4_fingerprint_writes_in_place(scanner, fake_probes):
    scanner.data["alive_hosts"] = [{"host": "a.example.com"}]
    before = scanner.data["alive_hosts"]
    scanner._phase_4_fingerprint()
    assert scanner.data["alive_hosts"] is before  # 不整体替换
    assert before[0]["tech"] == ["FakeTech"]


def test_phase5_portscan_writes_in_place(scanner, fake_probes):
    scanner.data["alive_hosts"] = [{"host": "a.example.com"}]
    before = scanner.data["alive_hosts"]
    scanner._phase_5_portscan()
    assert scanner.data["alive_hosts"] is before
    assert before[0]["ports"] == [80, 443]


def test_phase7_resume_skips_completed(scanner, monkeypatch):
    class _FakeVP:
        def __init__(self, **kw):
            pass

        def run(self, targets, on_result=None):
            results = [{"host": t["host"], "cors": "CLEAN"} for t in targets]
            for r in results:
                if on_result:
                    on_result(r)
            return results

    monkeypatch.setattr("reconbot.core.scanner.VulnPass", _FakeVP)
    scanner.data["alive_hosts"] = [{"host": "a.example.com"}, {"host": "b.example.com"}]
    scanner._phase_7_vulnpass(resume_completed={"a.example.com"})
    assert [r["host"] for r in scanner.data["vuln_pass"]] == ["b.example.com"]
    assert scanner._resumed_hosts == {"a.example.com"}


def test_phase7_interrupt_keeps_partial_and_skips_probed(scanner, monkeypatch):
    """中断时已测结果必须保留；再次进入只补测剩余主机，不重复发包"""
    probed_batches: list[list[str]] = []

    class _InterruptingVP:
        def __init__(self, **kw):
            pass

        def run(self, targets, on_result=None):
            probed_batches.append([t["host"] for t in targets])
            on_result({"host": targets[0]["host"], "cors": "CLEAN"})
            raise KeyboardInterrupt

    monkeypatch.setattr("reconbot.core.scanner.VulnPass", _InterruptingVP)
    scanner.data["alive_hosts"] = [
        {"host": "a.example.com", "url": "https://a"},
        {"host": "b.example.com", "url": "https://b"},
    ]
    with pytest.raises(KeyboardInterrupt):
        scanner._phase_7_vulnpass()
    assert [r["host"] for r in scanner.data["vuln_pass"]] == ["a.example.com"]
    assert scanner._phase7_done is False

    # 再次进入：a 已测，只应拿到 b
    class _FinishVP:
        def __init__(self, **kw):
            pass

        def run(self, targets, on_result=None):
            probed_batches.append([t["host"] for t in targets])
            for t in targets:
                on_result({"host": t["host"], "cors": "CLEAN"})
            return []

    monkeypatch.setattr("reconbot.core.scanner.VulnPass", _FinishVP)
    scanner._phase_7_vulnpass()
    assert probed_batches == [["a.example.com", "b.example.com"], ["b.example.com"]]
    assert [r["host"] for r in scanner.data["vuln_pass"]] == [
        "a.example.com", "b.example.com",
    ]
    assert scanner._phase7_done is True


def test_phase7_no_alive_hosts_marks_done(scanner):
    scanner.data["alive_hosts"] = []
    scanner._phase_7_vulnpass()
    assert scanner._phase7_done is True


def test_phase8_writes_related_domains_before_validation(tmp_path):
    """关联域名表必须在 validator 之前回写，否则校验永远报未生成"""
    s = _make(
        logger=logger, output_dir=str(tmp_path),
        skip_waf=True, skip_vulnpass=True, skip_fingerprint=True, skip_portscan=True,
    )
    s.data["subdomains"] = ["a.example.com", "b.example.com"]
    s.data["alive_hosts"] = [{"host": "a.example.com", "status_code": 200}]
    s.data["subdomain_sources"] = {
        "crtsh": ["a.example.com"], "dnsrecon": ["a.example.com"],
    }
    s.data["per_domain_sources"] = {
        "example.com": {"crtsh": ["a.example.com"], "dnsrecon": ["a.example.com"]},
    }
    s._phase_8_report(1.0)
    assert s.data["related_domains"]
    related_check = next(
        c for c in s.data["validation"]["checks"] if c["name"] == "关联域名归属表"
    )
    assert related_check["passed"] is True


# ---------- 非标端口线索（纯逻辑分支） ----------

def test_classify_flags_nonstandard_ports(scanner):
    """80/443 之外的端口进高价值线索"""
    scanner.data["alive_hosts"] = [
        {"host": "x.example.com", "url": "https://x.example.com", "ports": [80, 443, 8080]},
    ]
    scanner._phase_6_classify()
    hv = scanner.data["high_value"]
    assert len(hv) == 1
    assert any("非标端口" in c for c in hv[0]["high_value_clues"])
    assert "8080" in str(hv[0]["high_value_clues"])


def test_classify_only_standard_ports_low_value(scanner):
    """仅 80/443 → 无非标端口线索 → 落低价值"""
    scanner.data["alive_hosts"] = [
        {"host": "y.example.com", "url": "https://y.example.com", "ports": [80, 443]},
    ]
    scanner._phase_6_classify()
    assert scanner.data["high_value"] == []
    assert len(scanner.data["low_value"]) == 1
    assert scanner.data["low_value"][0].get("high_value_clues") is None


def test_classify_no_ports_key_still_classifies(scanner):
    """无 ports 字段（跳过端口扫描时）不得报错，走关键词判定"""
    scanner.data["alive_hosts"] = [{"host": "api.example.com", "url": "https://api.example.com"}]
    scanner._phase_6_classify()
    # host 含 "api" 关键词 → 高价值
    assert len(scanner.data["high_value"]) == 1
