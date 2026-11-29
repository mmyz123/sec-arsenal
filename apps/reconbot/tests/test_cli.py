"""CLI 入口单测: 参数解析 / 作用域解析 / 断点续跑 / main 退出码（不触网）

main() 通过 monkeypatch Scanner 与 setup_logger 隔离，不启动真实扫描。
"""
from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import sys
from io import StringIO

import pytest

import reconbot.cli as cli_mod
from reconbot.cli import _load_resume_hosts, _parse_args, _resolve_scope
from reconbot.core.util import is_ip as _is_ip

# ---------- is_ip ----------

def test_is_ip_v4():
    assert _is_ip("192.168.1.1") is True


def test_is_ip_v6():
    assert _is_ip("::1") is True


def test_is_ip_invalid():
    assert _is_ip("example.com") is False
    assert _is_ip("") is False
    assert _is_ip("999.1.1.1") is False


# ---------- _resolve_scope ----------

def test_resolve_scope_domain():
    assert _resolve_scope(["example.com"]) == ["example.com"]


def test_resolve_scope_wildcard_passthrough():
    assert _resolve_scope(["*.example.com"]) == ["*.example.com"]


def test_resolve_scope_ip():
    assert _resolve_scope(["10.0.0.1"]) == ["10.0.0.1"]


def test_resolve_scope_cidr_expands():
    assert _resolve_scope(["192.168.1.0/30"]) == ["192.168.1.1", "192.168.1.2"]


def test_resolve_scope_drops_blank():
    assert _resolve_scope(["  ", "example.com"]) == ["example.com"]


# ---------- _parse_args ----------

def test_parse_args_defaults(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["reconbot"])
    a = _parse_args()
    assert a.domain is None
    assert a.quick is False
    assert a.smoke == 0
    assert a.parallel_phases is False
    assert a.vulnpass_concurrency == 1
    assert a.no_tsv is False


def test_parse_args_multiple_domains(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["reconbot", "-d", "a.com", "-d", "b.com"])
    assert _parse_args().domain == ["a.com", "b.com"]


def test_parse_args_flags(monkeypatch):
    monkeypatch.setattr(
        sys, "argv",
        ["reconbot", "-d", "a.com", "--quick", "--no-waf", "--smoke", "5", "--parallel-phases", "--json-only"],
    )
    a = _parse_args()
    assert a.quick and a.no_waf and a.parallel_phases and a.json_only
    assert a.smoke == 5


# ---------- _load_resume_hosts ----------

_LOG = logging.getLogger("test_cli")


def _write_tsv(path, rows, header="host\tsub\tsource\tstatus"):
    path.write_text("\n".join([header, *rows]), encoding="utf-8")


def test_resume_no_tsv(tmp_path):
    assert _load_resume_hosts(tmp_path, ["example.com"], _LOG) is None


def test_resume_reads_completed_and_filters_err(tmp_path):
    tsv = tmp_path / "资产待办清单_example_com_2026-10-18.hosts.tsv"
    _write_tsv(tsv, [
        "a.example.com\t-\tcrtsh\tOK",
        "b.example.com\t-\tcrtsh\tERR_TIMEOUT",
        "-\t-\tcrtsh\tOK",
    ])
    assert _load_resume_hosts(tmp_path, ["example.com"], _LOG) == {"a.example.com"}


def test_resume_header_only_returns_none(tmp_path):
    _write_tsv(tmp_path / "x.hosts.tsv", [])
    assert _load_resume_hosts(tmp_path, ["example.com"], _LOG) is None


def test_resume_scope_prefers_matching_file(tmp_path):
    _write_tsv(tmp_path / "资产待办清单_other_com_2026-10-01.hosts.tsv",
               ["old.example.com\t-\tcrtsh\tOK"])
    _write_tsv(tmp_path / "资产待办清单_example_com_2026-10-18.hosts.tsv",
               ["new.example.com\t-\tcrtsh\tOK"])
    assert _load_resume_hosts(tmp_path, ["example.com"], _LOG) == {"new.example.com"}


def test_resume_too_short_rows_ignored(tmp_path):
    tsv = tmp_path / "x.hosts.tsv"
    _write_tsv(tsv, ["only-one-col", "a.example.com\tb\tc\tOK"])
    assert _load_resume_hosts(tmp_path, ["example.com"], _LOG) == {"a.example.com"}


def test_resume_from_json_only_output(tmp_path):
    """--json-only 不产出 TSV；续跑必须能认 JSON 报告"""
    js = tmp_path / "资产待办清单_example_com_2026-10-18.json"
    js.write_text(json.dumps({
        "vuln_pass": [{"host": "a.example.com"}, {"host": "b.example.com"}],
        "test_coverage": [{"host": "c.example.com", "tested": [{"class": "CORS"}]}],
    }), encoding="utf-8")
    assert _load_resume_hosts(tmp_path, ["example.com"], _LOG) == {
        "a.example.com", "b.example.com", "c.example.com",
    }


def test_resume_prefers_tsv_over_json(tmp_path):
    (tmp_path / "资产待办清单_example_com_2026-01-01.hosts.tsv").write_text(
        "\n".join(["host\tsub\tsource\tstatus", "zz.example.com\t-\tcrtsh\tOK"]),
        encoding="utf-8",
    )
    (tmp_path / "资产待办清单_example_com_2026-10-18.json").write_text(
        json.dumps({"vuln_pass": [{"host": "only.json.example.com"}]}),
        encoding="utf-8",
    )
    assert _load_resume_hosts(tmp_path, ["example.com"], _LOG) == {"zz.example.com"}


# ---------- main() ----------

class _FakeScanner:
    """可配置的假扫描器，记录构造参数"""

    LAST: _FakeScanner | None = None
    PARTIAL_CALLS: list[float] = []

    def __init__(self, **kw):
        self.kw = kw
        self.skip_vulnpass = kw.get("skip_vulnpass", False)
        type(self).LAST = self

    def run(self, resume_completed=None):
        return {
            "subdomains": ["a.example.com"],
            "alive_hosts": [{"host": "a.example.com"}],
            "high_value": [],
            "low_value": [],
            "vuln_pass": [],
        }

    def finish_partial_report(self, elapsed: float = 0.0):
        type(self).PARTIAL_CALLS.append(elapsed)

    def _phase_6_classify(self):
        pass

    def _phase_7_vulnpass(self):
        pass

    def _phase_8_report(self):
        pass


@pytest.fixture
def quiet(monkeypatch):
    lg = logging.getLogger("test_cli_main")
    lg.handlers = [logging.NullHandler()]
    monkeypatch.setattr(cli_mod, "setup_logger", lambda **kw: lg)
    return lg


def test_main_no_domain_exits_1(monkeypatch, quiet):
    monkeypatch.setattr(sys, "argv", ["reconbot"])
    with pytest.raises(SystemExit) as ei:
        cli_mod.main()
    assert ei.value.code == 1


def test_main_blank_scope_exits_1(monkeypatch, quiet):
    monkeypatch.setattr(sys, "argv", ["reconbot", "-d", "   "])
    with pytest.raises(SystemExit) as ei:
        cli_mod.main()
    assert ei.value.code == 1


def test_main_lock_held_exits_1(monkeypatch, quiet, tmp_path):
    monkeypatch.setattr(sys, "argv", ["reconbot", "-d", "example.com", "-o", str(tmp_path)])
    (tmp_path / ".reconbot.lock").write_text(str(os.getpid()), encoding="utf-8")
    with pytest.raises(SystemExit) as ei:
        cli_mod.main()
    assert ei.value.code == 1


def test_main_happy_path_releases_lock(monkeypatch, quiet, tmp_path):
    monkeypatch.setattr(
        sys, "argv",
        ["reconbot", "-d", "example.com", "-o", str(tmp_path),
         "--no-waf", "--no-fingerprint", "--no-portscan", "--no-vulnpass"],
    )
    monkeypatch.setattr("reconbot.core.scanner.Scanner", _FakeScanner)
    cli_mod.main()  # 正常返回，不抛 SystemExit
    assert not (tmp_path / ".reconbot.lock").exists()


def test_main_json_only_maps_output_flags(monkeypatch, quiet, tmp_path):
    monkeypatch.setattr(
        sys, "argv",
        ["reconbot", "-d", "example.com", "-o", str(tmp_path), "--json-only"],
    )
    monkeypatch.setattr("reconbot.core.scanner.Scanner", _FakeScanner)
    cli_mod.main()
    kw = _FakeScanner.LAST.kw
    assert kw["json_output"] is True
    assert kw["md_output"] is False


def test_main_keyboard_interrupt_exits_130(monkeypatch, quiet, tmp_path):
    class _Interrupted(_FakeScanner):
        def run(self, resume_completed=None):
            raise KeyboardInterrupt

    monkeypatch.setattr(sys, "argv", ["reconbot", "-d", "example.com", "-o", str(tmp_path)])
    monkeypatch.setattr("reconbot.core.scanner.Scanner", _Interrupted)
    _FakeScanner.PARTIAL_CALLS.clear()
    with pytest.raises(SystemExit) as ei:
        cli_mod.main()
    assert ei.value.code == 130
    # 中断收尾必须走 finish_partial_report（幂等收尾），而不是直接重跑各 Phase
    assert len(_FakeScanner.PARTIAL_CALLS) == 1
    assert _FakeScanner.PARTIAL_CALLS[0] >= 0.0


def test_main_scan_exception_exits_1(monkeypatch, quiet, tmp_path):
    class _Boom(_FakeScanner):
        def run(self, resume_completed=None):
            raise ValueError("boom")

    monkeypatch.setattr(sys, "argv", ["reconbot", "-d", "example.com", "-o", str(tmp_path)])
    monkeypatch.setattr("reconbot.core.scanner.Scanner", _Boom)
    monkeypatch.setattr(cli_mod.traceback, "print_exc", lambda: None)
    with pytest.raises(SystemExit) as ei:
        cli_mod.main()
    assert ei.value.code == 1
    assert not (tmp_path / ".reconbot.lock").exists()  # finally 仍释放锁


def test_main_install_tools_short_circuits(monkeypatch, quiet):
    monkeypatch.setattr(sys, "argv", ["reconbot", "--install-tools"])
    calls = []
    monkeypatch.setattr(cli_mod, "_install_tools", lambda lg: calls.append(1))
    cli_mod.main()
    assert calls == [1]


# ---------- --apk / --enable-intranet（第二轮接线） ----------

def test_help_lists_new_flags():
    """--help 必须含新参数；五组共 17 个选项全部在册"""
    with pytest.raises(SystemExit) as ei, contextlib.redirect_stdout(StringIO()) as buf:
        sys.argv = ["reconbot", "--help"]
        cli_mod._parse_args()
    assert ei.value.code == 0
    text = buf.getvalue()
    assert "--apk" in text
    assert "--enable-intranet" in text
    # 既有 15 个参数一个都不能少
    for flag in ("-d", "-o", "--quick", "--no-fingerprint", "--no-portscan",
                 "--no-waf", "--no-vulnpass", "--smoke", "--no-tsv", "--resume",
                 "--json-only", "--md-only", "--vulnpass-concurrency",
                 "--parallel-phases", "--install-tools"):
        assert flag in text


def test_parse_args_apk_and_intranet_defaults(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["reconbot"])
    a = _parse_args()
    assert a.apk is None
    assert a.enable_intranet is False


def test_main_apk_with_domain_exits_2(monkeypatch, quiet, tmp_path):
    """--apk 与 -d 互斥：直接报错退出，不建锁、不扫描"""
    monkeypatch.setattr(
        sys, "argv",
        ["reconbot", "-d", "example.com", "--apk", "./x.apk", "-o", str(tmp_path)],
    )
    monkeypatch.setattr(
        "reconbot.core.scanner.Scanner",
        lambda **kw: pytest.fail("互斥时不应构造 Scanner"),
    )
    with pytest.raises(SystemExit) as ei:
        cli_mod.main()
    assert ei.value.code == 2
    assert not (tmp_path / ".reconbot.lock").exists()


def test_main_apk_routes_to_apk_runner(monkeypatch, quiet, tmp_path):
    """只传 --apk 时走 APK 分流，绕过 Scanner 与 -d 校验"""
    monkeypatch.setattr(sys, "argv", ["reconbot", "--apk", "./x.apk", "-o", str(tmp_path)])
    called = []
    monkeypatch.setattr(cli_mod, "_run_apk", lambda args, lg: called.append(args.apk))
    monkeypatch.setattr(
        "reconbot.core.scanner.Scanner",
        lambda **kw: pytest.fail("--apk 不应构造 Scanner"),
    )
    cli_mod.main()
    assert called == ["./x.apk"]


def test_run_apk_writes_reports(monkeypatch, quiet, tmp_path):
    """_run_apk 端到端（枚举函数被 monkeypatch），产出 MD + JSON 且释放锁"""
    monkeypatch.setattr(
        sys, "argv", ["reconbot", "--apk", "./x.apk", "-o", str(tmp_path)]
    )
    fake = {
        "apk": "x.apk",
        "package_info": {"package": "com.example.vuln", "version_name": "1.0"},
        "components": [{"type": "activity", "name": "com.example.vuln.Main",
                        "exported": True, "permission": "", "entry": False,
                        "deeplinks": [], "high_value": True,
                        "risk": ["导出且无权限限制"]}],
        "deeplinks": [{"scheme": "https", "host": "app.example.com", "path": "/open",
                       "url": "https://app.example.com/open",
                       "component": "com.example.vuln.Main", "component_type": "activity"}],
        "providers": [],
        "webview": [{"kind": "JS桥", "matched": "addJavascriptInterface", "snippet": "x"}],
        "libraries": [],
        "cves": [],
        "endpoints": [],
        "levels": {"manifest": "apkanalyzer"},
        "degraded": [],
    }
    monkeypatch.setattr(
        "reconbot.modules.mobile.enumerate_apk_attack_surface", lambda *a, **k: fake
    )
    monkeypatch.setattr(
        "reconbot.modules.mobile.resolve_apk_target", lambda t, out, lg: ("x.apk", "本地文件")
    )
    args = _parse_args()
    cli_mod._run_apk(args, quiet)

    mds = list(tmp_path.glob("*.md"))
    jss = list(tmp_path.glob("*.json"))
    assert len(mds) == 1 and len(jss) == 1
    text = mds[0].read_text(encoding="utf-8")
    assert "## 移动端资产 (APK 攻击面)" in text
    assert "高价值资产（置顶）" in text
    assert "图例：`[ ]`待测试" in text
    assert "完整性声明与工具降级" in text
    assert not (tmp_path / ".reconbot.lock").exists()


def test_run_apk_missing_file_exits_1(monkeypatch, quiet, tmp_path):
    monkeypatch.setattr(
        sys, "argv", ["reconbot", "--apk", "./nope.apk", "-o", str(tmp_path)]
    )
    monkeypatch.setattr(
        "reconbot.modules.mobile.resolve_apk_target",
        lambda t, out, lg: (_ for _ in ()).throw(FileNotFoundError("APK 文件不存在")),
    )
    with pytest.raises(SystemExit) as ei:
        cli_mod.main()
    assert ei.value.code == 1
    assert not (tmp_path / ".reconbot.lock").exists()


def test_run_apk_enumeration_error_exits_1(monkeypatch, quiet, tmp_path):
    monkeypatch.setattr(
        sys, "argv", ["reconbot", "--apk", "./x.apk", "-o", str(tmp_path)]
    )
    monkeypatch.setattr(
        "reconbot.modules.mobile.resolve_apk_target", lambda t, out, lg: ("x.apk", "本地文件")
    )
    monkeypatch.setattr(
        "reconbot.modules.mobile.enumerate_apk_attack_surface",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    monkeypatch.setattr(cli_mod.traceback, "print_exc", lambda: None)
    with pytest.raises(SystemExit) as ei:
        cli_mod.main()
    assert ei.value.code == 1


# ---------- 内网门控 ----------

def test_private_scope_picks_private_only():
    scope = ["10.0.0.1", "8.8.8.8", "192.168.1.5", "example.com", "127.0.0.1"]
    assert cli_mod._private_scope(scope) == ["10.0.0.1", "192.168.1.5", "127.0.0.1"]


def test_gate_skips_private_without_flag(quiet):
    scope, skipped = cli_mod._apply_intranet_gate(["192.168.1.0", "example.com"], False, quiet)
    assert skipped == ["192.168.1.0"]
    assert scope == ["example.com"]


def test_gate_keeps_private_with_flag(quiet):
    scope, skipped = cli_mod._apply_intranet_gate(["192.168.1.0", "example.com"], True, quiet)
    assert skipped == []
    assert scope == ["192.168.1.0", "example.com"]


def test_gate_public_target_unaffected(quiet):
    scope, skipped = cli_mod._apply_intranet_gate(["example.com"], False, quiet)
    assert (scope, skipped) == (["example.com"], [])


def test_main_private_cidr_without_flag_does_not_scan(monkeypatch, quiet, tmp_path):
    """验收 3: -d 私有 CIDR 未加 flag → 警告并跳过，不构造 Scanner、不崩溃"""
    monkeypatch.setattr(
        sys, "argv", ["reconbot", "-d", "192.168.1.0/30", "-o", str(tmp_path)]
    )
    monkeypatch.setattr(
        "reconbot.core.scanner.Scanner",
        lambda **kw: pytest.fail("未授权内网目标不应进入扫描"),
    )
    with pytest.raises(SystemExit) as ei:
        cli_mod.main()
    assert ei.value.code == 1  # 范围内只剩内网目标 → 明确退出


def test_main_private_cidr_with_flag_scans(monkeypatch, quiet, tmp_path):
    monkeypatch.setattr(
        sys, "argv",
        ["reconbot", "-d", "192.168.1.0/30", "--enable-intranet", "-o", str(tmp_path)],
    )
    monkeypatch.setattr("reconbot.core.scanner.Scanner", _FakeScanner)
    seen: list[list] = []

    def fake_post(data, enabled, lg, scope_hosts=None):
        seen.append(list(data.get("alive_hosts", [])))
        return []

    monkeypatch.setattr(cli_mod, "_post_process_intranet", fake_post)
    cli_mod.main()
    assert _FakeScanner.LAST.kw["auth_scope"] == ["192.168.1.1", "192.168.1.2"]
    assert seen == [[{"host": "a.example.com"}]]


def test_main_mixed_scope_keeps_public_drops_private(monkeypatch, quiet, tmp_path):
    monkeypatch.setattr(
        sys, "argv",
        ["reconbot", "-d", "example.com", "-d", "10.1.1.1", "-o", str(tmp_path)],
    )
    monkeypatch.setattr("reconbot.core.scanner.Scanner", _FakeScanner)
    cli_mod.main()
    assert _FakeScanner.LAST.kw["auth_scope"] == ["example.com"]


def test_post_process_intranet_disabled_is_noop(quiet, monkeypatch):
    import reconbot.modules.intranet as intranet_mod

    monkeypatch.setattr(
        intranet_mod, "detect_intranet",
        lambda *a, **k: pytest.fail("未开启时不应调用内网探测"),
    )
    assert cli_mod._post_process_intranet({}, False, quiet) == []


def test_post_process_intranet_marks_hosts(quiet, monkeypatch):
    import reconbot.modules.intranet as intranet_mod

    monkeypatch.setattr(
        intranet_mod, "detect_intranet",
        lambda hosts, lg=None: [h for h in hosts if h.get("ip", "").startswith("10.")],
    )
    data = {"alive_hosts": [{"host": "a", "ip": "10.0.0.1"}, {"host": "b", "ip": "8.8.8.8"}]}
    got = cli_mod._post_process_intranet(data, True, quiet)
    assert [h["host"] for h in got] == ["a"]
    assert data["intranet_hosts"] == got


def test_post_process_intranet_fallback_alive(quiet, monkeypatch):
    import reconbot.modules.intranet as intranet_mod

    monkeypatch.setattr(
        intranet_mod, "fallback_alive",
        lambda hosts, lg=None: [{"host": "10.0.0.1", "ip": "10.0.0.1"}],
    )
    monkeypatch.setattr(
        intranet_mod, "detect_intranet",
        lambda hosts, lg=None: list(hosts),
    )
    got = cli_mod._post_process_intranet({}, True, quiet, ["10.0.0.1"])
    assert [h["host"] for h in got] == ["10.0.0.1"]



# ---------- 锁 / 断点续跑 异常分支 ----------

def test_acquire_lock_corrupt_file_reclaimed(tmp_path):
    lp = tmp_path / ".reconbot.lock"
    lp.write_text("not-a-pid", encoding="utf-8")
    assert cli_mod._acquire_lock(lp, _LOG) is True
    assert lp.read_text().strip() == str(os.getpid())


def test_acquire_lock_refuses_when_other_instance_alive(tmp_path):
    lp = tmp_path / ".reconbot.lock"
    lp.write_text(str(os.getpid()), encoding="utf-8")
    # _pid_alive 对当前进程应判活
    assert cli_mod._acquire_lock(lp, _LOG) is False


def test_acquire_lock_atomic_no_toctou(tmp_path, monkeypatch):
    """O_CREAT|O_EXCL 原子创建，不存在 exists()->write_text 的竞态窗口"""
    lp = tmp_path / ".reconbot.lock"
    created: list[int] = []
    real_open = os.open

    def fake_open(path, flags, *a, **k):
        if "reconbot.lock" in str(path):
            created.append(1)
        return real_open(path, flags, *a, **k)

    monkeypatch.setattr(os, "open", fake_open)
    assert cli_mod._acquire_lock(lp, _LOG) is True
    assert len(created) == 1  # 只调用了一次 O_CREAT|O_EXCL 路径


def test_release_lock_swallows_oserror(tmp_path, monkeypatch):
    lp = tmp_path / ".reconbot.lock"
    lp.write_text("1", encoding="utf-8")
    monkeypatch.setattr(
        cli_mod.Path, "unlink",
        lambda self, **kw: (_ for _ in ()).throw(OSError("busy")),
    )
    cli_mod._release_lock(lp)  # 不应抛出


def test_release_lock_missing_file_noop(tmp_path):
    cli_mod._release_lock(tmp_path / "nope.lock")  # 不存在也不报错


def test_resume_read_error_returns_none(tmp_path, monkeypatch):
    (tmp_path / "x.hosts.tsv").write_text("h", encoding="utf-8")
    monkeypatch.setattr(
        cli_mod.Path, "read_text",
        lambda self, **kw: (_ for _ in ()).throw(OSError("io")),
    )
    assert cli_mod._load_resume_hosts(tmp_path, ["example.com"], _LOG) is None


def test_suppress_insecure_warning_import_error(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *a, **kw):
        if name == "urllib3":
            raise ImportError("no urllib3")
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    cli_mod._suppress_insecure_warning()  # 不应抛出


# ---------- _install_tools ----------

def test_install_tools_all_present(monkeypatch, quiet):
    tools = {n: {"cmd": n} for n in ("subfinder", "naabu", "httpx")}
    monkeypatch.setattr("reconbot.core.tool_checker.check_tools_print", lambda lg: tools)
    called = []
    monkeypatch.setattr(
        "reconbot.core.tool_downloader.install_missing_tools",
        lambda names, lg: called.append(names),
    )
    cli_mod._install_tools(_LOG)
    assert called == []  # 无缺失不触发下载


def test_install_tools_downloads_missing(monkeypatch, quiet):
    names = ("subfinder", "naabu", "httpx", "nuclei", "katana", "dnsx",
             "mapcidr", "amass", "theHarvester")
    monkeypatch.setattr(
        "reconbot.core.tool_checker.check_tools_print",
        lambda lg: {n: {"cmd": ""} for n in names},
    )
    called: list = []
    monkeypatch.setattr(
        "reconbot.core.tool_downloader.install_missing_tools",
        lambda missing, lg: called.append(missing),
    )
    cli_mod._install_tools(_LOG)
    assert set(called[0]) == set(names)


# ---------- main() 拆分后各 helper 的边界 ----------

def test_route_apk_returns_false_for_web_path(monkeypatch):
    args = argparse.Namespace(apk=None, domain=["example.com"])
    assert cli_mod._route_apk(args, logging.getLogger("t")) is False


def test_route_apk_mutual_exclusion_exits_2(monkeypatch, quiet):
    args = argparse.Namespace(apk="./x.apk", domain=["example.com"])
    with pytest.raises(SystemExit) as ei:
        cli_mod._route_apk(args, quiet)
    assert ei.value.code == 2


def test_route_apk_dispatches_and_returns_true(monkeypatch, quiet):
    called: list[str] = []
    monkeypatch.setattr(cli_mod, "_run_apk", lambda a, lg: called.append(a.apk))
    args = argparse.Namespace(apk="./x.apk", domain=None)
    assert cli_mod._route_apk(args, quiet) is True
    assert called == ["./x.apk"]


def test_resolve_scope_or_exit_returns_scope_and_skipped(monkeypatch, quiet):
    monkeypatch.setattr(cli_mod, "_resolve_scope", lambda d: ["example.com", "10.0.0.1"])
    args = argparse.Namespace(domain=["example.com"], enable_intranet=False)
    scope, skipped = cli_mod._resolve_scope_or_exit(args, quiet)
    assert scope == ["example.com"]
    assert skipped == ["10.0.0.1"]


def test_resolve_scope_or_exit_all_intranet_exits_1(monkeypatch, quiet):
    monkeypatch.setattr(cli_mod, "_resolve_scope", lambda d: ["10.0.0.1"])
    args = argparse.Namespace(domain=["10.0.0.1"], enable_intranet=False)
    with pytest.raises(SystemExit) as ei:
        cli_mod._resolve_scope_or_exit(args, quiet)
    assert ei.value.code == 1


def test_build_scanner_maps_flags(monkeypatch, tmp_path):
    """_build_scanner 必须把 CLI 开关逐项映射到 Scanner kwargs"""
    import reconbot.core.scanner as scanner_mod

    monkeypatch.setattr(scanner_mod, "Scanner", _FakeScanner)
    args = argparse.Namespace(
        quick=True, no_fingerprint=True, no_portscan=False, no_waf=True,
        no_vulnpass=True, smoke=3, no_tsv=True, md_only=True, json_only=False,
        parallel_phases=2, vulnpass_concurrency=7,
    )
    cli_mod._build_scanner(args, ["a.com"], tmp_path, logging.getLogger("t"))
    kw = _FakeScanner.LAST.kw
    assert kw["quick"] is True
    assert kw["skip_fingerprint"] is True
    assert kw["skip_portscan"] is False
    assert kw["skip_waf"] is True
    assert kw["skip_vulnpass"] is True
    assert kw["smoke"] == 3
    assert kw["tsv_output"] is False          # no_tsv=True → 不写 tsv
    assert kw["md_output"] is True            # md_output = not json_only
    assert kw["json_output"] is False         # json_output = not md_only
    assert kw["auth_scope"] == ["a.com"]
    assert kw["output_dir"] == str(tmp_path)


def test_log_scan_summary_includes_intranet_only_when_enabled(caplog):
    logger = logging.getLogger("t_summary")
    data = {"subdomains": ["a"], "alive_hosts": [], "high_value": [], "low_value": [], "vuln_pass": []}

    for enabled, expect in ((True, True), (False, False)):
        caplog.clear()
        args = argparse.Namespace(enable_intranet=enabled)
        with caplog.at_level("INFO", logger="t_summary"):
            cli_mod._log_scan_summary(args, data, [{"host": "h"}], logger)
        got = any("内网资产" in r.message for r in caplog.records)
        assert got is expect
