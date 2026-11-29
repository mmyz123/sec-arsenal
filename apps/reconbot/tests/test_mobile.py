"""移动端辅助模块单测: run_cmd 全部 mock，不启动 adb/frida"""
from __future__ import annotations

import reconbot.modules.mobile as mobile_mod


class _CP:
    def __init__(self, returncode=0, stdout=""):
        self.returncode = returncode
        self.stdout = stdout


def _patch(monkeypatch, cp):
    monkeypatch.setattr(mobile_mod, "run_cmd", lambda *a, **k: cp)


def test_check_adb_ok(monkeypatch):
    _patch(monkeypatch, _CP(0, "Android Debug Bridge version 1.0.41"))
    assert mobile_mod.check_adb() is True


def test_check_adb_missing(monkeypatch):
    _patch(monkeypatch, _CP(1, ""))
    assert mobile_mod.check_adb() is False


def test_list_devices_parses_serials(monkeypatch):
    _patch(monkeypatch, _CP(0, "List of devices attached\nABC123  device product:x model:P\nDEF456  offline\n"))
    devs = mobile_mod.list_devices()
    assert devs == [{"serial": "ABC123", "info": "product:x model:P"}]


def test_pull_apk_success(monkeypatch):
    res = _CP(0, "package:/data/app/base.apk\n")
    monkeypatch.setattr(mobile_mod, "run_cmd", lambda *a, **k: res)
    assert mobile_mod.pull_apk("com.example", "/tmp") == "/tmp/com.example.apk"


def test_pull_apk_no_path(monkeypatch):
    _patch(monkeypatch, _CP(1, ""))
    assert mobile_mod.pull_apk("com.example") is None


def test_pull_apk_pull_failed(monkeypatch):
    seq = iter([_CP(0, "package:/data/app/base.apk"), _CP(1, "")])
    monkeypatch.setattr(mobile_mod, "run_cmd", lambda *a, **k: next(seq))
    assert mobile_mod.pull_apk("com.example") is None


def test_analyze_apk_parses_badging(monkeypatch):
    out = (
        "package: name='com.example.app' versionCode='42' versionName='1.2.3'\n"
        "application-label:'Example'\n"
        "sdkVersion:'24'\n"
        "targetSdkVersion:'34'\n"
    )
    _patch(monkeypatch, _CP(0, out))
    info = mobile_mod.analyze_apk("x.apk")
    assert info["package"] == "com.example.app"
    assert info["version_code"] == "42"
    assert info["version_name"] == "1.2.3"
    assert info["label"] == "Example"
    assert info["min_sdk"] == "24"
    assert info["target_sdk"] == "34"


def test_analyze_apk_failure_returns_empty(monkeypatch):
    _patch(monkeypatch, _CP(1, ""))
    assert mobile_mod.analyze_apk("x.apk") == {}


def test_check_frida(monkeypatch):
    _patch(monkeypatch, _CP(0, "16.0.0"))
    assert mobile_mod.check_frida() is True


def test_frida_list_processes(monkeypatch):
    _patch(monkeypatch, _CP(0, " PID  Name\n 1234  com.example.app\n 5678  system_server\n"))
    procs = mobile_mod.frida_listProcesses()
    assert procs == [
        {"pid": "1234", "name": "com.example.app"},
        {"pid": "5678", "name": "system_server"},
    ]


def test_obtain_manifest_logs_degradation_reason(monkeypatch, caplog, tmp_path):
    """降级是设计行为，但必须把异常写进 debug 日志（否则真 bug 被静默吞掉）"""
    def boom(*a, **k):
        raise AttributeError("real bug hidden behind fallback")

    monkeypatch.setattr(mobile_mod, "_plain_manifest", boom)
    monkeypatch.setattr(mobile_mod, "_apkanalyzer_manifest", boom)
    monkeypatch.setattr(mobile_mod, "_aapt_xmltree", boom)
    monkeypatch.setattr(mobile_mod, "manifest_from_jadx", boom)
    monkeypatch.setattr(mobile_mod, "_androguard_manifest", boom)
    monkeypatch.setattr(mobile_mod, "_string_manifest", lambda *a: "")

    with caplog.at_level("DEBUG", logger="reconbot"):
        text, level = mobile_mod.obtain_manifest("x.apk", "", tmp_path, {})

    assert (text, level) == ("", "")
    msgs = [r.message for r in caplog.records]
    assert any("manifest 降级" in m and "AttributeError" in m for m in msgs)
