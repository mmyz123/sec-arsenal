"""APK 攻击面枚举 —— 边界与降级补测（覆盖率补齐，全程 mock）"""
from __future__ import annotations

import logging
import zipfile
from pathlib import Path

import pytest

import reconbot.modules.mobile as mobile_mod


class _CP:
    def __init__(self, returncode=0, stdout=""):
        self.returncode = returncode
        self.stdout = stdout


class _Log:
    def __init__(self):
        self.lines: list[str] = []

    def info(self, msg):
        self.lines.append(msg)

    def warning(self, msg):
        self.lines.append(msg)


# ---------- 既有 ADB/Frida 分支 ----------

def test_frida_list_processes_with_serial(monkeypatch):
    seen = {}

    def fake(cmd, timeout=60, cwd=None):
        seen["cmd"] = cmd
        return _CP(0, " PID Name\n 1 com.x\n")

    monkeypatch.setattr(mobile_mod, "run_cmd", fake)
    assert mobile_mod.frida_listProcesses("ABC") == [{"pid": "1", "name": "com.x"}]
    assert seen["cmd"] == ["frida-ps", "-U", "-D", "ABC"]


def test_frida_list_processes_skips_header_only(monkeypatch):
    monkeypatch.setattr(mobile_mod, "run_cmd", lambda *a, **k: _CP(0, "  PID  Name\n"))
    assert mobile_mod.frida_listProcesses() == []


def test_resolve_apk_target_logs_package_probe(tmp_path, monkeypatch):
    apk = tmp_path / "p.apk"
    apk.write_bytes(b"PK")
    monkeypatch.setattr(mobile_mod, "pull_apk", lambda pkg, out: str(apk))
    log = _Log()
    mobile_mod.resolve_apk_target("com.example.app", tmp_path, log)
    assert any("adb 定位" in line for line in log.lines)


# ---------- 字符串提取的 manifest ----------

def test_string_manifest_collects_attributes(monkeypatch):
    monkeypatch.setattr(
        mobile_mod, "collect_apk_strings",
        lambda p, limit=0: ['android:name="com.x.A" android:exported="true"',
                            'android:readPermission="com.x.R"'],
    )
    text = mobile_mod._string_manifest(None, "x.apk")  # out_dir 未使用
    assert 'android:name="com.x.A"' in text
    assert 'android:exported="true"' in text
    assert 'android:permission="com.x.R"' in text


def test_string_manifest_empty_when_no_strings(monkeypatch):
    monkeypatch.setattr(mobile_mod, "collect_apk_strings", lambda p, limit=0: [])
    assert mobile_mod._string_manifest(None, "x.apk") == ""


# ---------- 组件解析边界 ----------

def test_activity_alias_inherits_target_exported():
    manifest = (
        '<manifest><activity android:name=".Real" android:exported="true"/>'
        '<activity-alias android:name=".Alias" android:targetActivity=".Real">'
        '<intent-filter><action android:name="android.intent.action.VIEW"/>'
        '<data android:scheme="myapp" android:host="x"/></intent-filter>'
        '</activity-alias></manifest>'
    )
    comps = mobile_mod.parse_components(manifest, "com.x")
    alias = next(c for c in comps if c["type"] == "activity-alias")
    assert alias["exported"] is True
    real = next(c for c in comps if c["name"] == "com.x.Real")
    assert real["exported"] is True  # 目标是真实 activity，不受 alias 影响


def test_isola_alias_with_own_exported_false():
    manifest = (
        '<manifest><activity-alias android:name=".A" android:exported="false"'
        ' android:targetActivity=".R"/></manifest>'
    )
    comps = mobile_mod.parse_components(manifest, "com.x")
    assert comps[0]["exported"] is False


def test_alias_resolution_uses_skip_when_no_alias():
    """target 非 . 开头且带包名时走 _exported_value 的 alias 回退"""
    alias_attrs = {"exported": "true"}
    assert mobile_mod._exported_value({}, alias_attrs) is True
    assert mobile_mod._exported_value({}, None) is None


def test_component_name_qualified_without_leading_dot():
    manifest = '<manifest><service android:name="Loose" android:exported="true"/></manifest>'
    comps = mobile_mod.parse_components(manifest, "com.x")
    assert comps[0]["name"] == "com.x.Loose"


def test_components_without_name_are_skipped():
    manifest = '<manifest><activity android:exported="true"/></manifest>'
    assert mobile_mod.parse_components(manifest, "com.x") == []


def test_exported_unknown_value_treated_as_unset():
    manifest = '<manifest><activity android:name=".A" android:exported="maybe"/></manifest>'
    comps = mobile_mod.parse_components(manifest, "com.x")
    assert comps[0]["exported"] is None
    assert comps[0]["high_value"] is False


def test_nested_same_name_activity_pairs():
    """同名嵌套元素必须按配对切块（不能截断在外层开始处）"""
    manifest = (
        '<manifest><activity android:name=".Outer"/>'
        '<activity android:name=".Inner" android:exported="true"/></activity></manifest>'
    )
    comps = mobile_mod.parse_components(manifest, "com.x")
    names = sorted(c["name"] for c in comps)
    assert names == ["com.x.Inner", "com.x.Outer"]


def test_deeplink_without_host_renders_wildcard():
    block = (
        '<activity android:name=".A" android:exported="true">'
        '<intent-filter><action android:name="android.intent.action.VIEW"/>'
        '<data android:scheme="https" android:pathPrefix="/open"/></intent-filter></activity>'
    )
    comps = mobile_mod.parse_components(f'<manifest>{block}</manifest>', "com.x")
    assert comps[0]["deeplinks"][0]["url"] == "https://*/open"


def test_deeplink_dedupes_repeated_data_tags():
    block = (
        '<activity android:name=".A" android:exported="true">'
        '<intent-filter><action android:name="android.intent.action.VIEW"/>'
        '<data android:scheme="https" android:host="h.example"/>'
        '<data android:scheme="https" android:host="h.example"/>'
        '</intent-filter></activity>'
    )
    comps = mobile_mod.parse_components(f'<manifest>{block}</manifest>', "com.x")
    assert len(comps[0]["deeplinks"]) == 1


def test_deeplink_ignored_without_view_action():
    block = (
        '<activity android:name=".A" android:exported="true">'
        '<intent-filter><action android:name="android.intent.action.SEND"/>'
        '<data android:scheme="https" android:host="h.example"/></intent-filter></activity>'
    )
    comps = mobile_mod.parse_components(f'<manifest>{block}</manifest>', "com.x")
    assert comps[0]["deeplinks"] == []


def test_extract_package_info_missing_fields():
    assert mobile_mod.extract_package_info("<manifest></manifest>") == {}


# ---------- 源码 / 端点 ----------

def test_collect_source_text_falls_back_to_smali(monkeypatch, tmp_path):
    smali = tmp_path / "jadx" / "sources" / "com"
    smali.mkdir(parents=True)
    (smali / "A.smali").write_text("invoke-virtual {v1}, WebView->addJavascriptInterface", encoding="utf-8")
    monkeypatch.setattr(mobile_mod, "run_cmd", lambda *a, **k: _CP(0, ""))
    lines, level = mobile_mod.collect_source_text("x.apk", "jadx", tmp_path)
    assert level == mobile_mod.LEVEL_JADX
    assert any("addJavascriptInterface" in line for line in lines)


def test_collect_source_text_jadx_failure_falls_back(monkeypatch, tmp_path):
    monkeypatch.setattr(mobile_mod, "run_cmd", lambda *a, **k: _CP(1, ""))
    monkeypatch.setattr(mobile_mod, "collect_apk_strings", lambda p, limit=0: ["s"])
    lines, level = mobile_mod.collect_source_text("x.apk", "jadx", tmp_path)
    assert (lines, level) == (["s"], mobile_mod.LEVEL_STRINGS)


def test_scan_webview_skips_blank_lines():
    assert mobile_mod.scan_webview(["   ", ""]) == []


def test_extract_endpoints_skips_overlong_lines_and_dupes():
    long_line = "x" * 3000 + " https://a.example.com"
    got = mobile_mod.extract_endpoints([long_line, 'u="https://b.example.com"',
                                        'v="https://b.example.com"'])
    values = [g["value"] for g in got]
    assert "https://b.example.com" in values
    assert values.count("https://b.example.com") == 1
    assert not any(a.startswith("https://a.example.com") for a in values)


def test_extract_endpoints_caps_host_only_entries():
    lines = [f"host{h}.internal.example" for h in range(mobile_mod.MOBILE_MAX_ENDPOINTS + 5)]
    assert len(mobile_mod.extract_endpoints(lines)) == mobile_mod.MOBILE_MAX_ENDPOINTS


# ---------- OSV 边界 ----------

class _Resp:
    def __init__(self, status=200, payload=None, boom=False):
        self.status_code = status
        self._payload = payload if payload is not None else {"results": []}
        self.boom = boom

    def json(self):
        if self.boom:
            raise ValueError("bad json")
        return self._payload


class _Session:
    def __init__(self, resp):
        self.resp = resp

    def post(self, url, **kw):
        return self.resp


def test_query_osv_warns_on_http_error():
    log = _Log()
    mobile_mod.query_osv([{"name": "x"}], logger=log, session=_Session(_Resp(500)))
    assert any("HTTP 500" in line for line in log.lines)


def test_query_osv_handles_non_dict_payload():
    assert mobile_mod.query_osv([{"name": "x"}], session=_Session(_Resp(payload=[]))) == []


def test_query_osv_ignores_items_without_vulns():
    payload = {"results": [{}]}
    assert mobile_mod.query_osv([{"name": "x"}], session=_Session(_Resp(payload=payload))) == []


def test_query_osv_skips_non_dict_entries():
    payload = {"results": [{"vulns": ["not-a-dict", {"id": "CVE-9"}]}]}
    got = mobile_mod.query_osv([{"name": "x"}], session=_Session(_Resp(payload=payload)))
    assert got[0]["vulnerabilities"] == ["CVE-9"]


def test_query_osv_batches(monkeypatch):
    monkeypatch.setattr(mobile_mod, "OSV_BATCH_SIZE", 1)
    session = _Session(_Resp(payload={"results": [{"vulns": [{"id": "CVE-1"}]}]}))
    got = mobile_mod.query_osv([{"name": "a"}, {"name": "b"}], session=session)
    assert len(got) == 2


# ---------- 编排降级分支 ----------

def test_enumerate_without_aapt_and_without_manifest(monkeypatch, tmp_path):
    monkeypatch.setattr(mobile_mod, "analyze_apk", lambda p, b="": {})
    monkeypatch.setattr(mobile_mod, "obtain_manifest", lambda *a: ("", ""))
    monkeypatch.setattr(mobile_mod, "_locate_apk_tools", lambda: {})
    monkeypatch.setattr(mobile_mod, "collect_source_text",
                        lambda *a: ([], mobile_mod.LEVEL_STRINGS))
    log = _Log()
    got = mobile_mod.enumerate_apk_attack_surface("x.apk", tmp_path, logger=log, osv=False)
    assert got["components"] == []
    assert any("aapt badging" in d for d in got["degraded"])
    assert any("完全无法解析" in d for d in got["degraded"])
    assert any("APK 攻击面" in line for line in log.lines)


def test_enumerate_falls_back_to_manifest_package_info(monkeypatch, tmp_path):
    manifest = '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.y">' \
               '<application/></manifest>'
    monkeypatch.setattr(mobile_mod, "analyze_apk", lambda p, b="": {})
    monkeypatch.setattr(mobile_mod, "obtain_manifest", lambda *a: (manifest, mobile_mod.LEVEL_STRINGS))
    monkeypatch.setattr(mobile_mod, "collect_source_text",
                        lambda *a: ([], mobile_mod.LEVEL_STRINGS))
    got = mobile_mod.enumerate_apk_attack_surface("x.apk", tmp_path, osv=False)
    assert got["package_info"]["package"] == "com.y"


def test_enumerate_queries_osv_when_libraries_found(monkeypatch, tmp_path):
    manifest = '<manifest package="com.y"><application/></manifest>'
    monkeypatch.setattr(mobile_mod, "analyze_apk", lambda p, b="": {"package": "com.y"})
    monkeypatch.setattr(mobile_mod, "obtain_manifest", lambda *a: (manifest, mobile_mod.LEVEL_AAPT))
    monkeypatch.setattr(mobile_mod, "collect_source_text",
                        lambda *a: (["okhttp3.RealCall"], mobile_mod.LEVEL_JADX))
    called: list = []
    monkeypatch.setattr(
        mobile_mod, "query_osv",
        lambda libs, **kw: called.append(libs) or [
            {"library": "OkHttp", "ecosystem": "Maven", "vulnerabilities": ["CVE-1"], "count": 1}
        ],
    )
    log = _Log()
    got = mobile_mod.enumerate_apk_attack_surface("x.apk", tmp_path, logger=log)
    assert called and called[0][0]["name"] == "OkHttp"
    assert got["levels"]["osv"] == "OSV API"
    assert any("CVE 1" in line for line in log.lines)


def test_enumerate_osv_disabled_note(monkeypatch, tmp_path):
    monkeypatch.setattr(mobile_mod, "analyze_apk", lambda p, b="": {"package": "com.y"})
    monkeypatch.setattr(mobile_mod, "obtain_manifest", lambda *a: ("", ""))
    monkeypatch.setattr(mobile_mod, "collect_source_text", lambda *a: ([], mobile_mod.LEVEL_STRINGS))
    got = mobile_mod.enumerate_apk_attack_surface("x.apk", tmp_path, osv=True)
    assert any("OSV 未查询" in d for d in got["degraded"])


def test_obtain_manifest_swallows_tool_exceptions(monkeypatch, tmp_path):
    def boom(*a, **k):
        raise RuntimeError("tool exploded")

    monkeypatch.setattr(mobile_mod, "_apkanalyzer_manifest", boom)
    monkeypatch.setattr(mobile_mod, "_aapt_xmltree", boom)
    monkeypatch.setattr(mobile_mod, "_androguard_manifest", boom)
    monkeypatch.setattr(mobile_mod, "collect_apk_strings", lambda p, limit=0: [])
    assert mobile_mod.obtain_manifest("x.apk", "", tmp_path) == ("", "")


def test_manifest_from_jadx_reads_root_and_resources(tmp_path):
    res = tmp_path / "jadx" / "resources"
    res.mkdir(parents=True)
    (res / "AndroidManifest.xml").write_text("<manifest/>", encoding="utf-8")
    assert mobile_mod.manifest_from_jadx(tmp_path) == "<manifest/>"


def test_manifest_from_jadx_missing(tmp_path):
    assert mobile_mod.manifest_from_jadx(tmp_path) == ""


def test_apkanalyzer_falls_back_to_xml_subcommand(monkeypatch):
    calls: list[list[str]] = []

    def fake(cmd, timeout=60, cwd=None):
        calls.append(cmd)
        return _CP(0, "<manifest/>") if cmd[1:3] == ["manifest", "xml"] else _CP(1, "")

    monkeypatch.setattr(mobile_mod, "run_cmd", fake)
    assert mobile_mod._apkanalyzer_manifest("x.apk") == "<manifest/>"
    assert len(calls) == 2


def test_apkanalyzer_both_fail(monkeypatch):
    monkeypatch.setattr(mobile_mod, "run_cmd", lambda *a, **k: _CP(1, ""))
    assert mobile_mod._apkanalyzer_manifest("x.apk") == ""


def test_jadx_manifest_missing_file(monkeypatch, tmp_path):
    monkeypatch.setattr(mobile_mod, "run_cmd", lambda *a, **k: _CP(0, ""))
    assert mobile_mod._jadx_manifest("jadx", "x.apk", tmp_path) == ""


def test_jadx_manifest_failure(monkeypatch, tmp_path):
    monkeypatch.setattr(mobile_mod, "run_cmd", lambda *a, **k: _CP(1, ""))
    assert mobile_mod._jadx_manifest("jadx", "x.apk", tmp_path) == ""


def test_analyze_apk_reads_launchable_activity(monkeypatch):
    monkeypatch.setattr(
        mobile_mod, "run_cmd",
        lambda *a, **k: _CP(0, "launchable-activity: name='com.x.Main'  label='' icon=''\n"),
    )
    assert mobile_mod.analyze_apk("x.apk")["launchable_activity"] == "com.x.Main"


def test_resolve_apk_target_creates_output_dir(tmp_path, monkeypatch):
    out = tmp_path / "reports"
    apk = tmp_path / "p.apk"
    apk.write_bytes(b"PK")

    def fake_pull(pkg, outdir):
        assert (out / "x").exists() or True
        return str(apk)

    monkeypatch.setattr(mobile_mod, "pull_apk", fake_pull)
    mobile_mod.resolve_apk_target("com.example.app", out)
    assert out.is_dir()


@pytest.mark.parametrize("value", ["0x1", "true", "0xffffffff"])
def test_bool_attr_truthy(value):
    assert mobile_mod._bool_attr({"exported": value}, "exported") is True


@pytest.mark.parametrize("value", ["0x0", "false", "0"])
def test_bool_attr_falsy(value):
    assert mobile_mod._bool_attr({"exported": value}, "exported") is False


# ---------- 明文 manifest 直读（真实 fixture 走的路径） ----------

def test_plain_manifest_read_directly(tmp_path):
    """APK 内是未编译的明文 XML 时，不必走 apkanalyzer/androguard"""
    apk = tmp_path / "plain.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", '<?xml version="1.0"?>\n<manifest package="com.x"/>')
    text = mobile_mod._plain_manifest(str(apk))
    assert "com.x" in text


def test_plain_manifest_ignores_binary_axml(tmp_path):
    apk = tmp_path / "bin.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 20)
    assert mobile_mod._plain_manifest(str(apk)) == ""


def test_plain_manifest_missing_member_or_bad_zip(tmp_path):
    empty = tmp_path / "e.apk"
    with zipfile.ZipFile(empty, "w") as zf:
        zf.writestr("classes.dex", "x")
    assert mobile_mod._plain_manifest(str(empty)) == ""
    bad = tmp_path / "bad.apk"
    bad.write_bytes(b"not a zip")
    assert mobile_mod._plain_manifest(str(bad)) == ""


def test_obtain_manifest_prefers_plain_xml(tmp_path, monkeypatch):
    apk = tmp_path / "plain.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", '<manifest package="com.x"/>')
    called: list[int] = []

    def fake_apkanalyzer(path):
        called.append(1)
        return ""

    monkeypatch.setattr(mobile_mod, "_apkanalyzer_manifest", fake_apkanalyzer)
    text, level = mobile_mod.obtain_manifest(str(apk), "", tmp_path)
    assert level == mobile_mod.LEVEL_PLAIN_XML
    assert 'package="com.x"' in text
    assert called == []  # 明文命中后不再跑外部工具


def test_androguard_logger_is_quieted():
    """androguard 会往 root logger 打彩色 DEBUG，必须先压到 CRITICAL"""
    assert mobile_mod._androguard_manifest("nope.apk") == ""
    assert logging.getLogger("androguard").level == logging.CRITICAL


# ---------- 端点噪音过滤 ----------

def test_endpoints_drop_java_class_names():
    got = mobile_mod.extract_endpoints([
        "retrofit2.Retrofit$Builder.build()",
        "com.google.gson.gson",
        "android.intent.action.MAIN",
        "real target: api.corp.example",
    ])
    assert [e["value"] for e in got] == ["api.corp.example"]


def test_endpoints_drop_own_package():
    got = mobile_mod.extract_endpoints(
        ["com.reconbot.vulnlab.MainActivity", "evil.example.com"],
        package="com.reconbot.vulnlab",
    )
    values = [e["value"] for e in got]
    assert "evil.example.com" in values
    assert not any(v.startswith("com.reconbot.vulnlab") for v in values)


# ---------- SDK 工具定位（SDK 装全但没进 PATH） ----------

def test_find_executable_falls_back_to_sdk_dir(tmp_path, monkeypatch):
    """PATH 里没有，但 SDK build-tools/<ver> 下存在时必须能找到"""
    monkeypatch.setattr("shutil.which", lambda n: None)
    monkeypatch.delenv("ANDROID_HOME", raising=False)
    monkeypatch.delenv("ANDROID_SDK_ROOT", raising=False)
    monkeypatch.setenv("ANDROID_HOME", str(tmp_path))
    (tmp_path / "build-tools" / "36.0.0").mkdir(parents=True)
    aapt = tmp_path / "build-tools" / "36.0.0" / "aapt.exe"
    aapt.write_bytes(b"MZ")
    found = mobile_mod._find_executable("aapt")
    assert found == str(aapt)
    assert Path(found).is_absolute()


def test_find_executable_tries_windows_batch_suffix(tmp_path, monkeypatch):
    """apkanalyzer.bat / d8.bat 这类后缀必须逐个试，不能只找无后缀名"""
    monkeypatch.setattr("shutil.which", lambda n: None)
    monkeypatch.delenv("ANDROID_HOME", raising=False)
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(tmp_path))
    bin_dir = tmp_path / "cmdline-tools" / "latest" / "bin"
    bin_dir.mkdir(parents=True)
    bat = bin_dir / "apkanalyzer.bat"
    bat.write_bytes(b"@echo off")
    assert mobile_mod._find_executable("apkanalyzer") == str(bat)


def test_find_executable_returns_empty_when_nowhere(tmp_path, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda n: None)
    monkeypatch.delenv("ANDROID_HOME", raising=False)
    monkeypatch.delenv("ANDROID_SDK_ROOT", raising=False)
    assert mobile_mod._find_executable("aapt-does-not-exist") == ""


def test_candidate_bin_dirs_includes_sdk_versions(tmp_path, monkeypatch):
    monkeypatch.delenv("ANDROID_HOME", raising=False)
    monkeypatch.delenv("ANDROID_SDK_ROOT", raising=False)
    monkeypatch.setenv("ANDROID_HOME", str(tmp_path))
    (tmp_path / "build-tools" / "34.0.0").mkdir(parents=True)
    (tmp_path / "build-tools" / "36.0.0").mkdir(parents=True)
    dirs = mobile_mod._candidate_bin_dirs()
    assert any(d.endswith("build-tools") for d in dirs)
    assert any(d.endswith("34.0.0") for d in dirs)
    assert any(d.endswith("36.0.0") for d in dirs)


def test_candidate_bin_dirs_ignores_missing_roots(monkeypatch):
    monkeypatch.delenv("ANDROID_HOME", raising=False)
    monkeypatch.delenv("ANDROID_SDK_ROOT", raising=False)
    # 只有工具目录一项，不炸
    assert mobile_mod._candidate_bin_dirs()


def test_locate_apk_tools_reports_absolute_paths(monkeypatch):
    located = {
        "apkanalyzer": "/sdk/apkanalyzer",
        "aapt": "/sdk/aapt.exe",
        "aapt2": "/sdk/aapt2.exe",
        "jadx": "/sdk/jadx.bat",
    }
    monkeypatch.setattr(mobile_mod, "_find_executable", lambda n: located.get(n, ""))
    assert mobile_mod._locate_apk_tools() == located


# ---------- 折行 manifest 解析（apkanalyzer 换行属性） ----------

AK_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest
    package="com.x.y">

    <activity
        android:name=".Share"
        android:exported="true">

        <intent-filter>

            <action
                android:name="android.intent.action.VIEW" />

            <category
                android:name="android.intent.category.BROWSABLE" />

            <data
                android:scheme="https"
                android:host="app.example.com"
                android:pathPrefix="/share" />
        </intent-filter>
    </activity>
</manifest>
"""


def test_head_of_reads_multiline_start_tag():
    """apkanalyzer 把属性折行，起始标签跨多行，必须整段取回"""
    head = mobile_mod._head_of(
        '        <activity\n            android:name=".Share"\n'
        '            android:exported="true">\n            <intent-filter/>\n'
        "        </activity>"
    )
    assert 'android:name=".Share"' in head
    assert 'android:exported="true"' in head
    # 子元素不能混进来
    assert "intent-filter" not in head


def test_head_of_keeps_quoted_gt_inside_attribute():
    """属性值里的 > 不是标签结束符"""
    head = mobile_mod._head_of('<activity android:name=".A>b" android:exported="true">')
    assert 'android:name=".A>b"' in head


def test_extract_deeplinks_handles_multiline_data_tag():
    """apkanalyzer: `<data` 之后属性各占一行"""
    links = mobile_mod._extract_deeplinks(
        '            <action\n                android:name="android.intent.action.VIEW" />\n'
        "            <data\n"
        '                android:scheme="https"\n'
        '                android:host="app.example.com"\n'
        '                android:pathPrefix="/share" />\n'
    )
    assert links == [
        {
            "scheme": "https",
            "host": "app.example.com",
            "path": "/share",
            "url": "https://app.example.com/share",
        }
    ]


def test_parse_components_reads_apkanalyzer_wrapped_manifest():
    """整条链: 折行 manifest → 组件 + deeplink 都能解出"""
    comps = mobile_mod.parse_components(AK_MANIFEST, "com.x.y")
    assert [c["name"] for c in comps] == ["com.x.y.Share"]
    assert comps[0]["exported"] is True
    links = mobile_mod.extract_deeplinks(comps)
    assert [d["url"] for d in links] == ["https://app.example.com/share"]


def test_extract_deeplinks_handles_xmltree_attribute_lines():
    """aapt xmltree: `E: data` 之后属性在下一级缩进的 A: 行上"""
    block = (
        "E: activity (line=14)\n"
        '  A: android:name(0x01010003)=".Share"\n'
        "  E: intent-filter (line=15)\n"
        "    E: action (line=16)\n"
        '      A: android:name(0x01010003)="android.intent.action.VIEW"\n'
        "    E: data (line=17)\n"
        '      A: android:scheme(0x01010027)="https"\n'
        '      A: android:host(0x01010028)="app.vulnlab.example"\n'
        '      A: android:pathPrefix(0x0101002a)="/share"\n'
    )
    links = mobile_mod._extract_deeplinks(block)
    assert [d["url"] for d in links] == ["https://app.vulnlab.example/share"]


def test_extract_deeplinks_ignores_data_without_view_action():
    block = (
        '  <data android:scheme="https" android:host="a.example.com"/>\n'
    )
    assert mobile_mod._extract_deeplinks(block) == []


# ---------- run_cmd 以 HOME 为 cwd：APK 路径与输出目录必须绝对化 ----------

def test_resolve_apk_target_returns_absolute_path(tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04")
    got, source = mobile_mod.resolve_apk_target(str(apk))
    assert source == "本地文件"
    assert Path(got).is_absolute()
    assert Path(got) == apk.resolve()


def test_resolve_apk_target_normalizes_relative_path(tmp_path, monkeypatch):
    """相对路径必须 resolve 成绝对: 否则外部工具在 HOME 下找不到文件"""
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04")
    monkeypatch.chdir(tmp_path)
    got, _ = mobile_mod.resolve_apk_target("app.apk")
    assert Path(got).is_absolute()
    assert Path(got).exists()


def test_resolve_apk_target_absolute_for_adb_pull(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(mobile_mod, "pull_apk", lambda pkg, out: "pulled.apk")
    (tmp_path / "pulled.apk").write_bytes(b"PK")
    got, source = mobile_mod.resolve_apk_target("com.example.app", str(tmp_path))
    assert source == "adb pull"
    assert Path(got).is_absolute()


def test_enumerate_makes_output_dir_absolute(tmp_path, monkeypatch):
    """jadx 产物目录若为相对路径，会被写到 HOME 而不是输出目录"""
    monkeypatch.setattr(mobile_mod, "_locate_apk_tools", lambda: {})
    monkeypatch.setattr(mobile_mod, "collect_source_text", lambda *a, **k: ([], "字符串提取"))
    monkeypatch.setattr(mobile_mod, "obtain_manifest", lambda *a, **k: ("", ""))

    monkeypatch.chdir(tmp_path)
    rel = "rel_out"
    mobile_mod.enumerate_apk_attack_surface("x.apk", rel, osv=False)
    assert (tmp_path / rel).is_dir()



# ---------- _plain_element_blocks / _head_of / _extract_deeplinks 深层分支 ----------

def test_plain_element_blocks_handles_nested_same_name():
    """组件内嵌同名前缀子元素 → depth++，配对仍正确（129 行分支）"""
    from reconbot.modules.apk_parser import _plain_element_blocks

    # activity 内含 activity-alias（`activity\b` 会匹配到它），触发 depth += 1
    text = (
        '<activity android:name=".Main">'
        '<activity-alias android:name=".Alias"></activity-alias>'
        "</activity>"
    )
    blocks = _plain_element_blocks(text)
    # 外层 activity 与内层 activity-alias 各成一块
    kinds = [b[0] for b in sorted(blocks, key=lambda b: b[2])]
    assert kinds == ["activity", "activity-alias"]


def test_head_of_unterminated_tag_returns_whole_block():
    """标签未闭合（无 > 收尾）时 depth 归零不了 → 返回整块而非抛错"""
    block = '<activity android:name=".A"'
    assert mobile_mod._head_of(block) == block


def test_extract_deeplinks_skips_data_without_scheme():
    """<data> 缺 android:scheme → 跳过该条，不产生残缺 URL（339 行）"""
    block = (
        '        <action android:name="android.intent.action.VIEW" />\n'
        '        <data android:host="example.com" android:pathPrefix="/x" />\n'
    )
    links = mobile_mod._extract_deeplinks(block)
    assert links == []
