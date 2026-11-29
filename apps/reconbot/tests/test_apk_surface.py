"""APK 攻击面枚举单测: 全部 run_cmd / network mock，不启动 aapt/jadx/adb，不触网"""
from __future__ import annotations

import zipfile

import pytest

import reconbot.modules.mobile as mobile_mod

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.vuln" android:versionName="1.2.3" android:versionCode="42">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34"/>
    <application android:label="VulnApp">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
        <activity android:name=".AdminPanel" android:exported="true" android:permission="com.example.PRIV"/>
        <activity android:name=".DeepLinkActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW"/>
                <category android:name="android.intent.category.BROWSABLE"/>
                <data android:scheme="https" android:host="app.example.com" android:pathPrefix="/open"/>
            </intent-filter>
        </activity>
        <service android:name=".SyncService" android:exported="false"/>
        <receiver android:name="com.example.vuln.BootReceiver" android:exported="true"/>
        <provider android:name=".DataProvider" android:exported="true"
                  android:authorities="com.example.vuln.provider"/>
        <provider android:name=".SafeProvider" android:exported="true"
                  android:authorities="com.example.vuln.safe" android:readPermission="com.example.READ"
                  android:writePermission="com.example.WRITE"/>
    </application>
</manifest>
"""

WEBVIEW_SOURCE = [
    'webView.addJavascriptInterface(new JsBridge(), "android");',
    'settings.setAllowFileAccess(true);',
    'String base = "https://api.example.com/v1/login";',
    'okhttp3.OkHttpClient client;',
]


class _CP:
    def __init__(self, returncode=0, stdout=""):
        self.returncode = returncode
        self.stdout = stdout


def _by_name(mapping):
    """按 argv[0]（及第二段子命令）分派的假 run_cmd"""

    def fake(cmd, timeout=60, cwd=None):
        key = cmd[0] if isinstance(cmd, list) else cmd
        for name, out in mapping.items():
            if key == name or key.endswith(name):
                return out if isinstance(out, _CP) else _CP(0, out)
        return _CP(1, "")

    return fake


# ---------- 组件 / deeplink / Provider ----------

def test_parse_components_flags_exported_without_permission():
    comps = mobile_mod.parse_components(MANIFEST, "com.example.vuln")
    by_name = {c["name"]: c for c in comps}
    assert by_name["com.example.vuln.MainActivity"]["high_value"] is True
    assert "导出且无权限限制" in by_name["com.example.vuln.MainActivity"]["risk"]
    # 导出但声明了 permission → 不算高价值
    admin = by_name["com.example.vuln.AdminPanel"]
    assert admin["exported"] is True
    assert admin["high_value"] is False
    assert admin["permission"] == "com.example.PRIV"


def test_parse_components_not_exported_is_low():
    comps = mobile_mod.parse_components(MANIFEST, "com.example.vuln")
    svc = next(c for c in comps if c["type"] == "service")
    assert svc["exported"] is False
    assert svc["high_value"] is False


def test_parse_components_sorts_high_value_first():
    comps = mobile_mod.parse_components(MANIFEST, "com.example.vuln")
    flags = [c["high_value"] for c in comps]
    assert flags == sorted(flags, reverse=True)


def test_parse_components_name_from_tag_not_child():
    """子元素 <action android:name=...> 不能污染组件名"""
    comps = mobile_mod.parse_components(MANIFEST, "com.example.vuln")
    names = [c["name"] for c in comps]
    assert "android.intent.category.LAUNCHER" not in names
    assert "android.intent.action.VIEW" not in names


def test_parse_components_accepts_xmltree_form():
    """aapt xmltree 形式（A: 行、16 进制布尔）也要能解析"""
    xmltree = (
        'E: activity (line=20)\n'
        '  A: http://schemas.android.com/apk/res/android:name(0x01010003)="com.x.Main"\n'
        '  A: http://schemas.android.com/apk/res/android:exported(0x01010010)=(type 0x12)0xffffffff\n'
        '  E: intent-filter (line=21)\n'
        '    E: data (line=22)\n'
        '      A: ...:scheme(0x01010027)="myapp"\n'
    )
    comps = mobile_mod.parse_components(xmltree, "com.x")
    assert len(comps) == 1
    assert comps[0]["name"] == "com.x.Main"
    assert comps[0]["exported"] is True
    # scheme=myapp 不是 http/https → 不进 deeplink
    assert comps[0]["deeplinks"] == []


def test_provider_permission_faces():
    comps = mobile_mod.parse_components(MANIFEST, "com.example.vuln")
    provs = {c["name"]: c for c in comps if c["type"] == "provider"}
    opened = provs["com.example.vuln.DataProvider"]
    assert opened["high_value"] is True
    assert any("路径遍历" in r for r in opened["risk"])
    safe = provs["com.example.vuln.SafeProvider"]
    # 读写权限都声明了 → 不是高价值
    assert safe["high_value"] is False


def test_extract_deeplinks_view_http_only():
    comps = mobile_mod.parse_components(MANIFEST, "com.example.vuln")
    links = mobile_mod.extract_deeplinks(comps)
    assert len(links) == 1
    assert links[0]["url"] == "https://app.example.com/open"
    assert links[0]["component"] == "com.example.vuln.DeepLinkActivity"


def test_extract_package_info_from_plain_manifest():
    info = mobile_mod.extract_package_info(MANIFEST)
    assert info == {
        "package": "com.example.vuln",
        "version_name": "1.2.3",
        "version_code": "42",
        "min_sdk": "21",
        "target_sdk": "34",
    }


# ---------- WebView / 端点 / 库 ----------

def test_scan_webview_finds_both_patterns():
    got = mobile_mod.scan_webview(WEBVIEW_SOURCE)
    kinds = {g["kind"] for g in got}
    assert "JS桥" in kinds
    assert "FileAccess" in kinds


def test_scan_webview_dedupes_indented_repeats():
    lines = ["  addJavascriptInterface(x, y);", "addJavascriptInterface(x, y);"]
    assert len(mobile_mod.scan_webview(lines)) == 1


def test_scan_webview_clean_source():
    assert mobile_mod.scan_webview(["System.out.println(1);"]) == []


def test_extract_endpoints_url_and_host():
    eps = mobile_mod.extract_endpoints(WEBVIEW_SOURCE)
    assert any(e["value"] == "https://api.example.com/v1/login" for e in eps)
    assert any(e["kind"] == "host" and e["value"] == "api.example.com" for e in eps)


def test_extract_endpoints_drops_schema_noise():
    eps = mobile_mod.extract_endpoints([
        'xmlns="http://schemas.android.com/apk/res/android"',
        'String u = "https://real.example.net/api/x";',
    ])
    values = [e["value"] for e in eps]
    assert "https://real.example.net/api/x" in values
    assert not any("schemas.android.com" in v for v in values)


def test_extract_endpoints_caps_output():
    lines = [f'"https://h{i}.example.com/x"' for i in range(mobile_mod.MOBILE_MAX_ENDPOINTS + 40)]
    assert len(mobile_mod.extract_endpoints(lines)) == mobile_mod.MOBILE_MAX_ENDPOINTS


def test_fingerprint_libraries():
    libs = mobile_mod.fingerprint_libraries(WEBVIEW_SOURCE)
    assert [lib["name"] for lib in libs] == ["OkHttp"]


# ---------- OSV ----------

class _OsvResp:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload or {"results": []}

    def json(self):
        return self._payload


class _OsvSession:
    def __init__(self, resp):
        self.resp = resp
        self.calls: list[dict] = []

    def post(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        if isinstance(self.resp, Exception):
            raise self.resp
        return self.resp


def test_query_osv_returns_hits():
    session = _OsvSession(_OsvResp(payload={"results": [{"vulns": [{"id": "GHSA-1"}, {"id": "CVE-2"}]}]}))
    got = mobile_mod.query_osv([{"name": "OkHttp", "ecosystem": "Maven"}], session=session)
    assert got == [{
        "library": "OkHttp", "ecosystem": "Maven",
        "vulnerabilities": ["GHSA-1", "CVE-2"], "count": 2,
    }]
    assert session.calls[0]["json"]["queries"][0]["package"]["name"] == "OkHttp"


def test_query_osv_http_error_is_soft():
    got = mobile_mod.query_osv(
        [{"name": "x", "ecosystem": "Maven"}], session=_OsvSession(_OsvResp(status=503))
    )
    assert got == []


def test_query_osv_exception_is_soft():
    got = mobile_mod.query_osv(
        [{"name": "x", "ecosystem": "Maven"}], session=_OsvSession(RuntimeError("boom"))
    )
    assert got == []


def test_query_osv_empty_packages():
    assert mobile_mod.query_osv([], session=_OsvSession(_OsvResp())) == []


def test_query_osv_uses_rate_limiter():
    waited: list[int] = []

    class _Limiter:
        def wait_if_needed(self):
            waited.append(1)

    mobile_mod.query_osv(
        [{"name": "x", "ecosystem": "Maven"}],
        session=_OsvSession(_OsvResp()), rate_limiter=_Limiter(),
    )
    assert waited == [1]


def test_query_osv_without_requests(monkeypatch):
    import reconbot.core.http as http_mod
    monkeypatch.setattr(http_mod, "HAS_REQUESTS", False)
    assert mobile_mod.query_osv([{"name": "x"}]) == []


# ---------- 入参定位 ----------

def test_resolve_apk_target_local_file(tmp_path):
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK")
    path, source = mobile_mod.resolve_apk_target(str(apk), tmp_path)
    assert path == str(apk)
    assert source == "本地文件"


def test_resolve_apk_target_directory_rejected(tmp_path):
    with pytest.raises(FileNotFoundError):
        mobile_mod.resolve_apk_target(str(tmp_path), tmp_path)


def test_resolve_apk_target_missing_path(tmp_path):
    with pytest.raises(FileNotFoundError):
        mobile_mod.resolve_apk_target(str(tmp_path / "nope.apk"), tmp_path)


def test_resolve_apk_target_invalid_name(tmp_path):
    with pytest.raises(FileNotFoundError):
        mobile_mod.resolve_apk_target("not a package!!", tmp_path)


def test_resolve_apk_target_package_via_adb(tmp_path, monkeypatch):
    pulled = tmp_path / "com.example.apk"
    pulled.write_bytes(b"PK")
    monkeypatch.setattr(mobile_mod, "pull_apk", lambda pkg, out: str(pulled))
    path, source = mobile_mod.resolve_apk_target("com.example.app", tmp_path)
    assert path == str(pulled)
    assert source == "adb pull"


def test_resolve_apk_target_package_pull_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(mobile_mod, "pull_apk", lambda pkg, out: None)
    with pytest.raises(FileNotFoundError):
        mobile_mod.resolve_apk_target("com.example.app", tmp_path)


# ---------- 三级降级 ----------

def test_obtain_manifest_prefers_apkanalyzer(monkeypatch, tmp_path):
    monkeypatch.setattr(mobile_mod, "run_cmd", _by_name({"apkanalyzer": MANIFEST}))
    text, level = mobile_mod.obtain_manifest("x.apk", "", tmp_path)
    assert level == mobile_mod.LEVEL_APKANALYZER
    assert "MainActivity" in text


def test_obtain_manifest_falls_back_to_aapt(monkeypatch, tmp_path):
    monkeypatch.setattr(mobile_mod, "run_cmd", _by_name({"aapt": 'E: activity\n  A: android:name="A"\n'}))
    text, level = mobile_mod.obtain_manifest("x.apk", "", tmp_path)
    assert level == mobile_mod.LEVEL_AAPT


def test_obtain_manifest_falls_back_to_strings(monkeypatch, tmp_path):
    monkeypatch.setattr(mobile_mod, "run_cmd", _by_name({}))
    monkeypatch.setattr(
        mobile_mod, "collect_apk_strings",
        lambda p, limit=0: ['android:name="com.x.Main"', 'android:exported="true"'],
    )
    text, level = mobile_mod.obtain_manifest("x.apk", "", tmp_path)
    assert level == mobile_mod.LEVEL_STRINGS
    assert 'android:exported="true"' in text


def test_obtain_manifest_nothing_found(monkeypatch, tmp_path):
    monkeypatch.setattr(mobile_mod, "run_cmd", _by_name({}))
    monkeypatch.setattr(mobile_mod, "collect_apk_strings", lambda p, limit=0: [])
    assert mobile_mod.obtain_manifest("x.apk", "", tmp_path) == ("", "")


def test_collect_apk_strings_reads_zip_members(tmp_path):
    apk = tmp_path / "s.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("classes.dex", "https://api.example.com/v1\x00addJavascriptInterface")
    strings = mobile_mod.collect_apk_strings(str(apk))
    joined = "\n".join(strings)
    assert "api.example.com" in joined
    assert "addJavascriptInterface" in joined


def test_collect_apk_strings_bad_zip(tmp_path):
    bad = tmp_path / "bad.apk"
    bad.write_bytes(b"not a zip")
    assert mobile_mod.collect_apk_strings(str(bad)) == []


def test_collect_source_text_falls_back_to_strings(monkeypatch, tmp_path):
    monkeypatch.setattr(mobile_mod, "run_cmd", _by_name({}))
    monkeypatch.setattr(mobile_mod, "collect_apk_strings", lambda p, limit=0: ["x"])
    lines, level = mobile_mod.collect_source_text("x.apk", "", tmp_path)
    assert lines == ["x"]
    assert level == mobile_mod.LEVEL_STRINGS


def test_collect_source_text_reads_jadx_java(monkeypatch, tmp_path):
    java_dir = tmp_path / "jadx" / "sources" / "com"
    java_dir.mkdir(parents=True)
    (java_dir / "A.java").write_text("webView.addJavascriptInterface(b, \"x\");", encoding="utf-8")

    def fake_jadx(cmd, timeout=60, cwd=None):
        return _CP(0, "")

    monkeypatch.setattr(mobile_mod, "run_cmd", fake_jadx)
    lines, level = mobile_mod.collect_source_text("x.apk", "jadx", tmp_path)
    assert level == mobile_mod.LEVEL_JADX
    assert any("addJavascriptInterface" in line for line in lines)


# ---------- 端到端编排 ----------

def test_enumerate_attack_surface_end_to_end(monkeypatch, tmp_path):
    monkeypatch.setattr(
        mobile_mod, "_locate_apk_tools",
        lambda: {"apkanalyzer": "apkanalyzer", "aapt": "aapt", "aapt2": "", "jadx": ""},
    )
    monkeypatch.setattr(
        mobile_mod, "run_cmd",
        _by_name({
            "aapt": (
                "package: name='com.example.vuln' versionCode='42' versionName='1.2.3'\n"
                "application-label:'VulnApp'\n"
            ),
            "apkanalyzer": MANIFEST,
        }),
    )
    monkeypatch.setattr(
        mobile_mod, "collect_source_text",
        lambda apk, jadx_bin, out: (WEBVIEW_SOURCE, mobile_mod.LEVEL_STRINGS),
    )
    monkeypatch.setattr(mobile_mod, "query_osv", lambda libs, **kw: [])

    got = mobile_mod.enumerate_apk_attack_surface("x.apk", tmp_path, osv=False)

    assert got["package_info"]["package"] == "com.example.vuln"
    assert got["levels"]["manifest"] == mobile_mod.LEVEL_APKANALYZER
    assert got["levels"]["source"] == mobile_mod.LEVEL_STRINGS
    assert any(c["high_value"] for c in got["components"])
    assert got["deeplinks"][0]["url"] == "https://app.example.com/open"
    assert len(got["providers"]) == 2
    assert {w["kind"] for w in got["webview"]} >= {"JS桥", "FileAccess"}
    assert got["libraries"] == [{"name": "OkHttp", "ecosystem": "Maven", "marker": "okhttp3"}]
    assert any("jadx" in d for d in got["degraded"])
