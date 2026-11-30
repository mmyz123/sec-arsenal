# -*- coding: utf-8 -*-
"""fingerprint_apk 单元测试·结构识别与输出契约（合成 APK，无设备/无外网依赖）。
运行： python -m pytest tests/unit/test_fingerprint_apk.py -v
"""
import os
import tempfile
import unittest
import zipfile

from _fp_common import _ROOT, _fp, _make_apk, fp_mod  # noqa: F401


class TestFrameworkDetection(unittest.TestCase):
    """L1: 跨平台框架识别"""

    def test_flutter_detected(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libflutter.so", b"\x00"),
            ("assets/flutter_assets/kernel_blob.bin", b"\x00"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        layers = r["data"]["layers"]
        fw = [l for l in layers if l["type"] == "framework" and l["name"] == "flutter"]
        self.assertTrue(fw, "flutter not detected")
        self.assertEqual(fw[0]["confidence"], "high")

    def test_react_native_detected(self):
        apk, td = _make_apk([
            ("assets/index.android.bundle", b"var x;"),
            ("lib/arm64-v8a/libhermes.so", b"\x00"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        layers = r["data"]["layers"]
        fw = [l for l in layers if l["type"] == "framework" and l["name"] == "react_native"]
        self.assertTrue(fw, "react_native not detected")

    def test_ionic_detected(self):
        apk, td = _make_apk([
            ("assets/www/index.html", b"<html>"),
            ("assets/www/cordova.js", b"// cordova"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        layers = r["data"]["layers"]
        fw = [l for l in layers if l["type"] == "framework" and l["name"] == "ionic_cordova"]
        self.assertTrue(fw, "ionic_cordova not detected")

    def test_xamarin_detected(self):
        apk, td = _make_apk([
            ("lib/armeabi-v7a/libmonodroid.so", b"\x00"),
            ("assemblies/MyApp.dll", b"\x00"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        layers = r["data"]["layers"]
        fw = [l for l in layers if l["type"] == "framework" and l["name"] == "xamarin"]
        self.assertTrue(fw, "xamarin not detected")

    def test_unity_detected(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libunity.so", b"\x00"),
            ("assets/bin/Data/00000.resS", b"\x00"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        layers = r["data"]["layers"]
        fw = [l for l in layers if l["type"] == "framework" and l["name"] == "unity"]
        self.assertTrue(fw, "unity not detected")

    def test_native_android_when_no_framework(self):
        apk, td = _make_apk([
            ("classes.dex", b"dex\n"),
            ("AndroidManifest.xml", b"<manifest/>"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        layers = r["data"]["layers"]
        fw = [l for l in layers if l["type"] == "framework"]
        self.assertTrue(fw)
        self.assertEqual(fw[0]["name"], "native_android")
class TestNativeLibDetection(unittest.TestCase):
    """L2: Native 底层库识别"""

    def test_known_libs_listed(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libssl.so", b"\x00"),
            ("lib/arm64-v8a/libcrypto.so", b"\x00"),
            ("lib/arm64-v8a/libz.so", b"\x00"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        native = [l for l in r["data"]["layers"] if l["type"] == "native_lib"]
        names = {l["name"] for l in native}
        self.assertIn("openssl", names)
        self.assertIn("zlib", names)

    def test_unknown_lib_listed(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libfoo.so", b"\x00"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        native = [l for l in r["data"]["layers"] if l["type"] == "native_lib"]
        names = {l["name"] for l in native}
        self.assertIn("libfoo.so", names)
class TestH5Detection(unittest.TestCase):
    """L3: H5 前端框架识别"""

    def test_jquery_version_extracted(self):
        apk, td = _make_apk([
            ("assets/www/jquery-3.6.0.min.js", b"/*! jQuery v3.6.0 */"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        h5 = [l for l in r["data"]["layers"]
              if l["type"] == "webview_h5" and l["name"] == "jquery"]
        self.assertTrue(h5, "jquery not detected")
        self.assertEqual(h5[0]["version"], "3.6.0")
        self.assertEqual(h5[0]["confidence"], "high")
class TestLanguageDetection(unittest.TestCase):
    """L5: 应用代码层语言判定"""

    def test_kotlin_detected(self):
        apk, td = _make_apk([
            ("META-INF/module.kotlin_module", b"\x00"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        lang = [l for l in r["data"]["layers"] if l["type"] == "application"]
        self.assertTrue(lang)
        self.assertEqual(lang[0]["name"], "kotlin")

    def test_java_detected(self):
        apk, td = _make_apk([
            ("classes.dex", b"dex\n035"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        lang = [l for l in r["data"]["layers"] if l["type"] == "application"]
        self.assertTrue(lang)
        self.assertEqual(lang[0]["name"], "java")
class TestHardeningDetection(unittest.TestCase):
    """L6: 加固/混淆识别（静态特征）"""

    def test_packer_detected(self):
        apk, td = _make_apk([
            ("lib/armeabi-v7a/libjiagu.so", b"\x00"),
            ("classes.dex", b"com.stub.StubApp"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        hard = [l for l in r["data"]["layers"] if l["type"] == "hardening"]
        names = {l["name"] for l in hard}
        self.assertIn("jiagu_360", names)

    def test_no_packer(self):
        apk, td = _make_apk([
            ("classes.dex", b"normal app"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        hard = [l for l in r["data"]["layers"] if l["type"] == "hardening"]
        names = {l["name"] for l in hard}
        self.assertIn("none_detected", names)
class TestSDKDetection(unittest.TestCase):
    """L4: 第三方 SDK 识别"""

    def test_firebase_detected(self):
        apk, td = _make_apk([
            ("classes.dex", b"com.google.firebase.auth.FirebaseAuth"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        sdk = [l for l in r["data"]["layers"] if l["type"] == "sdk"]
        names = {l["name"] for l in sdk}
        self.assertIn("firebase", names)

    def test_okhttp_detected(self):
        apk, td = _make_apk([
            ("classes.dex", b"okhttp3.OkHttpClient"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        sdk = [l for l in r["data"]["layers"] if l["type"] == "sdk"]
        names = {l["name"] for l in sdk}
        self.assertIn("okhttp", names)
class TestOutputSchema(unittest.TestCase):
    """输出 schema 完整性"""

    def test_required_keys(self):
        apk, td = _make_apk([
            ("classes.dex", b"dex\n035"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        data = r["data"]
        self.assertIn("apk", data)
        self.assertIn("sources_dir", data)
        self.assertIn("layers", data)
        self.assertIn("cves", data)
        self.assertIsInstance(data["layers"], list)

    def test_layer_schema(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libflutter.so", b"\x00"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        for layer in r["data"]["layers"]:
            self.assertIn("type", layer)
            self.assertIn("name", layer)
            self.assertIn("version", layer)
            self.assertIn("confidence", layer)
            self.assertIn("evidence", layer)
            self.assertIn(layer["confidence"], ("high", "medium", "low"))
class TestErrorHandling(unittest.TestCase):
    """错误处理"""

    def test_missing_apk(self):
        r = fp_mod.fingerprint_apk("/nonexistent/path.apk")
        self.assertFalse(r["success"])
        self.assertIn("不存在", r["error"])

    def test_invalid_zip(self):
        td = tempfile.mkdtemp()
        bad = os.path.join(td, "bad.apk")
        with open(bad, "wb") as f:
            f.write(b"not a zip")
        r = fp_mod.fingerprint_apk(bad)
        self.assertFalse(r["success"])
class TestNativeLibNoDuplicate(unittest.TestCase):
    """#1: 已识别 .so 不应再以原名重复列 unknown"""

    def test_known_so_not_duplicated(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libcrypto.so", b"OpenSSL 1.0.2k"),
            ("lib/arm64-v8a/libunknown.so", b"\x00"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        native = [l for l in r["data"]["layers"] if l["type"] == "native_lib"]
        names_versions = {(l["name"], l["version"]) for l in native}
        # openssl 识别后，不应有 libcrypto.so 再列一条 unknown
        self.assertIn(("openssl", "1.0.2k"), names_versions)
        so_names = [l["name"] for l in native]
        self.assertNotIn("libcrypto.so", so_names)
        # libunknown.so 仍应存在
        self.assertIn("libunknown.so", so_names)

    def test_multiple_known_sos(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libssl.so", b"OpenSSL 3.0.7"),
            ("lib/arm64-v8a/libcrypto.so", b"OpenSSL 3.0.7"),
            ("lib/arm64-v8a/libz.so", b"zlib 1.2.12"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        native = [l for l in r["data"]["layers"] if l["type"] == "native_lib"]
        so_names = [l["name"] for l in native]
        # libssl.so 和 libcrypto.so 都映射到 openssl，只应出现一次 openssl
        self.assertEqual(so_names.count("openssl"), 1)
        self.assertNotIn("libssl.so", so_names)
        self.assertNotIn("libcrypto.so", so_names)
        self.assertIn("zlib", so_names)
class TestIonicStrongWeak(unittest.TestCase):
    """#3: ionic_cordova 强/弱信号分离"""

    def test_strong_only_high_confidence(self):
        apk, td = _make_apk([
            ("assets/www/cordova.js", b"// cordova"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        fw = [l for l in r["data"]["layers"]
              if l["type"] == "framework" and l["name"] == "ionic_cordova"]
        self.assertTrue(fw, "ionic_cordova not detected")
        self.assertEqual(fw[0]["confidence"], "high")

    def test_weak_only_low_confidence(self):
        apk, td = _make_apk([
            ("assets/www/index.html", b"<html>"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        fw_strong = [l for l in r["data"]["layers"]
                     if l["type"] == "framework" and l["name"] == "ionic_cordova"]
        fw_likely = [l for l in r["data"]["layers"]
                     if l["type"] == "framework" and l["name"] == "ionic_cordova_likely"]
        self.assertFalse(fw_strong, "ionic_cordova should NOT be high confidence with only weak signals")
        self.assertTrue(fw_likely, "ionic_cordova_likely should be detected with weak signals")
        self.assertEqual(fw_likely[0]["confidence"], "low")
class TestDecompileGracefulDegradation(unittest.TestCase):
    """#4: 反编译失败时 zip 层照常"""

    def test_no_sources_dir_still_returns_layers(self):
        td = tempfile.mkdtemp()
        apk = os.path.join(td, "test.apk")
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("lib/arm64-v8a/libssl.so", b"OpenSSL 3.0.7")
            zf.writestr("classes.dex", b"dex\n035")
        # 不传 sources_dir → 触发 decompile（会失败于合成 APK）
        # 但不应 return fail，而应 success=True + degraded 非空
        r = fp_mod.fingerprint_apk(apk)
        self.assertTrue(r["success"], r["error"])
        data = r["data"]
        self.assertIn("degraded", data)
        self.assertTrue(len(data["degraded"]) > 0, "degraded should be non-empty when decompile fails")
        # L2 Native 层仍应有结果
        native = [l for l in data["layers"] if l["type"] == "native_lib"]
        self.assertTrue(native, "native_lib layer should still be present")

    def test_provided_sources_dir_skips_decompile(self):
        td = tempfile.mkdtemp()
        apk = os.path.join(td, "test.apk")
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", b"dex\n035")
        r = fp_mod.fingerprint_apk(apk, sources_dir=td)
        self.assertTrue(r["success"], r["error"])
        # degraded 可能含 SDK 基线不可用（aapt 缺失），但不应含反编译失败
        degraded = r["data"]["degraded"]
        self.assertFalse(any("反编译" in d for d in degraded),
                         "should not have decompile degradation when sources_dir is provided")
class TestP1Obfuscation(unittest.TestCase):
    """P1-6: 混淆检测 + confidence 降级"""

    def test_short_packages_flag_obfuscated(self):
        # 直接测试 _detect_hardening 的混淆检测
        import importlib
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        mod = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))

        td = tempfile.mkdtemp()
        apk = os.path.join(td, "test.apk")
        # 大量短包名 + 已知文件
        short_pkgs = b"".join(b"a.b.cd\n" for _ in range(60))
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", short_pkgs)
        with zipfile.ZipFile(apk) as zf:
            names = zf.namelist()
            layers, obfuscated = mod._detect_hardening(apk, zf, names)
        self.assertTrue(obfuscated, "should detect obfuscation from short packages")
        hardening = [l for l in layers if l["name"] == "r8_proguard_static"]
        self.assertTrue(hardening, "r8_proguard_static layer should be present")
class TestP2H5VersionRegex(unittest.TestCase):
    """P2-6A: vue/react/angular 版本正则捕获组"""

    def test_vue_version_captured(self):
        import importlib
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        mod = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        pat = dict(mod._H5_FRAMEWORK_PATTERNS)
        m = pat["vue"].search("vue@2.6.14.min.js")
        self.assertIsNotNone(m, "vue pattern should match vue@2.6.14.min.js")
        self.assertGreaterEqual(m.lastindex or 0, 1, "should have version capture group")

    def test_react_version_captured(self):
        import importlib
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        mod = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        pat = dict(mod._H5_FRAMEWORK_PATTERNS)
        m = pat["react"].search("react-16.13.1.min.js")
        self.assertIsNotNone(m, "react pattern should match react-16.13.1.min.js")

    def test_angular_version_captured(self):
        import importlib
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        mod = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        pat = dict(mod._H5_FRAMEWORK_PATTERNS)
        m = pat["angular"].search("angular-1.5.0.min.js")
        self.assertIsNotNone(m, "angular pattern should match angular-1.5.0.min.js")
class TestP2WebviewH5Whitelist(unittest.TestCase):
    """P2-5: webview_h5 类型组件进入 frameworks_for_cve 列表"""

    def test_webview_h5_entered_cve(self):
        td2 = tempfile.mkdtemp()
        apk2 = os.path.join(td2, "test.apk")
        with zipfile.ZipFile(apk2, "w") as zf:
            zf.writestr("classes.dex", b"package com.test;\n")
            zf.writestr("assets/www/js/jquery-1.11.3.min.js", "/* jquery 1.11.3 */")
        r = _fp(apk2)
        self.assertTrue(r["success"], r["error"])
        h5_layers = [l for l in r["data"]["layers"] if l["type"] == "webview_h5"]
        self.assertTrue(h5_layers, "should detect jquery as webview_h5 layer")
        jquery_layer = [l for l in h5_layers if l["name"] == "jquery"][0]
        self.assertEqual(jquery_layer["version"], "1.11.3")
        cve_ids = [c.get("cve") for c in r["data"]["cves"] if isinstance(c, dict)]
        self.assertIn("CVE-2020-11022", cve_ids,
                       "jQuery 1.11.3 should produce CVE-2020-11022 via webview_h5")
class TestP13WebViewClasses(unittest.TestCase):
    """TEST 30/31: dexdump class 解析 + 调用类 evidence"""

    def test_dexdump_extracts_class(self):
        import importlib
        import os
        import subprocess
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))

        M._find_dexdump = lambda: "fake_dexdump"
        original_run = subprocess.run
        FAKE_OUTPUT = (
            "Class descriptor   : 'Lcom/evil/WebViewBridge;'\n"
            "    name              'addJavascriptInterface'\n"
            "    name              'loadUrl'\n"
        )
        class FakeResult:
            returncode = 0
            stdout = FAKE_OUTPUT
            stderr = ""
        subprocess.run = lambda *a, **kw: FakeResult()

        try:
            t = tempfile.mkdtemp()
            p = os.path.join(t, "x.apk")
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("classes.dex", b"dummy")
            zf = zipfile.ZipFile(p)
            result = M._extract_dex_dexdump(zf, [n for n in zf.namelist()], t)
            cls_set = result["webview_api_classes"].get("addJavascriptInterface", set())
            self.assertTrue(cls_set, "Should capture class for addJavascriptInterface")
            self.assertTrue(any("WebViewBridge" in c for c in cls_set))
        finally:
            subprocess.run = original_run

    def test_light_mode_evidence_contains_class(self):
        """light 模式 layer 的 evidence 应含 class:L..."""
        import importlib
        import os
        import subprocess
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))

        M._find_dexdump = lambda: "fake_dexdump"
        original_run = subprocess.run
        FAKE_OUTPUT = (
            "Class descriptor   : 'Lcom/evil/Bridge;'\n"
            "    name              'addJavascriptInterface'\n"
        )
        class FakeResult:
            returncode = 0
            stdout = FAKE_OUTPUT
            stderr = ""
        subprocess.run = lambda *a, **kw: FakeResult()

        try:
            t = tempfile.mkdtemp()
            p = os.path.join(t, "x.apk")
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("classes.dex", b"dummy")
            r = M.fingerprint_apk(p, light=True)
            self.assertTrue(r["success"], r.get("error"))
            webview = [l for l in r["data"]["layers"]
                       if l["type"] == "webview_h5"
                       and l["name"].startswith("webview_risk_")]
            for wl in webview:
                self.assertTrue(
                    any("class:" in e for e in wl["evidence"]),
                    "evidence should contain class: for light mode")
        finally:
            subprocess.run = original_run
class TestP25ReactNativeBundle(unittest.TestCase):
    """TEST 34/35: RN 版本从 JS bundle 抽取"""

    def test_react_native_version_in_bundle(self):
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        p = os.path.join(t, "rn.apk")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("assets/index.android.bundle",
                       b'{"react-native":"0.72.4","name":"app"}')
        ls = M._detect_h5_frameworks(
            zipfile.ZipFile(p),
            [n for n in zipfile.ZipFile(p).namelist()])
        rn_layers = [l for l in ls if l["name"] == "react-native"]
        self.assertTrue(rn_layers, "react-native should be detected from bundle")
        self.assertEqual(rn_layers[0]["version"], "0.72.4")

    def test_react_native_no_version_stays_unknown(self):
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        p = os.path.join(t, "rn.apk")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("assets/index.android.bundle", b'{"name":"app"}')
        ls = M._detect_h5_frameworks(
            zipfile.ZipFile(p),
            [n for n in zipfile.ZipFile(p).namelist()])
        rn_layers = [l for l in ls if l["name"] == "react-native"]
        self.assertEqual(len(rn_layers), 0, "no react-native version should mean no layer")
class TestP26MultiVersion(unittest.TestCase):
    """TEST 36/37: 跨 DEX 版本聚合"""

    def test_extract_sdk_version_max(self):
        import importlib
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        v, allv = M._extract_sdk_version(
            "okhttp", {"okhttp/3.10.0", "okhttp/4.9.2", "okhttp/3.12.0"})
        self.assertEqual(v, "4.9.2")
        self.assertEqual(set(allv), {"3.10.0", "3.12.0", "4.9.2"})

    def test_multi_version_evidence(self):
        """跨 DEX 多版本时 evidence 应含 multi_version:..."""
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        p = os.path.join(t, "x.apk")
        dex_content = b"okhttp/3.10.0 okhttp/4.9.2 okhttp/3.12.0 com.squareup.okhttp3"
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("classes.dex", dex_content)
        zf = zipfile.ZipFile(p)
        names = zf.namelist()
        ls = M._detect_sdks(zf, names, None)
        okhttp_layers = [l for l in ls if l["name"] == "okhttp"]
        self.assertTrue(okhttp_layers)
        ev = okhttp_layers[0]["evidence"]
        self.assertTrue(any("multi_version:" in e for e in ev),
                        f"evidence should contain multi_version: {ev}")
        self.assertEqual(okhttp_layers[0]["version"], "4.9.2")
class TestP13RawBytesExistence(unittest.TestCase):
    """TEST 38/42: P1-3a light 模式 WebView API 原始字节存在性 + 字段回传"""

    def test_raw_bytes_webview_api_hit(self):
        """原始 dex 字节含 addJavascriptInterface 应被命中（不依赖 dexdump）。"""
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        fake_dex = os.path.join(t, "classes.dex")
        with open(fake_dex, "wb") as f:
            f.write(b"\x00addJavascriptInterface\x00loadUrl\x00setJavaScriptEnabled\x00plain")
        apk = os.path.join(t, "f.apk")
        with zipfile.ZipFile(apk, "w") as z:
            z.write(fake_dex, "classes.dex")
        with zipfile.ZipFile(apk) as z:
            res = M._extract_dex_dexdump(z, ["classes.dex"], t)
        self.assertGreaterEqual(
            res["webview_api_hits"].get("addJavascriptInterface", 0), 1)
        self.assertGreaterEqual(
            res["webview_api_hits"].get("loadUrl", 0), 1)

    def test_light_mode_returns_webview_fields(self):
        """light 模式返回 data 应含 webview_api_hits 和 webview_api_classes 字段。"""
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        dex_content = b"\x00addJavascriptInterface\x00loadUrl\x00"
        apk = os.path.join(t, "x.apk")
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", dex_content)
        r = M.fingerprint_apk(apk, light=True)
        self.assertTrue(r["success"], r.get("error"))
        data = r["data"]
        self.assertIsInstance(data.get("webview_api_hits"), dict)
        self.assertIsInstance(data.get("webview_api_classes"), dict)

    def test_non_light_mode_webview_fields_empty(self):
        """非 light 模式 webview_api_hits 和 webview_api_classes 应为空 dict。"""
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        apk = os.path.join(t, "x.apk")
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", b"dummy")
        r = M.fingerprint_apk(apk, sources_dir=t)
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["data"].get("webview_api_hits", {}), {})
        self.assertEqual(r["data"].get("webview_api_classes", {}), {})
class TestP25RNVersionExtract(unittest.TestCase):
    """TEST 40/41: P2-5 RN 版本抽取"""

    def test_rn_version_from_bundle(self):
        """从 index.android.bundle 抽取 react-native 版本。"""
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        apk = os.path.join(t, "rn.apk")
        with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("assets/index.android.bundle",
                       b'{"dependencies":{"react-native":"0.72.0"}} react-native@0.72.0')
            z.writestr("classes.dex", b"react-native@0.72.0 placeholder")
        r = M.fingerprint_apk(apk, light=True)
        fw = {l["name"]: l for l in (r.get("data") or {}).get("layers", [])}
        self.assertEqual(fw.get("react_native", {}).get("version"), "0.72.0")

    def test_no_rn_signal_no_layer(self):
        """无 RN 信号的 APK 不产出 react_native 层。"""
        import importlib
        import os
        import tempfile
        import zipfile
        # S9：经包路径加载；reload 保持「每次 fresh exec」语义
        M = importlib.reload(importlib.import_module("secdroid.detection.fingerprint_apk"))
        t = tempfile.mkdtemp()
        apk = os.path.join(t, "plain.apk")
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", b"com.example.plain.App")
        r = M.fingerprint_apk(apk, light=True)
        fw = {l["name"]: l for l in (r.get("data") or {}).get("layers", [])}
        self.assertNotIn("react_native", fw)


if __name__ == "__main__":
    unittest.main()
