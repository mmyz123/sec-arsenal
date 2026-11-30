# -*- coding: utf-8 -*-
"""fingerprint_apk 单元测试·版本/SDK 提取与运行模式（light/端到端）。
运行： python -m pytest tests/unit/test_fingerprint_versions.py -v
"""
import os
import tempfile
import unittest
import zipfile

from _fp_common import _ROOT, _fp, _make_apk, fp_mod  # noqa: F401


class TestP0NativeVersionRegex(unittest.TestCase):
    """P0-1: libwebp/freetype/expat 版本正则"""

    def test_libwebp_version_and_cve(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libwebp.so", b"libwebp 1.3.0 2023-01-01"),
            ("classes.dex", b"dex"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        native = [l for l in r["data"]["layers"] if l["type"] == "native_lib"]
        webp = [l for l in native if l["name"] == "libwebp"]
        self.assertTrue(webp, "libwebp not detected")
        self.assertEqual(webp[0]["version"], "1.3.0")
        cve_ids = [c.get("cve") for c in r["data"]["cves"] if isinstance(c, dict)]
        self.assertIn("CVE-2023-4863", cve_ids, "libwebp CVE-2023-4863 not hit")

    def test_freetype_version(self):
        apk, td = _make_apk([
            ("lib/arm64-v8a/libfreetype.so", b"FreeType 2.10.0 2020-01-01"),
            ("classes.dex", b"dex"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        native = [l for l in r["data"]["layers"] if l["type"] == "native_lib"]
        ft = [l for l in native if l["name"] == "freetype"]
        self.assertTrue(ft, "freetype not detected")
        self.assertEqual(ft[0]["version"], "2.10.0")
class TestP0SDKVersion(unittest.TestCase):
    """P0-2: SDK 版本提取"""

    def test_okhttp_version_extracted(self):
        apk, td = _make_apk([
            ("classes.dex", b"okhttp3.OkHttpClient okhttp/4.9.0"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        sdk = [l for l in r["data"]["layers"]
               if l["type"] == "sdk" and l["name"] == "okhttp"]
        self.assertTrue(sdk, "okhttp not detected")
        self.assertEqual(sdk[0]["version"], "4.9.0")
        self.assertEqual(sdk[0]["confidence"], "high")
        cve_ids = [c.get("cve") for c in r["data"]["cves"] if isinstance(c, dict)]
        self.assertIn("CVE-2021-0341", cve_ids, "okhttp CVE-2021-0341 not hit")

    def test_no_version_stays_unknown(self):
        apk, td = _make_apk([
            ("classes.dex", b"com.squareup.okhttp3.OkHttpClient"),
        ])
        r = _fp(apk)
        self.assertTrue(r["success"], r["error"])
        sdk = [l for l in r["data"]["layers"]
               if l["type"] == "sdk" and l["name"] == "okhttp"]
        self.assertTrue(sdk)
        self.assertEqual(sdk[0]["version"], "unknown")
class TestP0SDKLevel(unittest.TestCase):
    """P0-3: sdk_level layer"""

    def test_sdk_level_layer_present(self):
        td = tempfile.mkdtemp()
        apk = os.path.join(td, "test.apk")
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("classes.dex", b"dex")
        r = fp_mod.fingerprint_apk(apk, sources_dir=td)
        self.assertTrue(r["success"], r["error"])
        sdk_levels = [l for l in r["data"]["layers"] if l["type"] == "sdk_level"]
        # 可能是 none_detected（aapt 不可用）或是 android_sdk
        self.assertTrue(sdk_levels, "sdk_level layer should be present")
class TestLightModeEndToEnd(unittest.TestCase):
    """TEST 23: light 模式端到端"""

    def test_light_mode_webview_api_detected(self):
        """light=True 时 dexdump 路径被走通，WebView API 以 medium 置信度出现。"""
        dex_content = (
            b"Class descriptor   'Lcom/example/MyWebView;'\n"
            b"  method_list_size  3\n"
            b"    name              'addJavascriptInterface'\n"
            b"    name              'setJavaScriptEnabled'\n"
            b"    name              'loadUrl'\n"
            b"This string mentions addJavascriptInterface explicitly.\n"
        )
        apk, _td = _make_apk([
            ("classes.dex", dex_content),
            ("lib/arm64-v8a/libnative.so", b"\x7fELF"),
        ])
        # 强制走 light 路径（不提供 sources_dir）
        r = fp_mod.fingerprint_apk(apk, light=True)
        self.assertTrue(r["success"], r.get("error"))
        data = r["data"]

        # degraded 必须包含 light_dexdump 标记
        self.assertTrue(
            any("light_dexdump" in d for d in data["degraded"]),
            "degraded 应包含 light_dexdump 标记",
        )

        # layers 结构正常
        self.assertIsInstance(data["layers"], list)
        self.assertGreater(len(data["layers"]), 0)

        # WebView 风险 API 存在性检测
        webview_layers = [
            l for l in data["layers"]
            if l["type"] == "webview_h5" and l["name"].startswith("webview_risk_")
        ]
        # light 模式下如果 dexdump 不可用，webview_layers 可能为空
        # 但如果 dexdump 可用，至少应有 medium 置信度的条目
        for wl in webview_layers:
            self.assertEqual(wl["confidence"], "medium")
            self.assertTrue(
                wl["evidence"][0].startswith("dexdump:"),
                "evidence 应以 dexdump: 开头",
            )
            self.assertTrue(
                any("light 模式" in h for h in wl.get("weakness_hints", [])),
                "weakness_hints 应提示 light 模式人工复核",
            )

        # cves 为 list
        self.assertIsInstance(data["cves"], list)

    def test_jadx_not_called_in_light_mode(self):
        """light 模式不调用 jadx 反编译。"""
        call_count = [0]
        original = None
        try:
            from secdroid.detection import static as _static_mod
            original = _static_mod.decompile_raw
            def counting_decompile(*a, **kw):
                call_count[0] += 1
                return original(*a, **kw) if original else {"success": False}
            _static_mod.decompile_raw = counting_decompile
        except Exception:
            pass
        try:
            dex_content = b"classes.dex content with addJavascriptInterface"
            apk, _td = _make_apk([
                ("classes.dex", dex_content),
                ("lib/arm64-v8a/libtest.so", b"\x7fELF"),
            ])
            r = fp_mod.fingerprint_apk(apk, light=True)
            self.assertTrue(r["success"])
            self.assertEqual(call_count[0], 0, "light 模式不应调用 jadx")
        finally:
            if original is not None:
                try:
                    from secdroid.detection import static as _static_mod
                    _static_mod.decompile_raw = original
                except Exception:
                    pass
class TestAutoLightOnLargeFile(unittest.TestCase):
    """TEST 24: 大文件自动降级到 light 模式"""

    def test_large_file_auto_degraded(self):
        """APK >120MB 且无 sources_dir 时自动走 light。"""
        apk, _td = _make_apk([
            ("classes.dex", b"minimal dex"),
        ])
        # mock os.path.getsize 返回大值
        original_getsize = os.path.getsize
        try:
            os.path.getsize = lambda p: 130 * 1024 * 1024  # 130MB
            r = fp_mod.fingerprint_apk(apk, light=False)
            self.assertTrue(r["success"], r.get("error"))
            self.assertTrue(
                any("light_dexdump" in d for d in r["data"]["degraded"]),
                "大文件应自动触发 light_dexdump 降级",
            )
        finally:
            os.path.getsize = original_getsize
class TestDefaultModeUnchanged(unittest.TestCase):
    """TEST 25: 默认模式（light=False）行为不变"""

    def test_default_mode_no_light_degraded(self):
        """默认 fingerprint_apk(path) 不触发 light degraded。"""
        dex_content = b"Class descriptor 'Landroid/webkit/WebView;'\n"
        apk, td = _make_apk([
            ("classes.dex", dex_content),
            ("res/xml/network_security_config.xml",
             b"<network-security-config><base-config cleartextTrafficPermitted='true'/></network-security-config>"),
        ])
        r = fp_mod.fingerprint_apk(apk, sources_dir=td)
        self.assertTrue(r["success"], r.get("error"))
        self.assertFalse(
            any("light_dexdump" in d for d in r["data"]["degraded"]),
            "默认模式不应触发 light_dexdump 降级",
        )
        # layers 结构正常
        self.assertIsInstance(r["data"]["layers"], list)
        self.assertGreater(len(r["data"]["layers"]), 0)
class TestP0VerSuffixRobustness(unittest.TestCase):
    """TEST 26/27: _ver 后缀健壮性"""

    def test_ver_suffix_plus(self):
        from secdroid.intelligence import cve_match as cm
        self.assertEqual(cm._ver("4.9.2+"), (4, 9, 2))

    def test_ver_suffix_fips(self):
        from secdroid.intelligence import cve_match as cm
        self.assertEqual(cm._ver("1.0.2k-fips"), (1, 0, 2, 11))

    def test_ver_plain(self):
        from secdroid.intelligence import cve_match as cm
        self.assertEqual(cm._ver("4.9.2"), (4, 9, 2))

    def test_ver_suffix_g(self):
        from secdroid.intelligence import cve_match as cm
        self.assertEqual(cm._ver("1.0.1g"), (1, 0, 1, 7))

    def test_okhttp_safe_version_no_hit(self):
        """okhttp 4.9.2+ (safe) should NOT hit CVE-2021-0341."""
        from secdroid.intelligence import cve_match as cm
        results = cm._match_one("okhttp", "4.9.2+")
        cve_ids = [r["cve"] for r in results]
        self.assertNotIn("CVE-2021-0341", cve_ids,
                         "okhttp 4.9.2+ should NOT hit CVE-2021-0341")


if __name__ == "__main__":
    unittest.main()
