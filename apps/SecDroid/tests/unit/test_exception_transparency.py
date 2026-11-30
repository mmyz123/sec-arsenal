# -*- coding: utf-8 -*-
"""P2 异常透明化回归测试。

覆盖原先 `except Exception: pass` 的路径：异常必须进入 degraded/warnings 或日志，
而不是静默变成"无发现/无风险"。
"""
import os
import tempfile
import unittest
import zipfile
from importlib import import_module
from unittest import mock

from secdroid.core.result import ok


class TestFingerprintTransparency(unittest.TestCase):
    def test_map_cves_exception_records_degraded(self):
        fp = import_module("secdroid.detection.fingerprint_apk")
        from secdroid.intelligence import cve_match

        layers = [{"type": "sdk", "name": "okhttp", "version": "4.9.0"}]
        degraded = []
        with mock.patch.object(cve_match, "match_cve",
                               side_effect=RuntimeError("boom")):
            out = fp._map_cves(layers, online=False, degraded=degraded)
        self.assertEqual(out, [])
        self.assertTrue(any("cve_match 异常" in d for d in degraded), degraded)

    def test_map_cves_failure_result_records_degraded(self):
        fp = import_module("secdroid.detection.fingerprint_apk")
        from secdroid.intelligence import cve_match

        layers = [{"type": "sdk", "name": "okhttp", "version": "4.9.0"}]
        degraded = []
        with mock.patch.object(cve_match, "match_cve",
                               return_value={"success": False, "error": "offline"}):
            out = fp._map_cves(layers, online=True, degraded=degraded)
        self.assertEqual(out, [])
        self.assertTrue(any("cve_match 返回失败" in d for d in degraded), degraded)

    def test_try_decompile_exception_records_degraded(self):
        fp = import_module("secdroid.detection.fingerprint_apk")
        from secdroid.detection import static as static_mod

        degraded = []
        with mock.patch.object(static_mod, "decompile_raw",
                               side_effect=RuntimeError("jadx boom")):
            src = fp._try_decompile("x.apk", degraded)
        self.assertIsNone(src)
        self.assertTrue(any("反编译异常" in d for d in degraded), degraded)


class TestStaticTransparency(unittest.TestCase):
    def test_detect_packer_dex_scan_failure_marks_degraded(self):
        from secdroid.detection import static as static_mod
        from secdroid.detection import static_strings

        apk = os.path.join(tempfile.mkdtemp(), "p.apk")
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", "<manifest/>")
            zf.writestr("classes.dex", b"dex\n035\x00")

        # 锚点说明：_detect_packer 的实现在 detection/static_packer.py，且它
        # 以【模块引用】调用 static_strings._scan_dex_strings（跨模块调用保持
        # "查模块属性"语义，便于打补丁）。故这里 patch 到实现所在模块。
        with mock.patch.object(static_strings, "_scan_dex_strings",
                               side_effect=RuntimeError("dex boom")):
            r = static_mod.detect_packer(apk)
        self.assertTrue(r["success"], r.get("error"))
        self.assertTrue(any("dex 字符串扫描失败" in d for d in r["data"]["degraded"]),
                        r["data"]["degraded"])


class TestVerifyTransparency(unittest.TestCase):
    def test_observe_collection_failures_are_reported(self):
        from secdroid.collection import logcat as m7
        from secdroid.collection import traffic as m6
        from secdroid.intelligence import verify as v

        with mock.patch.object(m6, "get_traffic", side_effect=RuntimeError("traffic boom")), \
                mock.patch.object(m7, "get_logcat",
                                  return_value={"success": False, "error": "logcat down"}):
            leak, evidence, degraded = v._observe(serial="s1")
        self.assertFalse(leak)
        self.assertEqual(evidence, [])
        self.assertTrue(any("流量采集异常" in d for d in degraded), degraded)
        self.assertTrue(any("日志采集失败" in d for d in degraded), degraded)


class TestAiTriageTransparency(unittest.TestCase):
    def test_llm_exception_recorded_and_falls_back(self):
        from secdroid.intelligence import ai_triage as at

        findings = [{"type": "exported_component", "component": "com.x.Main",
                     "severity": "medium", "evidence": "exported=true"}]

        def boom(_prompt):
            raise RuntimeError("llm boom")

        r = at.ai_triage(findings, sources_dir=None, llm_call=boom)
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(len(r["data"]["findings"]), 1)
        self.assertTrue(any("LLM 研判失败" in d for d in r["data"]["degraded"]),
                        r["data"]["degraded"])


class TestExploreTransparency(unittest.TestCase):
    def test_ui_crawl_press_back_failure_warns(self):
        from secdroid.device import ui as m2
        from secdroid.intelligence import explore as ex

        xml = ('<hierarchy><node class="android.widget.Button" '
               'bounds="[0,0][10,10]" clickable="true"/></hierarchy>')
        with mock.patch.object(m2, "get_ui_tree", return_value=ok({"xml": xml})), \
                mock.patch.object(m2, "click", return_value=ok({})), \
                mock.patch.object(m2, "press_back", side_effect=RuntimeError("back boom")):
            r = ex.ui_crawl("com.x", max_steps=2, settle_seconds=0)
        self.assertTrue(r["success"], r.get("error"))
        self.assertTrue(any("press_back 失败" in w for w in r["data"]["warnings"]),
                        r["data"]["warnings"])


if __name__ == "__main__":
    unittest.main()
