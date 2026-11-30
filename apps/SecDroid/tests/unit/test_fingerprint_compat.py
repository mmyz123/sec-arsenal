# -*- coding: utf-8 -*-
"""指纹兼容投影测试（P0 双轨合并回归）。

新版 detection.fingerprint_apk 输出 layers/cves/risk_summary；
旧调用方依赖 framework/http_stack/... 字段。这里锁定投影语义，
防止两条轨再次分叉。
"""
import unittest
from unittest import mock

from secdroid.core.result import ok
from secdroid.detection import static as static_mod
from secdroid.detection.fingerprint_compat import to_legacy


def _sample_new_data():
    return {
        "layers": [
            {"type": "framework", "name": "flutter", "version": "unknown",
             "confidence": "high", "evidence": []},
            {"type": "native_lib", "name": "openssl", "version": "3.0.1",
             "confidence": "high", "evidence": ["lib/arm64-v8a/libssl.so"]},
            {"type": "sdk", "name": "okhttp", "version": "4.12.0",
             "confidence": "high", "evidence": []},
            {"type": "sdk", "name": "gson", "version": "unknown",
             "confidence": "medium", "evidence": []},
            {"type": "sdk", "name": "firebase", "version": "unknown",
             "confidence": "medium", "evidence": []},
            {"type": "application", "name": "kotlin", "version": "",
             "confidence": "high", "evidence": []},
        ],
        "cves": [{"framework": "okhttp", "cve": "CVE-2023-0001"}],
        "risk_summary": {"max_severity": "high"},
        "obfuscated": True,
        "degraded": [],
    }


class TestFingerprintCompat(unittest.TestCase):
    def test_framework_and_sdk_projection(self):
        data = to_legacy(_sample_new_data())

        self.assertEqual(data["schema_version"], 2)
        self.assertTrue(data["framework"]["flutter"])
        self.assertFalse(data["framework"]["react_native"])
        self.assertTrue(data["framework"]["native_kotlin"])
        self.assertEqual(data["http_stack"], ["okhttp"])
        self.assertEqual(data["di_serialization"], ["gson"])
        self.assertEqual(data["notable_sdks"], ["firebase"])
        self.assertEqual(data["native_libs"], ["openssl"])
        self.assertEqual(data["obfuscation_hint"], "likely_obfuscated")

    def test_cordova_alias(self):
        data = to_legacy({"layers": [
            {"type": "framework", "name": "ionic_cordova_likely", "version": ""},
        ]})
        self.assertTrue(data["framework"]["cordova"])

    def test_new_fields_untouched(self):
        original = _sample_new_data()
        data = to_legacy(original)
        self.assertIs(data, original)
        self.assertEqual(data["cves"], original["cves"])
        self.assertEqual(data["layers"], original["layers"])

    def test_libraries_include_versions(self):
        data = to_legacy(_sample_new_data())
        names = {x["name"]: x for x in data["libraries"]}
        self.assertEqual(names["okhttp"]["version"], "4.12.0")
        self.assertEqual(names["openssl"]["version"], "3.0.1")

    def test_static_shim_delegates_and_projects(self):
        captured = {}

        def fake_fp(apk_path, scan_strings=True):
            captured["args"] = (apk_path, scan_strings)
            return ok(_sample_new_data())

        with mock.patch("secdroid.detection.fingerprint_apk.fingerprint_apk", fake_fp):
            r = static_mod.fingerprint_apk("demo.apk", scan_strings=False)

        self.assertTrue(r["success"])
        self.assertEqual(captured["args"], ("demo.apk", False))
        self.assertEqual(r["data"]["http_stack"], ["okhttp"])
        self.assertTrue(r["data"]["framework"]["flutter"])

    def test_static_shim_keeps_failure_untouched(self):
        def fake_fp(apk_path, scan_strings=True):
            return {"success": False, "data": None, "error": "boom"}

        with mock.patch("secdroid.detection.fingerprint_apk.fingerprint_apk", fake_fp):
            r = static_mod.fingerprint_apk("demo.apk")
        self.assertFalse(r["success"])
        self.assertEqual(r["error"], "boom")


if __name__ == "__main__":
    unittest.main()
