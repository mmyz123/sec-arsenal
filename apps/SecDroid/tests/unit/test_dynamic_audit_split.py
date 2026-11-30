# -*- coding: utf-8 -*-
"""orchestration.dynamic_audit 拆分回归测试（P1）。

_audit_apk_dynamic 拆为 _DynCtx + _dyn_* 阶段函数后，用 mock 固定设备/采集层，
验证阶段编排与失败降级语义与拆分前一致。
"""
import unittest
from unittest import mock

from secdroid.core.result import ok
from secdroid.orchestration import dynamic_audit as m


def _ok(data=None):
    return ok(data if data is not None else {})


class TestDynamicAuditSplit(unittest.TestCase):
    def setUp(self):
        self.patches = []

    def _patch(self, obj, attr, value):
        p = mock.patch.object(obj, attr, value)
        p.start()
        self.patches.append(p)
        return value

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def _patch_common(self, start_ok=True):
        calls = {"proxy_stop": 0, "clear_proxy": 0, "registered": []}

        self._patch(m, "_apply_saved_serial", lambda explicit=None: "s1")
        self._patch(m, "_dynamic_coverage", lambda pkg, serial=None: {
            "reached": ["com.x.Main"], "total": 1, "missed": [],
            "rate": 1.0})
        self._patch(m, "_register_authorized_target",
                    lambda pkg, serial=None: calls["registered"].append((pkg, serial)))

        import secdroid.collection.logcat as m7
        import secdroid.collection.traffic as m6
        import secdroid.config as cfg
        import secdroid.device.lifecycle as m1
        import secdroid.intelligence.explore as m15

        self._patch(m7, "get_logcat", lambda clear=False, serial=None: _ok({"lines": []}))
        self._patch(cfg, "auto_local_ip", lambda: "127.0.0.1")
        self._patch(m1, "start_app",
                    lambda pkg, serial=None: _ok() if start_ok
                    else {"success": False, "data": None, "error": "not installed"})
        self._patch(m6, "set_device_proxy",
                    lambda host=None, port=None, serial=None: _ok())
        self._patch(m6, "proxy_start", lambda port=None, serial=None: _ok())
        self._patch(m15, "ui_crawl",
                    lambda pkg, max_steps=10, settle_seconds=1.5, serial=None: _ok())
        self._patch(m6, "get_traffic", lambda serial=None: _ok({"entries": [
            {"url": "http://a.example/x", "host": "a.example", "scheme": "http"}]}))
        def fake_proxy_stop(serial=None):
            calls["proxy_stop"] += 1
            return _ok()

        def fake_clear_proxy(serial=None):
            calls["clear_proxy"] += 1
            return _ok()

        self._patch(m6, "proxy_stop", fake_proxy_stop)
        self._patch(m6, "clear_device_proxy", fake_clear_proxy)
        self._patch(m6, "mitm_port_for", lambda serial=None: 18080)
        return calls

    def test_start_app_failure_returns_info_without_stages(self):
        self._patch_common(start_ok=False)
        r = m.audit_apk_dynamic("com.x")
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["data"]["stages_done"], [])
        self.assertEqual(r["data"]["summary"], {})
        self.assertEqual(r["data"]["findings"][0]["type"], "info")
        self.assertIn("start_app 失败", r["data"]["findings"][0]["evidence"])

    def test_happy_path_stage_order_and_cleanup(self):
        calls = self._patch_common(start_ok=True)

        import secdroid.detection.network as m12
        import secdroid.detection.privacy as m14
        import secdroid.intelligence.ai_triage as m16
        import secdroid.intelligence.verify as m17

        self._patch(m12, "detect_cleartext", lambda pkg=None, traffic=None: _ok({
            "findings": [{"severity": "medium", "component": "a.example",
                          "evidence": "http://a.example/x", "suggest_fix": "用 https"}]}))
        self._patch(m14, "detect_overprivilege",
                    lambda pkg=None, manifest_text=None, traffic=None: _ok({"findings": []}))
        self._patch(m16, "ai_triage", lambda findings, **kw: _ok({
            "findings": findings, "attack_paths": []}))
        self._patch(m17, "verify_findings", lambda findings, opts=None: _ok({
            "findings": findings}))

        r = m.audit_apk_dynamic("com.x")
        self.assertTrue(r["success"], r.get("error"))
        data = r["data"]
        self.assertEqual(data["serial"], "s1")
        self.assertEqual(
            data["stages_done"],
            ["start", "set_proxy", "proxy_start", "ui_crawl", "get_traffic", "ai_triage"])
        self.assertEqual(data["summary"]["traffic_captured"], 1)
        self.assertEqual(data["summary"]["findings_total"], 1)
        self.assertEqual(calls["proxy_stop"], 1)
        self.assertEqual(calls["clear_proxy"], 1)
        self.assertEqual(calls["registered"], [("com.x", "s1")])
        self.assertEqual(data["findings"][0]["pkg"], "com.x")


if __name__ == "__main__":
    unittest.main()
