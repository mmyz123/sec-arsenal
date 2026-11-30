# -*- coding: utf-8 -*-
"""
SecDroid 二次复审缺陷回归测试 (verify.py deeplink 键 / 组件名归一, traffic.py FD 泄漏)
合成数据 + monkeypatch, 不依赖设备 / mitmdump。
运行: cd SecDroid && python tests/test_reaudit_fixes.py
"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import secdroid.collection.traffic as traffic
import secdroid.intelligence.explore as explore
import secdroid.intelligence.verify as verify


class TestDeeplinkPayloadKey(unittest.TestCase):
    """R-audit#1: fuzz_deeplink 返回 'deeplinks' 键, verify 必须用同键取值"""

    def test_deeplink_payloads_generated(self):
        with mock.patch.object(
            explore, "fuzz_deeplink",
            return_value={"success": True, "data": {"deeplinks": ["myapp://x/p"], "count": 1}},
        ):
            out = verify._gen_payloads(
                {"type": "deeplink_surface", "evidence": ["myapp://x"], "component": ""}
            )
        self.assertTrue(out, "修复前会因键名 'urls' 误配导致零载荷 (验证闭环静默死)")
        kinds = [k for k, _ in out]
        self.assertIn("deeplink", kinds)
        deeplink = [p for k, p in out if k == "deeplink"][0]
        self.assertEqual(deeplink["data"], "myapp://x/p")


class TestComponentNormalization(unittest.TestCase):
    """R-audit#3: 'type:pkg/.Cls' 相对类名形态归一, 不能把 type 前缀泄漏进 pkg 段"""

    def _norm(self, comp):
        captured = {}

        def fake_fuzz_intent(name):
            captured["name"] = name
            return {"success": True, "data": {"intents": []}, "count": 0}

        with mock.patch.object(explore, "fuzz_intent", side_effect=fake_fuzz_intent):
            verify._gen_payloads({"type": "exported_component", "component": comp})
        return captured.get("name")

    def test_relative_with_type_prefix(self):
        # 'activity:com.example/.MainActivity' -> 'com.example/com.example.MainActivity'
        self.assertEqual(self._norm("activity:com.example/.MainActivity"),
                         "com.example/com.example.MainActivity")

    def test_fqn_with_type_prefix(self):
        # 'activity:com.example.Cls' -> 'com.example/com.example.Cls'
        self.assertEqual(self._norm("activity:com.example.Cls"),
                         "com.example/com.example.Cls")

    def test_old_relative_form(self):
        # 'com.example/.Cls' -> 'com.example/com.example.Cls'
        self.assertEqual(self._norm("com.example/.Cls"),
                         "com.example/com.example.Cls")


class TestProxyStartFdLeak(unittest.TestCase):
    """R-audit#2: mitmdump 启动即退出路径必须关闭 logf, 否则 FD 泄漏"""

    def test_logf_closed_on_early_exit(self):
        tmp = Path(tempfile.mkdtemp())
        captured = []
        real_open = open

        def tracking_open(*a, **k):
            f = real_open(*a, **k)
            captured.append(f)
            return f

        class FakeProc:
            returncode = 1

            def poll(self):
                return 1

        # 安全护栏: 让 mitmdump --version 探测通过, 避免真实 kill / 写配置目录
        with mock.patch.object(traffic, "_kill_orphan_on_port", return_value=None), \
             mock.patch.object(traffic.runner, "run_text", return_value=(0, "mitmproxy 9.0", "")), \
             mock.patch.object(traffic.config, "ensure_dirs", return_value=None), \
             mock.patch.object(traffic.subprocess, "Popen", return_value=FakeProc()), \
             mock.patch("builtins.open", side_effect=tracking_open):
            try:
                traffic.config.TRAFFIC_DIR = tmp
                traffic.config.LOG_DIR = tmp
            except Exception:
                pass
            r = traffic._proxy_start(8081, "127.0.0.1", [])

        self.assertFalse(r["success"], "启动失败应返回 fail")
        self.assertTrue(captured, "应至少打开过 logf")
        self.assertTrue(captured[0].closed, "启动失败路径必须关闭 logf (FD 泄漏)")


if __name__ == "__main__":
    unittest.main(verbosity=2)
