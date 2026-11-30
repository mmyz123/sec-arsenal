# -*- coding: utf-8 -*-
"""ui.tree get_ui_tree 回归测试。

覆盖 fast_fail 探测路径的一个既存缺陷（实战发现）：
探测用的 adb.shell 一旦抛异常（如无 state=device 设备时抛 RuntimeError），
except 分支原本只补了 pcode/pout，漏掉 _perr —— 于是紧随其后的
`blob = (pout or "") + (_perr or "")` 抛 UnboundLocalError，
把「异常处理」本身变成新的异常，掩盖了真实的根因（设备未连接）。

这些用例不碰真机：adb 一律打桩。
"""
import unittest
from unittest import mock

from secdroid.device.ui import tree as m


class TestProbeExceptionDoesNotCrash(unittest.TestCase):
    """探测异常必须降级为可读错误，不得 UnboundLocalError。"""

    def test_probe_exception_returns_clean_error_not_unboundlocal(self):
        # 原始触发条件：无设备时 adb.shell 直接抛 RuntimeError
        with mock.patch.object(m, "adb", mock.Mock(
                shell=mock.Mock(side_effect=RuntimeError("当前没有 state=device 的已连接设备")),
                exec_out=mock.Mock(return_value=(1, "", "")))):
            r = m.get_ui_tree(max_chars=1000, serial=None)

        self.assertFalse(r["success"])
        self.assertNotIn("UnboundLocalError", str(r["error"]),
                         "异常处理分支不得抛 UnboundLocalError")
        # 真实根因必须如实透传（不能被掩盖成别的错误）
        self.assertIn("state=device", str(r["error"]))

    def test_probe_exception_fast_fail_false_still_clean(self):
        # fast_fail=False 时不走探测，主路径同样不得出现 UnboundLocalError
        with mock.patch.object(m, "adb", mock.Mock(
                shell=mock.Mock(side_effect=RuntimeError("no devices")),
                exec_out=mock.Mock(return_value=(1, "", "")))):
            r = m.get_ui_tree(max_chars=1000, fast_fail=False, serial=None)

        self.assertFalse(r["success"])
        self.assertNotIn("UnboundLocalError", str(r["error"]))
        self.assertIn("no devices", str(r["error"]))

    def test_probe_timeout_still_reported_as_hung(self):
        # 修复不得破坏原有的「挂起探测」语义：rc=124 仍要判定为 hung
        calls = {"n": 0}

        def fake_shell(cmd, timeout=None, serial=None):
            calls["n"] += 1
            if calls["n"] == 1:  # 第一次是探测
                return (124, "", "timeout: 'uiautomator' terminated")
            return (0, "UI hierchary dumped to: /sdcard/x.xml", "")

        with mock.patch.object(m, "adb", mock.Mock(
                shell=mock.Mock(side_effect=fake_shell),
                exec_out=mock.Mock(return_value=(1, "", "")))):
            r = m.get_ui_tree(max_chars=1000, serial=None)

        self.assertFalse(r["success"])
        self.assertEqual(r["data"].get("hint"), "uia_dump_hung")
        self.assertEqual(r["data"].get("retryable"), False)
        self.assertEqual(r["data"].get("probe_code"), 124)


if __name__ == "__main__":
    unittest.main()
