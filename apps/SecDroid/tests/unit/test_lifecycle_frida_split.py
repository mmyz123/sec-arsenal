# -*- coding: utf-8 -*-
"""P1 拆分回归：frida._exec_script 与 lifecycle.install_apk 的阶段函数。

两个入口都不依赖真机/Frida 也能验证失败路径与状态落盘语义：
  - install_apk：参数校验、包名差集解析、pm clear 失败数据回填；
  - frida._exec_script：空参数校验、设备连接失败、会话冲突、spawn/attach 失败后状态复位。

成功路径会真正调用 adb / frida-server，这里只覆盖纯逻辑与失败分支。
"""
import threading
import unittest

from secdroid.collection import frida
from secdroid.device import lifecycle


class _FakeAdb:
    """可编程的 adb 替身：按命令前缀返回预置 (code, out, err)。"""

    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def shell(self, cmd, serial=None, **kwargs):
        self.calls.append(cmd)
        for prefix, resp in self.responses:
            if cmd.startswith(prefix):
                return resp
        return 0, "", ""

    def host_cmd(self, args, timeout=None, serial=None):
        self.calls.append(" ".join(args))
        return self.responses.get("install", (0, "Success", ""))

    @staticmethod
    def shquote(s):
        return s


class TestInstallApkHelpers(unittest.TestCase):
    def test_list_third_party_parses_prefix(self):
        fake = _FakeAdb([("pm list packages", (0, "package:com.a\npackage:com.b\nnoise", ""))])
        orig = lifecycle.adb
        lifecycle.adb = fake
        try:
            pkgs, err = lifecycle._list_third_party(None)
        finally:
            lifecycle.adb = orig
        self.assertIsNone(err)
        self.assertEqual(pkgs, {"com.a", "com.b"})

    def test_list_third_party_failure_returns_fail(self):
        fake = _FakeAdb([("pm list packages", (1, "", "adb: device offline"))])
        orig = lifecycle.adb
        lifecycle.adb = fake
        try:
            pkgs, err = lifecycle._list_third_party(None, stage="安装前")
        finally:
            lifecycle.adb = orig
        self.assertIsNone(pkgs)
        self.assertFalse(err['success'])
        self.assertIn("安装前", err['error'])
        self.assertIn("device offline", err['error'])

    def test_resolve_package_explicit_wins(self):
        fake = _FakeAdb([("pm list packages", (0, "package:com.a\npackage:com.b\npackage:com.c", ""))])
        orig = lifecycle.adb
        lifecycle.adb = fake
        try:
            pkg, err = lifecycle._resolve_installed_package({"com.a"}, " com.target ", "", None)
        finally:
            lifecycle.adb = orig
        self.assertIsNone(err)
        self.assertEqual(pkg, "com.target", "显式包名优先于差集")

    def test_resolve_package_single_diff(self):
        fake = _FakeAdb([("pm list packages", (0, "package:com.a\npackage:com.new", ""))])
        orig = lifecycle.adb
        lifecycle.adb = fake
        try:
            pkg, err = lifecycle._resolve_installed_package({"com.a"}, "", "", None)
        finally:
            lifecycle.adb = orig
        self.assertIsNone(err)
        self.assertEqual(pkg, "com.new")

    def test_resolve_package_multiple_diff_fails_with_data(self):
        fake = _FakeAdb([("pm list packages", (0, "package:com.a\npackage:x\npackage:y", ""))])
        orig = lifecycle.adb
        lifecycle.adb = fake
        try:
            pkg, err = lifecycle._resolve_installed_package({"com.a"}, "", "", None)
        finally:
            lifecycle.adb = orig
        self.assertEqual(pkg, "")
        self.assertFalse(err['success'])
        self.assertEqual(err['data']["new_packages"], ["x", "y"])

    def test_resolve_package_empty_diff_asks_for_explicit_name(self):
        fake = _FakeAdb([("pm list packages", (0, "package:com.a", ""))])
        orig = lifecycle.adb
        lifecycle.adb = fake
        try:
            pkg, err = lifecycle._resolve_installed_package({"com.a"}, "", "Success", None)
        finally:
            lifecycle.adb = orig
        self.assertEqual(pkg, "")
        self.assertFalse(err['success'])
        self.assertIn("package_name", err['error'])

    def test_reset_data_disabled_skips_pm_clear(self):
        fake = _FakeAdb([])
        orig = lifecycle.adb
        lifecycle.adb = fake
        try:
            out, err = lifecycle._reset_app_data("com.a", False, "Success", None)
        finally:
            lifecycle.adb = orig
        self.assertIsNone(err)
        self.assertEqual(out, "")
        self.assertEqual(fake.calls, [], "reset_data=False 不应下发 pm clear")

    def test_pm_clear_failure_carries_context(self):
        fake = _FakeAdb([("pm clear", (1, "", "Error: unknown package"))])
        orig = lifecycle.adb
        lifecycle.adb = fake
        try:
            out, err = lifecycle._reset_app_data("com.a", True, "Success", None)
        finally:
            lifecycle.adb = orig
        self.assertEqual(out, "")
        self.assertFalse(err['success'])
        self.assertEqual(err['data']["package_name"], "com.a")
        self.assertEqual(err['data']["install_output"], "Success")

    def test_resolve_main_activity_skips_metadata_lines(self):
        body = ("priority=0\npreferredOrder=0\ncom.a/.Main\ncom.a/.Alt")
        fake = _FakeAdb([("cmd package resolve-activity", (0, body, ""))])
        orig = lifecycle.adb
        lifecycle.adb = fake
        try:
            raw, main = lifecycle._resolve_main_activity("com.a", None)
        finally:
            lifecycle.adb = orig
        self.assertEqual(main, "com.a/.Main")
        self.assertIn("com.a/.Alt", raw)


class TestFridaExecScriptGuards(unittest.TestCase):
    def test_empty_script_rejected(self):
        r = frida._exec_script("com.a", "   ", False, 0)
        self.assertFalse(r['success'])
        self.assertIn("js_script", r['error'])

    def test_empty_package_rejected(self):
        r = frida._exec_script("", "Java.perform(function(){});", False, 0)
        self.assertFalse(r['success'])
        self.assertIn("package_name", r['error'])

    def test_device_connect_failure_is_reported(self):
        orig_frida, orig_dev = frida._get_frida, frida._get_device
        frida._get_frida = lambda: (object(), "")
        frida._slot("guard-test").update({"device": None})

        def boom(*a, **k):
            raise RuntimeError("no frida-server")

        frida._get_device = boom
        try:
            r = frida._exec_script("com.a", "1;", False, 0, serial="guard-test")
        finally:
            frida._get_frida, frida._get_device = orig_frida, orig_dev
            frida._slot("guard-test").update({"device": None})
        self.assertFalse(r['success'])
        self.assertIn("frida-server", r['error'])

    def test_session_conflict_requires_stop(self):
        orig_frida, orig_dev = frida._get_frida, frida._get_device
        state = frida._slot("guard-cf")
        state.update({"device": None, "session": object(), "package": "com.other"})
        frida._get_frida = lambda: (object(), "")
        frida._get_device = lambda *a, **k: object()
        try:
            r = frida._exec_script("com.a", "1;", False, 0, serial="guard-cf")
        finally:
            frida._get_frida, frida._get_device = orig_frida, orig_dev
            state.update({"device": None, "session": None, "package": ""})
        self.assertFalse(r['success'])
        self.assertIn("frida_stop", r['error'])

    def test_attach_failure_resets_state(self):
        class _Boom:
            def attach(self, *a):
                raise RuntimeError("process not found")

        orig_frida, orig_dev = frida._get_frida, frida._get_device
        state = frida._slot("guard-at")
        state.update({"device": None, "session": None, "package": "", "script": None})
        frida._get_frida = lambda: (object(), "")
        frida._get_device = lambda *a, **k: _Boom()
        try:
            r = frida._exec_script("com.a", "1;", False, 0, serial="guard-at")
            self.assertFalse(r['success'])
            self.assertIn("attach 失败", r['error'])
            self.assertIsNone(state["session"], "attach 失败必须复位会话状态")
            self.assertEqual(state["package"], "")
        finally:
            frida._get_frida, frida._get_device = orig_frida, orig_dev
            state.update({"device": None, "session": None, "package": ""})

    def test_unload_failure_is_logged_not_raised(self):
        state = frida._slot("guard-ul")
        state.update({"script": object(), "loaded": True})
        # object() 没有 unload 方法 -> 触发 AttributeError，应被吞掉并清空状态
        with self.assertLogs(frida._log, level="WARNING"):
            frida._unload_previous_script(state)
        self.assertIsNone(state["script"])
        self.assertFalse(state["loaded"])

    def test_slot_has_lock(self):
        self.assertIsInstance(frida._slot("guard-lock")["_lock"], type(threading.RLock()))


if __name__ == "__main__":
    unittest.main()
