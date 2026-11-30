# -*- coding: utf-8 -*-
"""多设备/多应用并发底座（docs/OPTIMIZE_PROMPT_multi_device_concurrency.md T1-T5）验证。

沙箱无双模拟器：以 monkeypatch + 进程内状态验证「serial 透传 / per-serial 槽隔离 /
批量并发解锁 / 路由接收 serial」的结构正确性；不伪造设备端到端结果。

运行： python tests/test_multi_device.py
"""
import inspect
import os
import tempfile
import threading
import time as _t
import unittest

import secdroid.config as config  # noqa: E402


class TestT1AdbSerialPrimitives(unittest.TestCase):
    """T1：adb 原语支持 per-call serial。"""

    def test_get_serial_explicit_short_circuit(self):
        from secdroid.core import adb
        self.assertEqual(adb.get_serial("127.0.0.1:16384"), "127.0.0.1:16384")

    def test_primitives_accept_serial(self):
        from secdroid.core import adb
        for fn in (adb.shell, adb.exec_out, adb.host_cmd, adb.push, adb.pull):
            self.assertIn("serial", inspect.signature(fn).parameters, fn.__name__)


class TestT2ConfigDefaultSerialApi(unittest.TestCase):
    """T2：默认 serial 只经显式 API 修改，import 后语义不变。"""

    def test_adb_serial_matches_env(self):
        self.assertEqual(config.ADB_SERIAL, os.environ.get("A2_SERIAL", "").strip())

    def test_set_get_roundtrip_restores(self):
        orig = config.ADB_SERIAL
        try:
            config.set_default_serial("emu-T2")
            self.assertEqual(config.get_default_serial(), "emu-T2")
            self.assertEqual(config.ADB_SERIAL, "emu-T2")
        finally:
            config.ADB_SERIAL = orig


class TestT3ApplySavedSerialNoGlobalWrite(unittest.TestCase):
    """T3：_apply_saved_serial 返回 serial，不再改写全局 config.ADB_SERIAL。"""

    def test_returns_saved_serial_without_writing_global(self):
        import secdroid.orchestration as orch
        orig_serial = config.ADB_SERIAL
        orig_loader = config.load_target_config
        try:
            config.ADB_SERIAL = ""
            config.load_target_config = lambda: {"serial": "emu-saved"}
            got = orch._apply_saved_serial(explicit=None)
            self.assertEqual(got, "emu-saved")
            self.assertEqual(config.ADB_SERIAL, "",
                             "不允许再偷偷改写全局 config.ADB_SERIAL")
            self.assertEqual(orch._apply_saved_serial(explicit="emu-x"), "emu-x")
        finally:
            config.ADB_SERIAL = orig_serial
            config.load_target_config = orig_loader

    def test_missing_config_returns_empty(self):
        import secdroid.orchestration as orch
        orig_serial = config.ADB_SERIAL
        orig_loader = config.load_target_config
        try:
            config.ADB_SERIAL = ""
            config.load_target_config = lambda: None
            self.assertEqual(orch._apply_saved_serial(explicit=None), "")
            config.load_target_config = lambda: (_ for _ in ()).throw(OSError("boom"))
            self.assertEqual(orch._apply_saved_serial(explicit=None), "")
        finally:
            config.ADB_SERIAL = orig_serial
            config.load_target_config = orig_loader


class TestT3BatchSerialAssignment(unittest.TestCase):
    """T3：batch_audit 的 per-apk serial 解析与并发解锁规则。"""

    def setUp(self):
        self._orig_serial = config.ADB_SERIAL
        import secdroid.orchestration as orch
        import secdroid.orchestration.static_audit as orch_sa  # _audit_apk 规范定义点
        self.orch = orch
        self.orch_sa = orch_sa
        self._orig_audit = orch_sa._audit_apk
        self.d = tempfile.mkdtemp()
        for name in ("a.apk", "b.apk"):
            open(os.path.join(self.d, name), "w").close()

    def tearDown(self):
        self.orch_sa._audit_apk = self._orig_audit
        config.ADB_SERIAL = self._orig_serial

    def _fake_audit(self, delay=0.15):
        lock = threading.Lock()
        st = {"cur": 0, "max": 0}

        def fake(apk, options):
            with lock:
                st["cur"] += 1
                st["max"] = max(st["max"], st["cur"])
            _t.sleep(delay)
            with lock:
                st["cur"] -= 1
            return {"success": True, "data": {"findings": [], "summary": {}},
                    "error": ""}
        return fake, st

    def test_devices_rotation_assigns_entry_serial(self):
        fake, _st = self._fake_audit()
        self.orch_sa._audit_apk = fake
        config.ADB_SERIAL = None
        r = self.orch.batch_audit(self.d, {"devices": ["s1", "s2"], "workers": 1})
        self.assertTrue(r["success"], msg=r)
        res = {x["apk"]: x["serial"] for x in r["data"]["results"]}
        self.assertEqual(res, {"a.apk": "s1", "b.apk": "s2"})

    def test_serial_map_wins_over_devices(self):
        fake, _st = self._fake_audit()
        self.orch_sa._audit_apk = fake
        config.ADB_SERIAL = None
        r = self.orch.batch_audit(self.d, {
            "serial_map": {"a.apk": "sx"},
            "devices": ["s1", "s2"], "workers": 1})
        self.assertTrue(r["success"], msg=r)
        res = {x["apk"]: x["serial"] for x in r["data"]["results"]}
        self.assertEqual(res, {"a.apk": "sx", "b.apk": "s2"})

    def test_options_serial_fallback(self):
        fake, _st = self._fake_audit()
        self.orch_sa._audit_apk = fake
        r = self.orch.batch_audit(self.d, {"serial": "only", "workers": 1})
        self.assertTrue(r["success"], msg=r)
        for x in r["data"]["results"]:
            self.assertEqual(x["serial"], "only")

    def test_dynamic_distinct_serials_allow_concurrency(self):
        fake, st = self._fake_audit()
        self.orch_sa._audit_apk = fake
        config.ADB_SERIAL = None
        r = self.orch.batch_audit(self.d, {
            "dynamic": True, "workers": 4, "devices": ["sA", "sB"]})
        self.assertTrue(r["success"], msg=r)
        self.assertGreaterEqual(st["max"], 2,
                                "动态+互不相同显式 serial 应放开并发, 实测 {}".format(st["max"]))

    def test_dynamic_duplicate_serials_forced_serial(self):
        fake, st = self._fake_audit()
        self.orch_sa._audit_apk = fake
        config.ADB_SERIAL = None
        r = self.orch.batch_audit(self.d, {
            "dynamic": True, "workers": 4, "devices": ["sA", "sA"]})
        self.assertTrue(r["success"], msg=r)
        self.assertEqual(st["max"], 1,
                         "动态+重复 serial 应强制串行, 实测 {}".format(st["max"]))

    def test_dynamic_no_serial_forced_serial(self):
        fake, st = self._fake_audit()
        self.orch_sa._audit_apk = fake
        config.ADB_SERIAL = None
        r = self.orch.batch_audit(self.d, {"dynamic": True, "workers": 4})
        self.assertTrue(r["success"], msg=r)
        self.assertEqual(st["max"], 1,
                         "动态+无显式 serial 应强制串行, 实测 {}".format(st["max"]))

    def test_static_always_allows_concurrency(self):
        fake, st = self._fake_audit()
        self.orch_sa._audit_apk = fake
        config.ADB_SERIAL = None
        r = self.orch.batch_audit(self.d, {"workers": 4})
        self.assertTrue(r["success"], msg=r)
        self.assertGreaterEqual(st["max"], 2,
                                "纯静态应恒允许并发, 实测 {}".format(st["max"]))


class TestT4SlotIsolation(unittest.TestCase):
    """T4：frida / logcat / traffic 状态按 serial 分槽，互不串台。"""

    def setUp(self):
        self._orig_serial = config.ADB_SERIAL
        config.ADB_SERIAL = ""

    def tearDown(self):
        config.ADB_SERIAL = self._orig_serial

    def test_frida_slots_are_distinct(self):
        import secdroid.collection.frida as m5
        a = m5._slot("dev-A")
        b = m5._slot("dev-B")
        d = m5._slot(None)
        self.assertIsNot(a, b)
        self.assertIs(d, m5._state, "默认槽必须仍是 _state（旧单设备语义）")
        self.assertEqual(a["_key"], "dev-A")

    def test_logcat_slots_are_distinct(self):
        import secdroid.collection.logcat as m7
        a = m7._slot("dev-A")   # 显式 serial -> get_serial 短路，不触发设备探测
        b = m7._slot("dev-B")
        self.assertIsNot(a, b)

    def test_traffic_ports_stable_and_distinct(self):
        import secdroid.collection.traffic as m6
        base = m6.mitm_port_for(None)
        self.assertEqual(base, config.MITM_LISTEN_PORT)
        p1 = m6.mitm_port_for("emu-A")
        p2 = m6.mitm_port_for("emu-B")
        self.assertNotEqual(p1, base)
        self.assertNotEqual(p2, base)
        self.assertNotEqual(p1, p2)
        self.assertEqual(p1, m6.mitm_port_for("emu-A"), "同 serial 端口必须稳定")
        self.assertIsNot(m6._slot("emu-A"), m6._slot("emu-B"))
        self.assertIsNot(m6._slot("emu-A"), m6._slot(None))


class TestT3DynamicResultCarriesSerial(unittest.TestCase):
    """T3：动态编排结果显式携带 serial（结果归属可观测）。"""

    def test_auto_audit_offline_returns_serial_none(self):
        import secdroid.orchestration as orch
        orig_loader = config.load_target_config
        try:
            config.load_target_config = lambda: None
            src = tempfile.mkdtemp()
            r = orch.auto_audit(manifest_text="<manifest package='com.x'></manifest>",
                                sources_dir=src)
            self.assertTrue(r["success"], msg=r)
            self.assertIn("serial", r["data"])
            self.assertIsNone(r["data"]["serial"])
        finally:
            config.load_target_config = orig_loader


class TestT5RouteSerialHelpers(unittest.TestCase):
    """T5：路由层接收顶层 serial/devices 并合并进 options。"""

    def test_merge_options_moves_top_level_keys(self):
        from secdroid.server import app as sapp
        out = sapp._merge_options({"apk_dir": "d", "serial": "s1",
                                   "devices": ["a", "b"], "serial_map": {"a.apk": "x"}})
        self.assertNotIn("serial", out)
        self.assertNotIn("devices", out)
        self.assertNotIn("serial_map", out)
        self.assertEqual(out["options"]["serial"], "s1")
        self.assertEqual(out["options"]["devices"], ["a", "b"])
        self.assertEqual(out["options"]["serial_map"], {"a.apk": "x"})

    def test_merge_options_explicit_options_wins(self):
        from secdroid.server import app as sapp
        out = sapp._merge_options({"options": {"serial": "keep"}, "serial": "top"})
        self.assertEqual(out["options"]["serial"], "keep")
        self.assertNotIn("serial", out)

    def test_serial_to_device(self):
        from secdroid.server import app as sapp
        self.assertEqual(sapp._serial_to_device({"serial": "s9"})["device"], "s9")
        both = sapp._serial_to_device({"serial": "s9", "device": "keep"})
        self.assertEqual(both["device"], "keep")
        self.assertNotIn("serial", both)

    def test_batch_route_accepts_top_level_serial(self):
        from secdroid.server import app as sapp
        d = tempfile.mkdtemp()
        open(os.path.join(d, "a.apk"), "w").close()
        r = sapp.batch_audit({"apk_dir": d, "serial": "emu-route",
                              "options": {"workers": 1}})
        self.assertTrue(r.get("success"), msg=r)
        self.assertEqual(r["data"]["results"][0]["serial"], "emu-route")
        self.assertIn("summary", r["data"])
        self.assertIn("ci", r["data"])


class TestDeviceLayerSerialSignatures(unittest.TestCase):
    """设备层/智能层公开接口均带 serial=None（向后兼容的透传点）。"""

    def test_public_functions_accept_serial(self):
        import secdroid.collection.filesystem as m4
        import secdroid.collection.frida as m5
        import secdroid.collection.logcat as m7
        import secdroid.collection.traffic as m6
        import secdroid.detection.manifest as m9
        import secdroid.detection.storage as m10
        import secdroid.device.intent as m3
        import secdroid.device.lifecycle as m1
        import secdroid.device.ui as m2
        import secdroid.intelligence.explore as m15
        import secdroid.orchestration as orch
        pairs = [
            (m1.install_apk, True), (m1.start_app, True), (m1.stop_app, True),
            (m1.reset_app, True), (m1.get_device_status, True),
            (m2.get_ui_tree, True), (m2.take_screenshot, True), (m2.click, True),
            (m2.input_text, True), (m2.press_back, True), (m2.press_home, True),
            (m2.swipe, True),
            (m3.send_intent, True),
            (m4.list_app_files, True), (m4.read_file, True), (m4.dump_sqlite, True),
            (m5.frida_exec_script, True), (m5.frida_stop, True),
            (m5.frida_get_logs, True), (m5.frida_status, True),
            (m6.proxy_start, True), (m6.proxy_stop, True), (m6.get_traffic, True),
            (m6.set_device_proxy, True), (m6.clear_device_proxy, True),
            (m7.get_logcat, True), (m7.clear_logcat, True),
            (m10.detect_insecure_storage, True),
            (m9.get_manifest, True), (m9.analyze_exported, True),
            (m15.ui_crawl, True), (m15.fuzz_crash_monitor, True),
            (m15.broadcast_leak_test, True),
            (orch._dynamic_coverage, True),
        ]
        for fn, required in pairs:
            params = inspect.signature(fn).parameters
            self.assertEqual("serial" in params, required,
                             f"{fn.__name__} 缺少 serial 参数")


if __name__ == "__main__":
    unittest.main(verbosity=2)
