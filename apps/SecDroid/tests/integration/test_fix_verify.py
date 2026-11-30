# -*- coding: utf-8 -*-
"""SecDroid 修复验证套件（针对 secdroid_fix_prompt.md 的 R1-R10）。

策略：沙箱无 Android 设备/模拟器/adb/frida/mitmdump，故对依赖设备的代码路径
采用「合成数据 + monkeypatch 底层 I/O」方式，验证修复后的*逻辑行为*正确，
而非真实跑设备。每条测试对应一个修复点。

运行： python tests/test_fix_verify.py
"""
import os
import tempfile
import threading
import time as _t
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # tests/integration/ -> 项目根

import secdroid.config as config  # noqa: E402


class TestFixR1SendIntentRoute(unittest.TestCase):
    """R1：`/intent/send_intent` 路由把 body 作为单 dict 传入，而非 **摊开。"""

    def test_route_passes_dict_not_spread(self):
        import secdroid.device.intent as intent_mod
        import secdroid.server.app as app
        captured = {}

        def fake_send_intent(cfg):
            captured["arg"] = cfg
            return {"success": True, "data": {"ran": True}, "error": ""}

        orig = intent_mod.send_intent
        intent_mod.send_intent = fake_send_intent
        try:
            body = {"action": "android.intent.action.VIEW", "data": "https://x"}
            r = app.send_intent(body)  # 直接调路由函数(等价 POST)，免 httpx 依赖
            self.assertTrue(r["success"], msg=r)
            # 关键：底层收到的是整个 dict，而不是被 ** 摊成关键字参数
            # （旧版会因 send_intent(intent_config: dict) 单参而 TypeError → fail("参数不匹配")）
            self.assertEqual(captured.get("arg"), body)
        finally:
            intent_mod.send_intent = orig


class TestFixR3SecretsDumpRoute(unittest.TestCase):
    """R3：新增 `/detect/secrets_dump_script` 路由（HTTP 模式可调到）。"""

    def test_route_returns_script(self):
        import secdroid.server.app as app
        r = app.secrets_dump_script({})
        self.assertTrue(r["success"], msg=r)
        # frida_secrets_dump_script 返回 {script, usage, depends}，脚本在 data.script
        self.assertIsInstance(r["data"], dict)
        self.assertIsInstance(r["data"].get("script"), str)
        self.assertGreater(len(r["data"]["script"]), 0)


class TestFixR2ProviderQuoting(unittest.TestCase):
    """R2：`provider_query` 的 where/projection/sort 含空格时自动 shell 引号。"""

    def test_shq(self):
        from secdroid.collection import provider_probe as p
        self.assertEqual(p._shq("a b"), '"a b"')
        self.assertEqual(p._shq("plain"), "plain")
        self.assertEqual(p._shq("'already'"), "'already'")
        self.assertEqual(p._shq('"x y"'), '"x y"')

    def test_provider_query_quotes_where(self):
        from secdroid.collection import provider_probe as p
        captured = {}

        def fake_run(args):
            captured["args"] = args
            return (0, "", "")

        orig = p._run_content
        p._run_content = fake_run
        try:
            r = p._provider_query("content://x", None, "name = 'foo'", None)
            self.assertTrue(r["success"], msg=r)
            # where 值含空格必须被整段引号保护，不被 adb shell 二次切分
            self.assertIn('--where "name = \'foo\'"', captured["args"])
        finally:
            p._run_content = orig


class TestFixR4CveStr(unittest.TestCase):
    """R4：`match_cve(frameworks="okhttp")` 裸字符串按单框架处理，不按字符迭代。"""

    def test_bare_string_single_framework(self):
        from secdroid.intelligence import cve_match as cm
        calls = []
        orig = cm._match_one
        cm._match_one = lambda n, v: (calls.append((n, v)) or [])
        try:
            r = cm._match_cve(frameworks="okhttp")
            self.assertTrue(r["success"], msg=r)
            # 旧版会把 "okhttp" 按字符迭代 → calls = [('o',''),('k',''),...] 静默空匹配
            self.assertEqual(calls, [("okhttp", "")])
        finally:
            cm._match_one = orig

    def test_list_of_str_unchanged(self):
        from secdroid.intelligence import cve_match as cm
        calls = []
        orig = cm._match_one
        cm._match_one = lambda n, v: (calls.append((n, v)) or [])
        try:
            cm._match_cve(frameworks=["okhttp", "retrofit"])
            self.assertEqual([n for n, _ in calls], ["okhttp", "retrofit"])
        finally:
            cm._match_one = orig


class TestFixR5ProxyStopFD(unittest.TestCase):
    """R5：`proxy_stop` 终止进程后关闭 mitmdump 日志 FD，避免句柄泄漏。"""

    def test_stops_and_closes_logf(self):
        from secdroid.collection import traffic as t
        fake_proc = types.SimpleNamespace(poll=lambda: None, terminate=lambda: None,
                                          wait=lambda *a, **k: None, pid=123, returncode=0)
        closed = {"closed": False}
        fake_logf = types.SimpleNamespace(close=lambda: closed.__setitem__("closed", True))
        old = dict(t._state)
        t._state.update({"process": fake_proc, "logf": fake_logf, "traffic_file": "/tmp/x"})
        try:
            r = t.proxy_stop()
            self.assertTrue(r["success"], msg=r)
            self.assertTrue(r["data"]["stopped"])
            self.assertTrue(closed["closed"], "logf 未被关闭 → FD 泄漏")
            self.assertIsNone(t._state.get("logf"))
        finally:
            t._state.clear()
            t._state.update(old)


class TestFixR6FridaLock(unittest.TestCase):
    """R6：`frida_exec_script` 等待期间释放 `_state_lock`，不阻塞 `frida_status`。"""

    def test_exec_does_not_block_status_during_wait(self):
        import secdroid.collection.frida as m5

        class FakeScript:
            def on(self, *a, **k): pass
            def set_log_handler(self, *a, **k): pass
            def load(self): pass
            def unload(self): pass

        class FakeSession:
            def create_script(self, *a, **k): return FakeScript()
            def attach(self, *a, **k): return self

        class FakeDevice:
            def attach(self, *a, **k): return FakeSession()

        orig_get = m5._get_device
        orig_make = m5._make_script_callbacks
        orig_state = dict(m5._state)
        m5._get_device = lambda fr, serial=None: FakeDevice()
        m5._make_script_callbacks = lambda *a, **k: (
            None, lambda *a, **k: None, lambda *a, **k: None)
        m5._state.update({"device": None, "session": None, "script": None,
                          "loaded": False, "package": "", "pid": 0,
                          "spawned": False, "logs": []})
        lat = []

        def call_status():
            _t.sleep(0.05)
            t0 = _t.time()
            try:
                m5.frida_status()
            except Exception:
                pass
            lat.append(_t.time() - t0)

        try:
            th = threading.Thread(target=call_status)
            th.start()
            r = m5.frida_exec_script("com.example.t", js_script="x", wait_seconds=0.3)
            th.join()
            self.assertTrue(r["success"], msg=r)
            self.assertTrue(lat, "frida_status 未被调用")
            # 关键：等待 ~0.3s 在锁外，frida_status 不应被阻塞（延迟须远小于 0.3s）
            self.assertLess(lat[0], 0.2, "frida_status 被 wait 阻塞（锁未释放）")
        finally:
            m5._get_device = orig_get
            m5._make_script_callbacks = orig_make
            m5._state.clear()
            m5._state.update(orig_state)


class TestFixR7BatchSerial(unittest.TestCase):
    """R7：动态审计(含 serial)在 workers>1 时强制串行，避免全局 ADB_SERIAL 互覆。"""

    def _make_apks(self):
        d = tempfile.mkdtemp()
        open(os.path.join(d, "a.apk"), "w").close()
        open(os.path.join(d, "b.apk"), "w").close()
        return d

    def test_dynamic_serial_forced(self):
        import secdroid.orchestration as orch
        import secdroid.orchestration.static_audit as orch_sa  # _audit_apk 规范定义点
        d = self._make_apks()
        lock = threading.Lock()
        st = {"cur": 0, "max": 0}
        orig_audit = orch_sa._audit_apk

        def fake_audit(apk, options):
            with lock:
                st["cur"] += 1
                st["max"] = max(st["max"], st["cur"])
            _t.sleep(0.15)
            with lock:
                st["cur"] -= 1
            return {"success": True, "data": {"findings": [], "summary": {}}, "error": ""}

        orig_serial = config.ADB_SERIAL
        orch_sa._audit_apk = fake_audit
        try:
            config.ADB_SERIAL = "emulator-5554"
            r = orch.batch_audit(d, options={"dynamic": True, "workers": 4})
            self.assertTrue(r["success"], msg=r)
            self.assertEqual(st["max"], 1, "动态审计应串行(max并发=1), 实测 {}".format(st["max"]))
        finally:
            orch_sa._audit_apk = orig_audit
            config.ADB_SERIAL = orig_serial

    def test_static_concurrent_allowed(self):
        import secdroid.orchestration as orch
        import secdroid.orchestration.static_audit as orch_sa  # _audit_apk 规范定义点
        d = self._make_apks()
        lock = threading.Lock()
        st = {"cur": 0, "max": 0}
        orig_audit = orch_sa._audit_apk

        def fake_audit(apk, options):
            with lock:
                st["cur"] += 1
                st["max"] = max(st["max"], st["cur"])
            _t.sleep(0.15)
            with lock:
                st["cur"] -= 1
            return {"success": True, "data": {"findings": [], "summary": {}}, "error": ""}

        orig_serial = config.ADB_SERIAL
        orch_sa._audit_apk = fake_audit
        try:
            config.ADB_SERIAL = None
            r = orch.batch_audit(d, options={"workers": 4})
            self.assertTrue(r["success"], msg=r)
            self.assertGreaterEqual(st["max"], 2, "纯静态应允许并发, 实测 {}".format(st["max"]))
        finally:
            orch_sa._audit_apk = orig_audit
            config.ADB_SERIAL = orig_serial


class TestFixR9ToolsEncoding(unittest.TestCase):
    """R9：`tools/*.py` 的 text=True 子进程调用带 encoding='utf-8',errors='replace'。

    注：GBK 解码错误只在 zh-CN Windows 触发；POSIX 沙箱默认 UTF-8 无法复现，
    故本测试做结构性校验——确认修复已落地（encoding kwarg 存在）。
    """

    def test_encoding_kwarg_present(self):
        files = [
            "tools/verify_env.py", "tools/mumu_bootstrap.py",
            "tools/dynamic_verifier.py", "tools/inject_app.py", "tools/inject_lc.py",
        ]
        for f in files:
            path = os.path.join(ROOT, f)
            with open(path, encoding="utf-8") as fh:
                src = fh.read()
            self.assertIn('encoding="utf-8"', src,
                          f"{f} 缺少 encoding='utf-8'（GBK 防护未落地）")
            # 与 text=True 配对出现
            self.assertIn("text=True", src)


class TestFixR10SqliteQuoting(unittest.TestCase):
    """R10：`dump_sqlite` 对含空格/特殊表名做标识符引号。"""

    def test_space_table_name(self):
        import sqlite3

        from secdroid.collection import filesystem as fs
        db = os.path.join(tempfile.mkdtemp(), "app.db")
        conn = sqlite3.connect(db)
        conn.execute('CREATE TABLE "my table" (id INTEGER, name TEXT)')
        conn.execute('INSERT INTO "my table" VALUES (1, "alice")')
        conn.commit()
        conn.close()

        orig_read = fs._read_file
        fs._read_file = lambda device_path, root=False, serial=None: {
            "success": True,
            "data": {"local_path": db, "kind": "file", "sha256": "", "access_mode": "run-as"},
            "error": "",
        }
        try:
            r = fs._dump_sqlite("fake/device/path.db", 5)
            self.assertTrue(r["success"], msg=r)
            tables = r["data"]["tables"]
            self.assertIn("my table", tables, "含空格表名未被正确引号 → 解析失败")
            self.assertEqual(tables["my table"]["rows"][0]["name"], "alice")
        finally:
            fs._read_file = orig_read


if __name__ == "__main__":
    unittest.main(verbosity=2)
