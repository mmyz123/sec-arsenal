# -*- coding: utf-8 -*-
"""M2-P1-2/P1-3 性能守卫回归测试：

1. resolve_* 进程级缓存（env 签名失效重算，不再每次 PATH 扫描）；
2. logcat 缓冲有界性（BoundedLogcatBuffer：deque(maxlen=2*MAX) 环形语义，
   钉住「缓冲有界 + start_index 正确推进」的不变量）。
"""
import os
import sys
import unittest
from unittest import mock

import secdroid.config as config  # noqa: E402
from secdroid.collection import logcat  # noqa: E402
from secdroid.config import tools  # noqa: E402


class TestResolveCaching(unittest.TestCase):
    def setUp(self):
        tools._resolve_cache.clear()
        self._env = mock.patch.dict(os.environ, {"A2_JADX_PATH": ""})
        self._env.start()
        self.addCleanup(self._env.stop)
        self.addCleanup(tools._resolve_cache.clear)

    def test_cached_between_calls_env_change_invalidates(self):
        calls = []

        def fake_which(name):
            calls.append(name)
            return None

        with mock.patch.object(tools.shutil, "which", side_effect=fake_which):
            r1 = tools.resolve_jadx_path()
            r2 = tools.resolve_jadx_path()
            self.assertEqual(r1, "")
            self.assertEqual(r2, "")
            # 第二次命中缓存：不再触发 which
            self.assertTrue(calls)
            n_first = len(calls)
            tools.resolve_jadx_path()
            self.assertEqual(len(calls), n_first)
        # env 变化 -> 签名失效 -> 重算
        with mock.patch.dict(os.environ, {"A2_JADX_PATH": "/nonexistent/x jadx"}):
            calls2 = []
            with mock.patch.object(tools.shutil, "which", side_effect=lambda n: calls2.append(n) or None):
                self.assertEqual(tools.resolve_jadx_path(), "")
                self.assertTrue(calls2)

    def test_mitmdump_cached(self):
        calls = []

        def fake_which(name):
            calls.append(name)
            return None

        with mock.patch.object(tools.shutil, "which", side_effect=fake_which):
            cmd1 = tools.resolve_mitmdump_cmd()
            n = len(calls)
            cmd2 = tools.resolve_mitmdump_cmd()
            self.assertEqual(len(calls), n)  # 缓存命中：不再 which/探测
            self.assertEqual(cmd1, cmd2)
            self.assertIsInstance(cmd1, list)
            self.assertTrue(cmd1)


class TestLogcatBufferBounded(unittest.TestCase):
    def test_buffer_trim_and_start_index(self):
        max_lines = 50
        # 先固化 env（缓冲上限在 slot 创建时按当时 env 取值；进程启动时即固定，属真实场景）
        with mock.patch.object(config, "LOGCAT_BUFFER_MAX_LINES", max_lines):
            state = logcat._new_slot("TEST")
            for i in range(max_lines * 3 + 17):
                logcat._append_line(state, f"line {i}".encode())
        buf = state["buffer"]  # BoundedLogcatBuffer
        self.assertLessEqual(buf.size, max_lines * 2)
        total_appended = max_lines * 3 + 17
        # 等价旧不变量：全局基线(start_index) + 当前缓冲长度 == 已追加总行数
        self.assertEqual(buf.start_index + buf.size, total_appended)
        snap = buf.snapshot()
        self.assertTrue(snap[-1].startswith("line "))
        self.assertTrue(snap[0].startswith("line "))


class TestHeavyVenvP110(unittest.TestCase):
    """M4-P1-10：runtime/<module>/venv 独立解释器解析（§5.4 顺序）。"""

    def setUp(self):
        tools._resolve_cache.clear()
        self.addCleanup(tools._resolve_cache.clear)

    def test_resolve_python_for_fallback_sys_executable(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:  # 空目录 = 无 runtime/
            with mock.patch.object(tools, "runtime_root", return_value=tmp):
                self.assertEqual(tools.resolve_python_for("frida"), [sys.executable])

    def test_resolve_python_for_finds_runtime_venv(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            sub = os.path.join(tmp, "runtime", "frida", "venv",
                               "Scripts" if os.name == "nt" else "bin")
            os.makedirs(sub)
            py = os.path.join(sub, "python.exe" if os.name == "nt" else "python")
            open(py, "w").close()
            with mock.patch.object(tools, "runtime_root", return_value=tmp):
                r = tools.resolve_python_for("frida")
            self.assertEqual(r, [os.path.abspath(py)])
            self.assertNotEqual(r, [sys.executable])

    def test_mitmdump_env_wins(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            fake = os.path.join(tmp, "my_mitmdump.exe")
            open(fake, "w").close()
            with mock.patch.dict(os.environ, {"A2_MITMDUMP_PATH": fake}):
                self.assertEqual(tools.resolve_mitmdump_cmd(), [os.path.abspath(fake)])

    def test_mitmdump_runtime_venv_beats_path(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            sub = os.path.join(tmp, "runtime", "mitm", "venv",
                               "Scripts" if os.name == "nt" else "bin")
            os.makedirs(sub)
            cand = os.path.join(sub, "mitmdump.exe" if os.name == "nt" else "mitmdump")
            open(cand, "w").close()
            with mock.patch.dict(os.environ, {"A2_MITMDUMP_PATH": ""}), \
                 mock.patch.object(tools, "runtime_root", return_value=tmp), \
                 mock.patch.object(tools.shutil, "which", return_value="/fake/path/mitmdump"):
                self.assertEqual(tools.resolve_mitmdump_cmd(), [os.path.abspath(cand)])

    def test_mitmdump_cache_sig_includes_runtime_root(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            with mock.patch.object(tools, "runtime_root", return_value=tmp1):
                cmd1 = tools.resolve_mitmdump_cmd()
            with mock.patch.dict(os.environ, {"A2_MITMDUMP_PATH": ""}), \
                 mock.patch.object(tools, "runtime_root", return_value=tmp2), \
                 mock.patch.object(tools.shutil, "which", return_value=None):
                cmd2 = tools.resolve_mitmdump_cmd()  # 签名变化 -> 重算而非缓存
            self.assertIsInstance(cmd1, list)
            self.assertIsInstance(cmd2, list)


class TestS8AddonLayout(unittest.TestCase):
    """M4-S8：mitm 插件迁 resources/，assets/ 保留兼容转发。"""

    def test_addon_paths_resolve_to_resources(self):
        from secdroid.collection import traffic
        self.assertTrue(traffic.ADDON_PATH.endswith(os.path.join("resources", "mitm_addon.py")),
                        traffic.ADDON_PATH)
        self.assertTrue(traffic.REWRITE_ADDON_PATH.endswith(os.path.join("resources", "mitm_rewrite.py")),
                        traffic.REWRITE_ADDON_PATH)
        self.assertTrue(os.path.isfile(traffic.ADDON_PATH))
        self.assertTrue(os.path.isfile(traffic.REWRITE_ADDON_PATH))

    def test_assets_forwarder_shims_exist(self):
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        for name in ("mitm_addon.py", "mitm_rewrite.py"):
            self.assertTrue(os.path.isfile(os.path.join(root, "assets", name)), name)
            self.assertTrue(os.path.isfile(os.path.join(root, "resources", name)), name)

    def test_provision_script_exists(self):
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self.assertTrue(os.path.isfile(os.path.join(root, "tools", "provision_heavy_venvs.py")))


if __name__ == "__main__":
    unittest.main()
