# -*- coding: utf-8 -*-
"""P4 模块边界：runner 公开 I/O 助手与 deps 模块探活缓存回归。"""
import unittest

from secdroid.core import runner


class TestRunnerPublicHelpers(unittest.TestCase):
    def test_decode_public_and_alias_equivalent(self):
        raw = "中文".encode()
        self.assertEqual(runner.decode(raw), "中文")
        # 兼容别名指向同一实现
        self.assertIs(runner._decode, runner.decode)

    def test_decode_gbk_fallback(self):
        raw = "中文".encode("gbk")
        self.assertEqual(runner.decode(raw), "中文")

    def test_decode_never_raises_on_bad_bytes(self):
        self.assertIsInstance(runner.decode(b"\xff\xfe\x9c"), str)

    def test_creation_flags_public_and_alias(self):
        self.assertIsInstance(runner.creation_flags(), int)
        self.assertIs(runner._creation_flags, runner.creation_flags)


class TestDepsModuleCache(unittest.TestCase):
    def setUp(self):
        from secdroid.server import deps
        self.deps = deps
        deps._reset_module_cache()

    def tearDown(self):
        self.deps._reset_module_cache()

    def test_cache_hit_does_not_reimport(self):
        calls = []

        def fake_import(name):
            calls.append(name)

        import builtins
        real = builtins.__import__
        builtins.__import__ = fake_import
        try:
            self.deps._module_ok("json")
            self.deps._module_ok("json")
        finally:
            builtins.__import__ = real
        self.assertEqual(calls, ["json"], "第二次应命中缓存")

    def test_refresh_forces_reimport(self):
        calls = []

        import builtins
        real = builtins.__import__

        def fake_import(name, *a, **k):
            calls.append(name)
            return real(name, *a, **k)

        builtins.__import__ = fake_import
        try:
            self.deps._module_ok("json")
            self.deps._module_ok("json", refresh=True)
        finally:
            builtins.__import__ = real
        self.assertEqual(calls, ["json", "json"], "refresh=True 必须重新探测")

    def test_missing_module_returns_false(self):
        self.assertFalse(self.deps._module_ok("secdroid_not_a_real_module_xyz"))


if __name__ == "__main__":
    unittest.main()
