# -*- coding: utf-8 -*-
"""P5：扫描降级可观测化回归。

覆盖两件事：
  1. ScanSkips 本身的计数 / 阈值上报 / flush 语义；
  2. 真实扫描入口在遇到不可读文件时把降级写进 degraded（不再静默跳过）。
"""
import os
import tempfile
import unittest

from secdroid.core.scan_skips import ScanSkips


class TestScanSkips(unittest.TestCase):
    def test_below_threshold_no_degraded_until_flush(self):
        d = []
        s = ScanSkips(d, threshold=5)
        for i in range(4):
            s.skip(f"f{i}.java", OSError("boom"))
        self.assertEqual(d, [], "未达阈值时不得写入 degraded（正常噪声）")
        self.assertEqual(s.flush(), 4, "flush 只返回计数，不改变上报策略")
        self.assertEqual(d, [])

    def test_threshold_hit_emits_once(self):
        d = []
        s = ScanSkips(d, threshold=3)
        for _ in range(10):
            s.skip(f"f{s.n}.java", OSError("boom"))
        self.assertEqual(len(d), 1, "达到阈值只上报一次，不得逐条刷屏")
        self.assertIn("file_read_skipped", d[0])
        # 上报的是达到阈值那一刻的计数（3），不是最终计数
        self.assertIn("3", d[0])
        self.assertEqual(s.n, 10, "计数器仍要继续累加")

    def test_examples_are_capped_and_include_error_type(self):
        d = []
        s = ScanSkips(d, threshold=2)
        for i in range(6):
            s.skip(f"verylongname{i}.java", OSError("boom"))
        # 只保留前 3 个示例
        self.assertEqual(len(s.examples), 3)
        self.assertIn("OSError", s.examples[0])

    def test_degraded_none_only_counts(self):
        s = ScanSkips(None, threshold=1)
        for _ in range(5):
            s.skip("x")
        self.assertEqual(s.flush(), 5)
        self.assertTrue(s._reported is False or s.n == 5)

    def test_label_is_prefix(self):
        d = []
        s = ScanSkips(d, threshold=1, label="webview_scan")
        s.skip("a.java")
        self.assertTrue(d[0].startswith("webview_scan: "))

    def test_skip_never_raises_on_weird_input(self):
        s = ScanSkips([], threshold=1)
        s.skip(None)
        s.skip(123)
        s.skip("x", object())
        self.assertEqual(s.n, 3)


class _FailingOpen:
    """让指定后缀的文件打开时抛 OSError，其余正常打开。

    比 chmod(0o000) 可靠：Windows 上管理员进程可读任何权限位，
    而 mock 是进程级的，跨平台一致。
    """

    def __init__(self, bad_suffix=".java", fail_first_n=None):
        self.bad_suffix = bad_suffix
        self.fail_first_n = fail_first_n
        self.failed = 0

    def __call__(self, file, *a, **k):
        name = str(file)
        if name.endswith(self.bad_suffix):
            if self.fail_first_n is None or self.failed < self.fail_first_n:
                self.failed += 1
                raise OSError(13, "Permission denied")
        return _real_open(file, *a, **k)


import builtins

_real_open = builtins.open


class TestScanDegradationWiring(unittest.TestCase):
    """验证真实扫描入口把不可读文件的跳过写进 degraded（不再静默）。"""

    def _make_dir(self, n_files):
        tmp = tempfile.mkdtemp()
        for i in range(n_files):
            with open(os.path.join(tmp, f"src{i}.java"), "w", encoding="utf-8") as fh:
                fh.write("class A { void f() { java.util.Random r; } }\n")
        return tmp

    def _run_with_failing_open(self, fn, n_files):
        """在 open 抛错的环境下调用 fn()，返回其结果。"""
        tmp = self._make_dir(n_files)
        orig = builtins.open
        builtins.open = _FailingOpen()
        try:
            return fn(tmp), tmp
        finally:
            builtins.open = orig

    def test_crypto_scan_reports_skips(self):
        from secdroid.detection import crypto
        (hits, degraded), tmp = self._run_with_failing_open(
            lambda d: crypto._scan_sources_crypto(d), 25)
        try:
            self.assertTrue(any("file_read_skipped" in x for x in degraded),
                            f"25 个不可读文件应触发覆盖度告警，实际 degraded={degraded}")
            self.assertIn("crypto_scan", degraded[0])
        finally:
            self._cleanup(tmp)

    def test_network_scan_reports_skips(self):
        from secdroid.detection import network
        (hits, degraded), tmp = self._run_with_failing_open(
            lambda d: network._scan_sources_network(d), 25)
        try:
            self.assertTrue(any("file_read_skipped" in x for x in degraded))
        finally:
            self._cleanup(tmp)

    def test_webview_scan_reports_skips(self):
        from secdroid.detection import webview
        (hits, degraded), tmp = self._run_with_failing_open(
            lambda d: webview._scan_sources(d), 25)
        try:
            self.assertTrue(any("file_read_skipped" in x for x in degraded))
        finally:
            self._cleanup(tmp)

    def test_custom_rules_reports_skips(self):
        from secdroid.intelligence import custom_rules as cr
        engine = cr.CustomRuleEngine.from_rules(
            [{"id": "R", "pattern": "class", "severity": "low"}])
        (_findings, scanned, degraded), tmp = self._run_with_failing_open(
            lambda d: engine.scan_directory(d), 25)
        try:
            self.assertTrue(any("file_read_skipped" in x for x in degraded))
            self.assertEqual(scanned, 0, "全部不可读时 files_scanned 应为 0")
        finally:
            self._cleanup(tmp)

    def test_below_threshold_keeps_quiet_after_flush_free_scan(self):
        """少量不可读文件（<阈值）不得产生 degraded（避免正常扫描变噪音）。"""
        from secdroid.detection import crypto
        (hits, degraded), tmp = self._run_with_failing_open(
            lambda d: crypto._scan_sources_crypto(d), 2)
        try:
            self.assertEqual(degraded, [], f"2 个不可读文件不应告警，实际 {degraded}")
        finally:
            self._cleanup(tmp)

    def test_exactly_at_threshold_reports(self):
        """刚好达到阈值必须上报（边界不得因 off-by-one 漏报）。"""
        from secdroid.detection import crypto
        (hits, degraded), tmp = self._run_with_failing_open(
            lambda d: crypto._scan_sources_crypto(d), 20)
        try:
            self.assertTrue(any("file_read_skipped" in x for x in degraded),
                            f"刚好 20 个（默认阈值）应上报，实际 {degraded}")
        finally:
            self._cleanup(tmp)

    def test_readable_dir_has_no_degraded(self):
        """正常目录不得产生 degraded（避免把正常扫描变成噪音）。"""
        from secdroid.detection import crypto
        tmp = tempfile.mkdtemp()
        with open(os.path.join(tmp, "A.java"), "w", encoding="utf-8") as fh:
            fh.write("class A {}\n")
        try:
            hits, degraded = crypto._scan_sources_crypto(tmp)
            self.assertEqual(degraded, [])
        finally:
            self._cleanup(tmp)

    def _cleanup(self, tmp):
        for fn in os.listdir(tmp):
            try:
                os.unlink(os.path.join(tmp, fn))
            except OSError:
                pass
        os.rmdir(tmp)


if __name__ == "__main__":
    unittest.main()
