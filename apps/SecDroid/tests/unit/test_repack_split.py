# -*- coding: utf-8 -*-
"""repack 纯函数回归（P1 拆分 _repack_apk 后补测）。

拆分后 _repack_apk 只负责编排（反编译 -> 补丁 -> 回编 -> 签名），
补丁应用与签名命令构造是纯逻辑，可脱离 apktool/JDK 直接验证：
  - _apply_patches：逐条 patch 的 applied/reason 必须如实记录（不静默跳过）；
  - _apksigner_cmd：.jar 形态需经 java -jar 调用，可执行文件形态直接调用。
"""
import os
import tempfile
import unittest

from secdroid.collection import repack


class TestApplyPatches(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.workdir = self.tmp.name
        self.target = os.path.join(self.workdir, "AndroidManifest.xml")
        with open(self.target, "w", encoding="utf-8") as fh:
            fh.write('<manifest android:debuggable="false"/>')

    def tearDown(self):
        self.tmp.cleanup()

    def _read(self):
        with open(self.target, encoding="utf-8") as fh:
            return fh.read()

    def test_hit_replaces_and_reports_applied(self):
        report = repack._apply_patches(self.workdir, [
            {"path": "AndroidManifest.xml", "find": '"false"', "replace": '"true"'},
        ])
        self.assertEqual(len(report), 1)
        self.assertTrue(report[0]["applied"])
        self.assertIn('"true"', self._read())

    def test_missing_path_is_reported_not_skipped(self):
        report = repack._apply_patches(self.workdir, [
            {"path": "res/values/strings.xml", "find": "a", "replace": "b"},
        ])
        self.assertFalse(report[0]["applied"])
        self.assertEqual(report[0]["reason"], "文件不存在")

    def test_find_miss_is_reported(self):
        report = repack._apply_patches(self.workdir, [
            {"path": "AndroidManifest.xml", "find": "NOT_THERE", "replace": "x"},
        ])
        self.assertFalse(report[0]["applied"])
        self.assertEqual(report[0]["reason"], "find 未命中")
        self.assertIn('"false"', self._read(), "未命中时不得改动文件")

    def test_patch_without_path_is_reported(self):
        report = repack._apply_patches(self.workdir, [{"find": "a", "replace": "b"}, "not-a-dict"])
        self.assertEqual([r["applied"] for r in report], [False, False])
        self.assertEqual(report[0]["reason"], "缺少 path")

    def test_empty_patches_returns_empty_report(self):
        self.assertEqual(repack._apply_patches(self.workdir, None), [])

    def test_counts_are_per_patch(self):
        report = repack._apply_patches(self.workdir, [
            {"path": "AndroidManifest.xml", "find": '"false"', "replace": '"true"'},
            {"path": "missing.xml", "find": "a", "replace": "b"},
        ])
        self.assertEqual([r["applied"] for r in report], [True, False])
        self.assertEqual([r["patch"] for r in report], [0, 1])


class TestApksignerCmd(unittest.TestCase):
    def test_executable_form(self):
        cmd = repack._apksigner_cmd("apksigner.bat", "ks", "signed.apk", "unsigned.apk")
        self.assertEqual(cmd[0], "apksigner.bat")
        self.assertEqual(cmd[1], "sign")
        self.assertEqual(cmd[-1], "unsigned.apk")
        self.assertNotIn("java", cmd)

    def test_jar_form_goes_through_java(self):
        cmd = repack._apksigner_cmd("apksigner.jar", "ks", "signed.apk", "unsigned.apk")
        self.assertEqual(cmd[:3], ["java", "-jar", "apksigner.jar"])
        self.assertIn("signed.apk", cmd)
        self.assertIn("--ks", cmd)


if __name__ == "__main__":
    unittest.main()
