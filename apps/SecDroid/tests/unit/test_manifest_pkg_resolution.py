# -*- coding: utf-8 -*-
"""P10-1：manifest 纯逻辑补覆盖率（_find_gradle_files / resolve_package_name）。

这两个函数此前零覆盖（manifest.py 60% 的未覆盖行大头在 60-113 段），
但它们是 `_parse_manifest` 上游的包名解析链，直接影响组件名补全。
重点是覆盖真实场景而非刷行数：
  - _find_gradle_files 的"只查一级"约定（防祖先目录误拾取）
  - _GRADLE_WALK_SKIP 的 build/.gradle 等目录跳过
  - limit 截断
  - OSError（目录不可列）降级为空
  - resolve_package_name 的机械降级链：package 属性 -> gradle namespace/
    applicationId -> pkg 形参，以及"*.apk 路径不算包名"这条边界。
"""
import os
import tempfile
import unittest
from unittest import mock

from secdroid.detection import manifest as mf


class TestFindGradleFiles(unittest.TestCase):
    """_find_gradle_files(root, limit=6)：只查 root 本身 + 一级子目录。"""

    def test_empty_dir(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(mf._find_gradle_files(d), [])

    def test_gradle_in_root(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "build.gradle"), "w").close()
            self.assertEqual(mf._find_gradle_files(d),
                             [os.path.join(d, "build.gradle")])

    def test_kts_in_root(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "build.gradle.kts"), "w").close()
            self.assertEqual(mf._find_gradle_files(d),
                             [os.path.join(d, "build.gradle.kts")])

    def test_one_level_subdir_hit(self):
        with tempfile.TemporaryDirectory() as d:
            sub = os.path.join(d, "app")
            os.makedirs(sub)
            open(os.path.join(sub, "build.gradle"), "w").close()
            self.assertEqual(mf._find_gradle_files(d), [os.path.join(sub, "build.gradle")])

    def test_does_not_recurse_deeper(self):
        """二级子目录不查——防祖先目录误拾取无关工程的 gradle。"""
        with tempfile.TemporaryDirectory() as d:
            deep = os.path.join(d, "a", "b")
            os.makedirs(deep)
            open(os.path.join(deep, "build.gradle"), "w").close()
            self.assertEqual(mf._find_gradle_files(d), [])

    def test_ancestor_not_consulted(self):
        """给的是 root 本身，即使父目录有 build.gradle 也不返回。"""
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "build.gradle"), "w").close()   # 祖先级
            sub = os.path.join(d, "proj")
            os.makedirs(sub)
            self.assertEqual(mf._find_gradle_files(sub), [])

    def test_walk_skip_dirs(self):
        """_GRADLE_WALK_SKIP 里的目录不进候选（build/.gradle 等）。"""
        for name in sorted(mf._GRADLE_WALK_SKIP):
            with self.subTest(skip=name):
                with tempfile.TemporaryDirectory() as d:
                    sub = os.path.join(d, name)
                    os.makedirs(sub)
                    open(os.path.join(sub, "build.gradle"), "w").close()
                    self.assertEqual(mf._find_gradle_files(d), [])

    def test_limit_truncates(self):
        with tempfile.TemporaryDirectory() as d:
            for i in range(4):
                sub = os.path.join(d, f"m{i}")
                os.makedirs(sub)
                open(os.path.join(sub, "build.gradle"), "w").close()
            got = mf._find_gradle_files(d, limit=3)
            self.assertEqual(len(got), 3)

    def test_limit_counts_root_hit_first(self):
        """root 自身的命中计入 limit，故 limit=1 时只返回 root 那个。"""
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "build.gradle"), "w").close()
            sub = os.path.join(d, "app")
            os.makedirs(sub)
            open(os.path.join(sub, "build.gradle"), "w").close()
            self.assertEqual(mf._find_gradle_files(d, limit=1),
                             [os.path.join(d, "build.gradle")])

    def test_listdir_failure_returns_empty(self):
        """os.listdir 抛 OSError -> 降级为空列表（不扩散）。"""
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("os.listdir", side_effect=OSError("denied")):
                self.assertEqual(mf._find_gradle_files(d), [])

    def test_nonexistent_dir(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(mf._find_gradle_files(os.path.join(d, "nope")), [])

    def test_skip_dir_that_is_a_file(self):
        """同名文件（非目录）不算候选。"""
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "build"), "w").close()
            self.assertEqual(mf._find_gradle_files(d), [])


class TestResolvePackageName(unittest.TestCase):
    """resolve_package_name 的机械降级链。"""

    def test_manifest_package_attr_wins(self):
        xml = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
               'package="com.from.manifest"/>')
        # 后面两个候选即使更"现代"也不参与
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "build.gradle"), "w").write(
                'namespace "com.from.gradle"')
            self.assertEqual(mf.resolve_package_name(xml, pkg="com.from.arg",
                                                    sources_dir=d),
                             "com.from.manifest")

    def test_no_package_attr_falls_to_gradle_namespace(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "build.gradle"), "w").write(
                'apply plugin: "com.android.application"\n'
                '    namespace "com.modern.gradle"\n')
            self.assertEqual(
                mf.resolve_package_name("<manifest/>", sources_dir=d),
                "com.modern.gradle")

    def test_gradle_kts_namespace_equals_form(self):
        """kts 写法 namespace = "..." 也要命中（正则兼容 = 号）。"""
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "build.gradle.kts"), "w").write(
                'android {\n    namespace = "com.kts.pkg"\n}')
            self.assertEqual(
                mf.resolve_package_name("<manifest/>", sources_dir=d),
                "com.kts.pkg")

    def test_application_id_used_when_no_namespace(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "build.gradle"), "w").write(
                'android { defaultConfig { applicationId "com.app.id" } }')
            self.assertEqual(
                mf.resolve_package_name("<manifest/>", sources_dir=d),
                "com.app.id")

    def test_namespace_takes_priority_over_appid(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "build.gradle"), "w").write(
                'namespace "com.the.ns"\napplicationId "com.the.id"\n')
            self.assertEqual(
                mf.resolve_package_name("<manifest/>", sources_dir=d),
                "com.the.ns")

    def test_gradle_in_one_level_subdir(self):
        """sources_dir 本身没有、一级子目录有（多模块工程）。"""
        with tempfile.TemporaryDirectory() as d:
            sub = os.path.join(d, "app")
            os.makedirs(sub)
            open(os.path.join(sub, "build.gradle"), "w").write('namespace "com.sub.pkg"')
            self.assertEqual(
                mf.resolve_package_name("<manifest/>", sources_dir=d),
                "com.sub.pkg")

    def test_gradle_in_ancestor_within_4_levels(self):
        """sources_dir 自身及一级子目录都没有时，向上找最多 4 层父目录。"""
        with tempfile.TemporaryDirectory() as d:
            deep = os.path.join(d, "a", "b", "c")
            os.makedirs(deep)
            open(os.path.join(d, "build.gradle"), "w").write('namespace "com.ancestor.pkg"')
            self.assertEqual(
                mf.resolve_package_name("<manifest/>", sources_dir=deep),
                "com.ancestor.pkg")

    def test_ancestor_beyond_4_levels_ignored(self):
        """5 层之外的祖先不找（穷举深度有上限，避免一路查到根目录）。"""
        with tempfile.TemporaryDirectory() as d:
            deep = os.path.join(d, "l1", "l2", "l3", "l4", "l5")
            os.makedirs(deep)
            open(os.path.join(d, "build.gradle"), "w").write('namespace "com.too.far"')
            self.assertEqual(mf.resolve_package_name("<manifest/>", sources_dir=deep), "")

    def test_gradle_without_namespace_continues(self):
        """有 build.gradle 但无 namespace/applicationId -> 继续降级。"""
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "build.gradle"), "w").write("apply plugin: 'x'")
            self.assertEqual(
                mf.resolve_package_name("<manifest/>", sources_dir=d), "")

    def test_pkg_arg_used_last(self):
        self.assertEqual(
            mf.resolve_package_name("<manifest/>", pkg="com.from.arg"), "com.from.arg")

    def test_apk_path_is_not_a_package_name(self):
        """pkg 形参是 *.apk 文件路径 -> 不算包名（防把路径当包名用）。"""
        self.assertEqual(
            mf.resolve_package_name("<manifest/>", pkg="/tmp/app.apk"), "")
        self.assertEqual(
            mf.resolve_package_name("<manifest/>", pkg="APP.APK"), "")

    def test_invalid_pkg_shape_rejected(self):
        """pkg 不是 com.x.y 形状（如单段）-> 视为无效（大小写不敏感）。"""
        for bad in ("justoneword", "-bad-", "1com.x", ""):
            with self.subTest(pkg=bad):
                self.assertEqual(mf.resolve_package_name("<manifest/>", pkg=bad), "")

    def test_uppercase_pkg_accepted(self):
        """_PKG_NAME_RE 带 re.I，大写包名同样合法。"""
        self.assertEqual(mf.resolve_package_name("<manifest/>", pkg="Com.Upper.Bad"),
                         "Com.Upper.Bad")

    def test_empty_manifest_text_ok(self):
        """manifest_text 为空字符串/None 不炸（`or ""` 兜底）。"""
        self.assertEqual(mf.resolve_package_name("", pkg="com.x.y"), "com.x.y")
        self.assertEqual(mf.resolve_package_name(None, pkg="com.x.y"), "com.x.y")

    def test_all_sources_fail_returns_empty(self):
        self.assertEqual(mf.resolve_package_name("<manifest/>"), "")

    def test_sources_dir_not_a_dir_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "file.txt")
            open(f, "w").close()
            self.assertEqual(
                mf.resolve_package_name("<manifest/>", sources_dir=f, pkg="com.x.y"),
                "com.x.y")

    def test_manifest_package_must_be_valid_pkg(self):
        """package 属性形状非法 -> 不用它，继续降级。"""
        with self.subTest(pkg_attr="Not A Package"):
            self.assertEqual(
                mf.resolve_package_name('<manifest package="Not A Package"/>',
                                        pkg="com.x.y"),
                "com.x.y")

    def test_unreadable_gradle_logs_and_continues(self):
        """某个 build.gradle 读失败：记 debug 后继续（不中断解析）。"""
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "build.gradle"), "w").write('namespace "com.unreadable"')
            with mock.patch("builtins.open", side_effect=OSError("locked")):
                self.assertEqual(mf.resolve_package_name("<manifest/>",
                                                         sources_dir=d,
                                                         pkg="com.fallback"),
                                 "com.fallback")


class TestResolveManifestSource(unittest.TestCase):
    """_resolve_manifest 的文本优先与空参校验。"""

    def test_text_takes_priority(self):
        got, err = mf._resolve_manifest(pkg="com.x", manifest_text="<manifest/>")
        self.assertEqual(got, "<manifest/>")
        self.assertEqual(err, "")

    def test_blank_text_falls_through_to_pkg(self):
        got, err = mf._resolve_manifest(pkg="", manifest_text="   \n")
        self.assertEqual(got, "")
        self.assertIn("不能同时为空", err)

    def test_no_text_no_pkg(self):
        got, err = mf._resolve_manifest(pkg=None, manifest_text=None)
        self.assertEqual((got, err), ("", "pkg 与 manifest_text 不能同时为空"))

    def test_apk_path_decompile(self):
        """pkg 是 .apk 且文件存在 -> 走 decompile_raw 反编译。"""
        with tempfile.TemporaryDirectory() as d:
            apk = os.path.join(d, "app.apk")
            open(apk, "w").close()
            with mock.patch("secdroid.detection.manifest.m8") as m8:
                m8.decompile_raw.return_value = {"success": True,
                                                 "data": {"manifest_xml": "<M/>"}}
                got, err = mf._resolve_manifest(pkg=apk)
            self.assertEqual((got, err), ("<M/>", ""))
            m8.decompile_raw.assert_called_once_with(apk, scan_strings=False)

    def test_apk_missing_file_falls_to_installed_path(self):
        """.apk 不存在 -> 不反编译该 apk，按已安装包流程走 pm path。"""
        with tempfile.TemporaryDirectory() as d:
            apk = os.path.join(d, "missing.apk")
            with mock.patch("secdroid.detection.manifest.m8") as m8, \
                 mock.patch("secdroid.detection.manifest.adb") as adb, \
                 mock.patch("secdroid.detection.manifest.config") as cfg:
                cfg.LOG_DIR = d
                cfg.ensure_dirs.return_value = None
                m8.decompile_raw.return_value = {"success": True,
                                                 "data": {"manifest_xml": "<M/>"}}
                adb.shell.return_value = (0, "package:/data/app/x.apk\n", "")
                adb.pull.return_value = (0, "", "")

                def isfile(p):
                    # 只有 pull 下来的 local 存在；传入的 .apk 本身不存在
                    return p.endswith("missing.apk") is False and p.endswith(".apk")

                with mock.patch("os.path.isfile", side_effect=isfile):
                    got, err = mf._resolve_manifest(pkg=apk)
            self.assertEqual((got, err), ("<M/>", ""))
            adb.shell.assert_called_once()
            m8.decompile_raw.assert_called_once()

    def test_decompile_failure_reported(self):
        with tempfile.TemporaryDirectory() as d:
            apk = os.path.join(d, "app.apk")
            open(apk, "w").close()
            with mock.patch("secdroid.detection.manifest.m8") as m8:
                m8.decompile_raw.return_value = {"success": False, "error": "bad apk"}
                got, err = mf._resolve_manifest(pkg=apk)
            self.assertEqual(got, "")
            self.assertEqual(err, "反编译失败: bad apk")

    def test_pm_path_no_output(self):
        with mock.patch("secdroid.detection.manifest.adb") as adb, \
             mock.patch("secdroid.detection.manifest.config") as cfg:
            cfg.LOG_DIR = "."
            cfg.ensure_dirs.return_value = None
            adb.shell.return_value = (1, "", "device offline")
            got, err = mf._resolve_manifest(pkg="com.installed")
        self.assertEqual(got, "")
        self.assertIn("pm path 无输出", err)

    def test_installed_flow_pull_then_decompile(self):
        """已安装包：pm path -> pull -> decompile_raw 全链路。"""
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("secdroid.detection.manifest.adb") as adb, \
                 mock.patch("secdroid.detection.manifest.m8") as m8, \
                 mock.patch("secdroid.detection.manifest.config") as cfg:
                cfg.LOG_DIR = d
                cfg.ensure_dirs.return_value = None
                adb.shell.return_value = (0, "package:/data/app/base.apk\n", "")
                adb.pull.return_value = (0, "", "")
                m8.decompile_raw.return_value = {"success": True,
                                                 "data": {"manifest_xml": "<INST/>"}}

                def isfile(p):
                    return p.endswith(".apk")

                with mock.patch("os.path.isfile", side_effect=isfile):
                    got, err = mf._resolve_manifest(pkg="com.installed")
            self.assertEqual((got, err), ("<INST/>", ""))
            m8.decompile_raw.assert_called_once_with(
                os.path.join(d, "pulled_apk", "com.installed.apk"),
                scan_strings=False)

    def test_installed_flow_pull_failure(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("secdroid.detection.manifest.adb") as adb, \
                 mock.patch("secdroid.detection.manifest.m8") as m8, \
                 mock.patch("secdroid.detection.manifest.config") as cfg:
                cfg.LOG_DIR = d
                cfg.ensure_dirs.return_value = None
                adb.shell.return_value = (0, "package:/data/app/base.apk\n", "")
                adb.pull.return_value = (1, "", "pull failed")
                m8.decompile_raw.return_value = {"success": True, "data": {}}
                with mock.patch("os.path.isfile", return_value=False):
                    got, err = mf._resolve_manifest(pkg="com.installed")
            self.assertEqual(got, "")
            self.assertIn("adb pull 失败", err)

    def test_installed_flow_decompile_failure(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("secdroid.detection.manifest.adb") as adb, \
                 mock.patch("secdroid.detection.manifest.m8") as m8, \
                 mock.patch("secdroid.detection.manifest.config") as cfg:
                cfg.LOG_DIR = d
                cfg.ensure_dirs.return_value = None
                adb.shell.return_value = (0, "package:/data/app/base.apk\n", "")
                adb.pull.return_value = (0, "", "")
                m8.decompile_raw.return_value = {"success": False, "error": "nope"}
                with mock.patch("os.path.isfile", return_value=True):
                    got, err = mf._resolve_manifest(pkg="com.installed")
            self.assertEqual(got, "")
            self.assertEqual(err, "反编译失败: nope")


class TestGradleRegexes(unittest.TestCase):
    """包名正则在两种 gradle 方言下都要命中。"""

    def test_groovy_and_kts_forms(self):
        cases = [
            ('namespace "com.a.b"', "com.a.b"),
            ("namespace 'com.a.b'", "com.a.b"),
            ('namespace = "com.a.b"', "com.a.b"),
            ('applicationId "com.c.d"', "com.c.d"),
            ("applicationId 'com.c.d'", "com.c.d"),
            ('applicationId = "com.c.d"', "com.c.d"),
            ('    namespace  =  "com.e.f"', "com.e.f"),
        ]
        for text, want in cases:
            with self.subTest(text=text):
                m = mf._GRADLE_NS_RE.search(text) or mf._GRADLE_APPID_RE.search(text)
                self.assertIsNotNone(m, text)
                self.assertEqual(m.group(1), want)

    def test_pkg_name_regex_accepts_valid(self):
        for good in ("com.x", "com.x.y", "a.b", "com.x_y.z1", "COM.X"):
            with self.subTest(pkg=good):
                self.assertTrue(mf._PKG_NAME_RE.match(good), good)

    def test_pkg_name_regex_rejects_invalid(self):
        for bad in ("com", "com.", ".com", "com..x", "1com.x", "com.-x",
                    "com x.y", ""):
            with self.subTest(pkg=bad):
                self.assertIsNone(mf._PKG_NAME_RE.match(bad), bad)


if __name__ == "__main__":
    unittest.main()
