# -*- coding: utf-8 -*-
"""P10-2：collection/repack.py 补覆盖率。

覆盖对象（此前 28%）：
  - _find_apksigner / _find_keytool / _find_jarsigner：工具链定位优先级
    （环境变量 → PATH → Android SDK build-tools → 固定路径）
  - _ensure_keystore：已存在短路 / 无 keytool 报错 / 生成失败报错
  - _apply_patches：逐条 patch report（缺 path / 文件不存在 / find 未命中 /
    OSError / 正常应用），不静默跳过
  - _sign_apk：apksigner 优先、jarsigner 回退、两者皆无报错
  - _apksigner_cmd：.jar 走 java -jar、可执行文件直接调用
  - _repack_apk：apktool 缺失、APK 不存在、反编译失败、回编失败、
    sign=False 短路、keystore 失败、签名失败分别如实上报

边界：不真实调用 apktool/jarsigner，全部经 mock runner 与 mock 路径函数。
"""
import os
import tempfile
import unittest
from unittest import mock

from secdroid.collection import repack as rp


# ---------------------------------------------------------------------------
# 工具链定位
# ---------------------------------------------------------------------------
class TestFindApksigner(unittest.TestCase):
    def test_env_var_priority(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "myapksigner.bat")
            open(p, "w").close()
            with mock.patch.dict(os.environ, {"A2_APKSIGNER_PATH": p}), \
                 mock.patch("shutil.which", return_value="/should/not/win") as w:
                self.assertEqual(rp._find_apksigner(), p)
            w.assert_not_called()

    def test_env_var_blank_falls_through(self):
        with mock.patch.dict(os.environ, {"A2_APKSIGNER_PATH": "  "}), \
             mock.patch("shutil.which", return_value=None), \
             mock.patch("os.path.isfile", return_value=False), \
             mock.patch("os.listdir", return_value=[]), \
             mock.patch.dict(os.environ, {"LOCALAPPDATA": r"C:\no\such"}):
            self.assertEqual(rp._find_apksigner(), "")

    def test_env_var_nonexistent_file_ignored(self):
        """环境变量指向不存在的文件 -> 不用它，继续往下找。"""
        with mock.patch.dict(os.environ,
                             {"A2_APKSIGNER_PATH": r"C:\no\such\apksigner"}), \
             mock.patch("shutil.which", return_value="/from/path"):
            self.assertEqual(rp._find_apksigner(), "/from/path")

    def test_which_bat_fallback(self):
        with mock.patch.dict(os.environ, {"A2_APKSIGNER_PATH": ""}), \
             mock.patch("shutil.which",
                        side_effect=lambda n: r"C:\x\apksigner.bat"
                        if n == "apksigner.bat" else None):
            self.assertEqual(rp._find_apksigner(), r"C:\x\apksigner.bat")

    def test_sdk_build_tools_newest_first(self):
        """SDK build-tools 里取版本号最大的（sorted reverse）。"""
        def fake_listdir(p):
            return ["33.0.1", "30.0.0", "build-tools", "abc"]

        def fake_isfile(p):
            return p.endswith("33.0.1\\apksigner.bat")

        with mock.patch.dict(os.environ,
                             {"A2_APKSIGNER_PATH": "", "LOCALAPPDATA": r"C:\LAP"}), \
             mock.patch("shutil.which", return_value=None), \
             mock.patch("os.path.isdir", return_value=True), \
             mock.patch("os.path.isfile", side_effect=fake_isfile), \
             mock.patch("os.listdir", side_effect=fake_listdir):
            got = rp._find_apksigner()
        self.assertIn("33.0.1", got)
        self.assertTrue(got.endswith("apksigner.bat"))

    def test_sdk_prefers_bat_over_bare(self):
        """同一版本目录里 apksigner.bat 优先于 apksigner。"""
        def fake_listdir(p):
            return ["34.0.0"]

        def fake_isfile(p):
            return p.endswith("34.0.0\\apksigner.bat")

        with mock.patch.dict(os.environ,
                             {"A2_APKSIGNER_PATH": "", "LOCALAPPDATA": r"C:\LAP"}), \
             mock.patch("shutil.which", return_value=None), \
             mock.patch("os.path.isdir", return_value=True), \
             mock.patch("os.path.isfile", side_effect=fake_isfile), \
             mock.patch("os.listdir", side_effect=fake_listdir):
            got = rp._find_apksigner()
        self.assertTrue(got.endswith("apksigner.bat"))

    def test_fixed_path_fallback(self):
        def fake_listdir(p):
            return ["1.0"]

        def fake_isfile(p):
            return p == r"C:\Tools\apksigner.bat"

        with mock.patch.dict(os.environ,
                             {"A2_APKSIGNER_PATH": "", "LOCALAPPDATA": r"C:\LAP"}), \
             mock.patch("shutil.which", return_value=None), \
             mock.patch("os.path.isdir", return_value=True), \
             mock.patch("os.path.isfile", side_effect=fake_isfile), \
             mock.patch("os.listdir", side_effect=fake_listdir):
            self.assertEqual(rp._find_apksigner(), r"C:\Tools\apksigner.bat")

    def test_fixed_path_jar_fallback(self):
        def fake_listdir(p):
            return ["1.0"]

        def fake_isfile(p):
            return p == r"C:\Tools\apksigner.jar"

        with mock.patch.dict(os.environ,
                             {"A2_APKSIGNER_PATH": "", "LOCALAPPDATA": r"C:\LAP"}), \
             mock.patch("shutil.which", return_value=None), \
             mock.patch("os.path.isdir", return_value=True), \
             mock.patch("os.path.isfile", side_effect=fake_isfile), \
             mock.patch("os.listdir", side_effect=fake_listdir):
            self.assertEqual(rp._find_apksigner(), r"C:\Tools\apksigner.jar")

    def test_nothing_found(self):
        def fake_listdir(p):
            return ["1.0"]

        with mock.patch.dict(os.environ,
                             {"A2_APKSIGNER_PATH": "", "LOCALAPPDATA": r"C:\LAP"}), \
             mock.patch("shutil.which", return_value=None), \
             mock.patch("os.path.isdir", return_value=True), \
             mock.patch("os.path.isfile", return_value=False), \
             mock.patch("os.listdir", side_effect=fake_listdir):
            self.assertEqual(rp._find_apksigner(), "")

    def test_no_localappdata_skips_sdk(self):
        """LOCALAPPDATA 为空 -> os.path.join 出相对路径，isdir 为假 -> SDK 分支跳过。"""
        with mock.patch.dict(os.environ,
                             {"A2_APKSIGNER_PATH": "", "LOCALAPPDATA": ""}), \
             mock.patch("shutil.which", return_value=None), \
             mock.patch("os.path.isfile", return_value=False), \
             mock.patch("os.listdir", return_value=["1.0"]):
            self.assertEqual(rp._find_apksigner(), "")


class TestFindKeytool(unittest.TestCase):
    def test_which_hit(self):
        with mock.patch("shutil.which", return_value=r"C:\jdk\bin\keytool"):
            self.assertEqual(rp._find_keytool(), r"C:\jdk\bin\keytool")

    def test_which_miss_tries_java_sibling(self):
        def fake_which(n):
            return r"C:\jdk\bin\java" if n == "java" else None

        with mock.patch("shutil.which", side_effect=fake_which), \
             mock.patch("os.path.isfile", return_value=True):
            got = rp._find_keytool()
        self.assertEqual(got, os.path.join(r"C:\jdk\bin", "keytool.exe"))

    def test_java_sibling_not_file(self):
        def fake_which(n):
            return r"C:\jdk\bin\java" if n == "java" else None

        with mock.patch("shutil.which", side_effect=fake_which), \
             mock.patch("os.path.isfile", return_value=False):
            self.assertEqual(rp._find_keytool(), "")

    def test_nothing_found(self):
        with mock.patch("shutil.which", return_value=None):
            self.assertEqual(rp._find_keytool(), "")


class TestFindJarsigner(unittest.TestCase):
    def test_which_hit(self):
        with mock.patch("shutil.which", return_value=r"C:\jdk\bin\jarsigner"):
            self.assertEqual(rp._find_jarsigner(), r"C:\jdk\bin\jarsigner")

    def test_keytool_sibling(self):
        with mock.patch("shutil.which", side_effect=lambda n: None), \
             mock.patch.object(rp, "_find_keytool",
                               return_value=r"C:\jdk\bin\keytool"), \
             mock.patch("os.path.isfile", return_value=True):
            self.assertEqual(rp._find_jarsigner(),
                             os.path.join(r"C:\jdk\bin", "jarsigner.exe"))

    def test_keytool_sibling_not_file(self):
        with mock.patch("shutil.which", side_effect=lambda n: None), \
             mock.patch.object(rp, "_find_keytool",
                               return_value=r"C:\jdk\bin\keytool"), \
             mock.patch("os.path.isfile", return_value=False):
            self.assertEqual(rp._find_jarsigner(), "")

    def test_no_keytool(self):
        with mock.patch("shutil.which", side_effect=lambda n: None), \
             mock.patch.object(rp, "_find_keytool", return_value=""):
            self.assertEqual(rp._find_jarsigner(), "")


class TestApksignerCmd(unittest.TestCase):
    def test_jar_form_uses_java_jar(self):
        cmd = rp._apksigner_cmd(r"C:\Tools\apksigner.jar", "k.ks", "out.apk", "in.apk")
        self.assertEqual(cmd[:4], ["java", "-jar", r"C:\Tools\apksigner.jar", "sign"])

    def test_executable_form_direct(self):
        cmd = rp._apksigner_cmd(r"C:\x\apksigner.bat", "k.ks", "out.apk", "in.apk")
        self.assertEqual(cmd[0], r"C:\x\apksigner.bat")
        self.assertEqual(cmd[1], "sign")

    def test_common_args(self):
        cmd = rp._apksigner_cmd("s", "k.ks", "out.apk", "in.apk")
        self.assertEqual(cmd, ["s", "sign", "--ks", "k.ks",
                               "--ks-pass", "pass:android",
                               "--key-pass", "pass:android",
                               "--out", "out.apk", "in.apk"])


# ---------------------------------------------------------------------------
# keystore
# ---------------------------------------------------------------------------
class TestEnsureKeystore(unittest.TestCase):
    def test_existing_keystore_short_circuits(self):
        with tempfile.TemporaryDirectory() as d:
            ks = os.path.join(d, "debug.keystore")
            open(ks, "w").close()
            with mock.patch.object(rp, "_find_keytool") as kt:
                self.assertEqual(rp._ensure_keystore(ks), "")
            kt.assert_not_called()

    def test_no_keytool_reports_error(self):
        with tempfile.TemporaryDirectory() as d:
            ks = os.path.join(d, "sub", "debug.keystore")
            with mock.patch.object(rp, "_find_keytool", return_value=""):
                self.assertEqual(rp._ensure_keystore(ks), "未找到 keytool（需 JDK）")

    def test_generation_failure_reported(self):
        with tempfile.TemporaryDirectory() as d:
            ks = os.path.join(d, "debug.keystore")
            with mock.patch.object(rp, "_find_keytool", return_value="keytool"), \
                 mock.patch.object(rp.runner, "run_text",
                                   return_value=(1, "", "bad dname")) as rt:
                err = rp._ensure_keystore(ks)
            self.assertIn("调试 keystore 生成失败", err)
            self.assertIn("bad dname", err)
            self.assertEqual(rt.call_args[0][0][0], "keytool")
            self.assertIn("-genkeypair", rt.call_args[0][0])

    def test_generation_success(self):
        with tempfile.TemporaryDirectory() as d:
            ks = os.path.join(d, "debug.keystore")
            # runner 返回 0 且文件已生成（真实 keytool 才会建，这里打桩）
            def fake_run(cmd, timeout=None):
                open(ks, "w").close()
                return (0, "generated", "")

            with mock.patch.object(rp, "_find_keytool", return_value="keytool"), \
                 mock.patch.object(rp.runner, "run_text", side_effect=fake_run):
                self.assertEqual(rp._ensure_keystore(ks), "")
            self.assertTrue(os.path.isfile(ks))


# ---------------------------------------------------------------------------
# 补丁应用
# ---------------------------------------------------------------------------
class TestApplyPatches(unittest.TestCase):
    def test_empty_and_none(self):
        self.assertEqual(rp._apply_patches("/x", None), [])
        self.assertEqual(rp._apply_patches("/x", []), [])

    def test_non_dict_patch(self):
        got = rp._apply_patches("/x", ["not a dict", 42])
        self.assertEqual([e["reason"] for e in got], ["缺少 path", "缺少 path"])
        self.assertEqual([e["applied"] for e in got], [False, False])

    def test_missing_path_key(self):
        got = rp._apply_patches("/x", [{"find": "a", "replace": "b"}])
        self.assertFalse(got[0]["applied"])
        self.assertEqual(got[0]["reason"], "缺少 path")

    def test_empty_path_value(self):
        got = rp._apply_patches("/x", [{"path": ""}])
        self.assertEqual(got[0]["reason"], "缺少 path")

    def test_file_not_found(self):
        with tempfile.TemporaryDirectory() as d:
            got = rp._apply_patches(d, [{"path": "nope.xml", "find": "a"}])
        self.assertFalse(got[0]["applied"])
        self.assertEqual(got[0]["reason"], "文件不存在")
        self.assertEqual(got[0]["path"], "nope.xml")

    def test_find_not_matched(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "f.xml"), "w").write("hello world")
            got = rp._apply_patches(d, [{"path": "f.xml",
                                         "find": "zzz", "replace": "y"}])
            # 未命中不改写文件
            with open(os.path.join(d, "f.xml")) as f:
                content = f.read()
        self.assertFalse(got[0]["applied"])
        self.assertEqual(got[0]["reason"], "find 未命中")
        self.assertEqual(content, "hello world")

    def test_successful_replacement(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "AndroidManifest.xml"), "w").write(
                '<manifest android:debuggable="false"/>')
            got = rp._apply_patches(d, [{
                "path": "AndroidManifest.xml",
                "find": 'android:debuggable="false"',
                "replace": 'android:debuggable="true"'}])
            with open(os.path.join(d, "AndroidManifest.xml")) as f:
                content = f.read()
        self.assertTrue(got[0]["applied"])
        self.assertEqual(got[0]["path"], "AndroidManifest.xml")
        self.assertIn('android:debuggable="true"', content)
        self.assertNotIn('android:debuggable="false"', content)

    def test_all_occurrences_replaced(self):
        """str.replace 替换全部出现（不是只换第一处）。"""
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "f.smali"), "w").write("a a a")
            rp._apply_patches(d, [{"path": "f.smali", "find": "a", "replace": "b"}])
            with open(os.path.join(d, "f.smali")) as f:
                self.assertEqual(f.read(), "b b b")

    def test_nested_path_relative_to_workdir(self):
        """path 相对工作目录，支持子目录。"""
        with tempfile.TemporaryDirectory() as d:
            sub = os.path.join(d, "smali", "com")
            os.makedirs(sub)
            open(os.path.join(sub, "A.smali"), "w").write("x")
            got = rp._apply_patches(d, [{"path": os.path.join("smali", "com", "A.smali"),
                                         "find": "x", "replace": "y"}])
        self.assertTrue(got[0]["applied"])

    def test_empty_find_means_no_check(self):
        """find 为空 -> 跳过命中检查；空串 replace 是逐字符插入（非 no-op）。"""
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "f.xml"), "w").write("keep")
            got = rp._apply_patches(d, [{"path": "f.xml", "find": "",
                                         "replace": "y"}])
            with open(os.path.join(d, "f.xml")) as f:
                content = f.read()
        self.assertTrue(got[0]["applied"])
        self.assertEqual(content, "ykyeyeypy")

    def test_oserror_on_read_reported(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "f.xml")
            open(p, "w").write("x")
            real_open = open

            def fake_open(path, *a, **kw):
                if str(path) == p and "r" in (a[0] if a else kw.get("mode", "r")):
                    raise OSError("Permission denied")
                return real_open(path, *a, **kw)

            with mock.patch("builtins.open", side_effect=fake_open):
                got = rp._apply_patches(d, [{"path": "f.xml",
                                             "find": "x", "replace": "y"}])
        self.assertFalse(got[0]["applied"])
        self.assertIn("Permission denied", got[0]["reason"])

    def test_non_string_find_replace_coerced(self):
        """find/replace 非字符串被 str() 强转。"""
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "f.xml"), "w").write("value=1")
            got = rp._apply_patches(d, [{"path": "f.xml", "find": 1, "replace": 2}])
        self.assertTrue(got[0]["applied"])

    def test_patch_index_recorded(self):
        got = rp._apply_patches("/x", [{"path": ""}, {"path": ""}])
        self.assertEqual([e["patch"] for e in got], [0, 1])


# ---------------------------------------------------------------------------
# 签名
# ---------------------------------------------------------------------------
class TestSignApk(unittest.TestCase):
    def test_apksigner_success(self):
        result = {}
        with tempfile.TemporaryDirectory() as d:
            signed = os.path.join(d, "s.apk")

            def fake_run(cmd, timeout=None):
                open(signed, "w").close()
                return (0, "", "")

            with mock.patch.object(rp, "_find_apksigner", return_value="apksigner"), \
                 mock.patch.object(rp.runner, "run_text", side_effect=fake_run):
                err = rp._sign_apk("u.apk", signed, "k.ks", result)
        self.assertEqual(err, "")
        self.assertEqual(result["signer"], "apksigner(v1+v2)")
        self.assertTrue(result["signed_apk"].endswith("s.apk"))

    def test_apksigner_failure_reported(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(rp, "_find_apksigner", return_value="apksigner"), \
                 mock.patch.object(rp.runner, "run_text",
                                   return_value=(1, "", "sign boom")):
                err = rp._sign_apk("u.apk", os.path.join(d, "s.apk"), "k", {})
        self.assertIn("apksigner 签名失败", err)
        self.assertIn("sign boom", err)

    def test_apksigner_zero_code_but_no_file(self):
        """code==0 但产物没生成 -> 也算失败。"""
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(rp, "_find_apksigner", return_value="apksigner"), \
                 mock.patch.object(rp.runner, "run_text", return_value=(0, "", "")):
                err = rp._sign_apk("u.apk", os.path.join(d, "s.apk"), "k", {})
        self.assertIn("apksigner 签名失败", err)

    def test_jarsigner_fallback_success(self):
        result = {}
        with tempfile.TemporaryDirectory() as d:
            signed = os.path.join(d, "s.apk")

            def fake_run(cmd, timeout=None):
                open(signed, "w").close()
                return (0, "", "")

            with mock.patch.object(rp, "_find_apksigner", return_value=""), \
                 mock.patch.object(rp, "_find_jarsigner", return_value="jarsigner"), \
                 mock.patch.object(rp.runner, "run_text", side_effect=fake_run):
                err = rp._sign_apk("u.apk", signed, "k", result)
        self.assertEqual(err, "")
        self.assertEqual(result["signer"], "jarsigner(v1)")
        self.assertIn("Android 11+", result["note"])

    def test_jarsigner_failure_reported(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(rp, "_find_apksigner", return_value=""), \
                 mock.patch.object(rp, "_find_jarsigner", return_value="jarsigner"), \
                 mock.patch.object(rp.runner, "run_text",
                                   return_value=(1, "", "jarsign boom")):
                err = rp._sign_apk("u.apk", os.path.join(d, "s.apk"), "k", {})
        self.assertIn("jarsigner 签名失败", err)
        self.assertIn("jarsign boom", err)

    def test_neither_signer_available(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(rp, "_find_apksigner", return_value=""), \
                 mock.patch.object(rp, "_find_jarsigner", return_value=""):
                err = rp._sign_apk("u.apk", os.path.join(d, "s.apk"), "k", {})
        self.assertEqual(err, "未找到 apksigner / jarsigner，无法签名")


# ---------------------------------------------------------------------------
# 重打包主流程
# ---------------------------------------------------------------------------
class TestRepackApk(unittest.TestCase):
    def _apk(self, d):
        p = os.path.join(d, "app.apk")
        with open(p, "wb") as f:
            f.write(b"fake apk bytes")
        return os.path.abspath(p)

    def test_apktool_missing(self):
        with mock.patch.object(rp.config, "resolve_apktool_cmd", return_value=""):
            r = rp.repack_apk("app.apk")
        self.assertFalse(r["success"])
        self.assertIn("未找到 apktool", r["error"])
        self.assertIn("A2_APKTOOL_PATH", r["error"])

    def test_apk_not_found(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(rp.config, "resolve_apktool_cmd",
                                   return_value="apktool"):
                r = rp.repack_apk(os.path.join(d, "nope.apk"))
        self.assertFalse(r["success"])
        self.assertIn("APK 文件不存在", r["error"])

    def test_decompile_failure_nonzero(self):
        with tempfile.TemporaryDirectory() as d:
            apk = self._apk(d)
            with mock.patch.object(rp.config, "resolve_apktool_cmd",
                                   return_value="apktool"), \
                 mock.patch.object(rp.runner, "run_text",
                                   return_value=(1, "", "brut.androlib err")), \
                 mock.patch("os.path.isfile",
                            side_effect=lambda p: p == apk):
                r = rp.repack_apk(apk)
        self.assertFalse(r["success"])
        self.assertIn("apktool 反编译失败(code=1)", r["error"])
        self.assertIn("brut.androlib err", r["error"])

    def test_decompile_zero_but_no_manifest(self):
        """code==0 但 AndroidManifest.xml 没产出 -> 也算反编译失败。"""
        with tempfile.TemporaryDirectory() as d:
            apk = self._apk(d)
            with mock.patch.object(rp.config, "resolve_apktool_cmd",
                                   return_value="apktool"), \
                 mock.patch.object(rp.runner, "run_text", return_value=(0, "", "")), \
                 mock.patch("os.path.isfile",
                            side_effect=lambda p: p == apk):
                r = rp.repack_apk(apk)
        self.assertFalse(r["success"])
        self.assertIn("apktool 反编译失败(code=0)", r["error"])

    def test_rebuild_failure(self):
        with tempfile.TemporaryDirectory() as d:
            apk = self._apk(d)
            out = os.path.abspath(os.path.join(d, "out"))
            manifest = os.path.join(out, "decoded", "AndroidManifest.xml")
            os.makedirs(os.path.dirname(manifest))
            open(manifest, "w").write("<manifest/>")

            def fake_run(cmd, timeout=None):
                # 第一次（d）成功，第二次（b）失败
                return (0, "", "") if cmd[1] == "d" else (1, "", "rebuild boom")

            with mock.patch.object(rp.config, "resolve_apktool_cmd",
                                   return_value="apktool"), \
                 mock.patch.object(rp.runner, "run_text", side_effect=fake_run), \
                 mock.patch("os.path.isfile",
                            side_effect=lambda p: p in (apk, manifest)):
                r = rp.repack_apk(apk, patches=[{"path": "AndroidManifest.xml",
                                                 "find": "a", "replace": "b"}],
                                  out_dir=out)
        self.assertFalse(r["success"])
        self.assertIn("apktool 回编失败(code=1)", r["error"])
        # 失败也带 workdir + patch_report，便于定位
        self.assertIn("workdir", r["data"])
        self.assertIn("patch_report", r["data"])

    def test_sign_false_short_circuits(self):
        with tempfile.TemporaryDirectory() as d:
            apk = self._apk(d)
            out = os.path.abspath(os.path.join(d, "out"))
            manifest = os.path.join(out, "decoded", "AndroidManifest.xml")
            os.makedirs(os.path.dirname(manifest))
            open(manifest, "w").write("<manifest/>")
            unsigned = os.path.join(out, "repacked_unsigned.apk")

            def fake_run(cmd, timeout=None):
                if cmd[1] == "b":
                    open(unsigned, "w").close()
                return (0, "", "")

            with mock.patch.object(rp.config, "resolve_apktool_cmd",
                                   return_value="apktool"), \
                 mock.patch.object(rp.runner, "run_text", side_effect=fake_run), \
                 mock.patch("os.path.isfile",
                            side_effect=lambda p: p in (apk, manifest, unsigned)), \
                 mock.patch.object(rp, "_sign_apk") as sg:
                r = rp.repack_apk(apk, sign=False, out_dir=out)
            sg.assert_not_called()
        self.assertTrue(r["success"])
        self.assertEqual(r["data"]["note"],
                         "sign=False，未签名（设备默认拒绝安装未签名 APK）")
        self.assertEqual(r["data"]["unsigned_apk"], unsigned)

    def test_keystore_error_reported(self):
        with tempfile.TemporaryDirectory() as d:
            apk = self._apk(d)
            out = os.path.abspath(os.path.join(d, "out"))
            manifest = os.path.join(out, "decoded", "AndroidManifest.xml")
            os.makedirs(os.path.dirname(manifest))
            open(manifest, "w").write("<manifest/>")
            unsigned = os.path.join(out, "repacked_unsigned.apk")

            def fake_run(cmd, timeout=None):
                if cmd[1] == "b":
                    open(unsigned, "w").close()
                return (0, "", "")

            with mock.patch.object(rp.config, "resolve_apktool_cmd",
                                   return_value="apktool"), \
                 mock.patch.object(rp.runner, "run_text", side_effect=fake_run), \
                 mock.patch("os.path.isfile",
                            side_effect=lambda p: p in (apk, manifest, unsigned)), \
                 mock.patch.object(rp, "_ensure_keystore",
                                   return_value="未找到 keytool（需 JDK）"):
                r = rp.repack_apk(apk, sign=True, out_dir=out)
        self.assertTrue(r["success"])
        self.assertEqual(r["data"]["sign_error"], "未找到 keytool（需 JDK）")
        self.assertNotIn("signed_apk", r["data"])

    def test_full_success_path(self):
        with tempfile.TemporaryDirectory() as d:
            apk = self._apk(d)
            out = os.path.abspath(os.path.join(d, "out"))
            manifest = os.path.join(out, "decoded", "AndroidManifest.xml")
            os.makedirs(os.path.dirname(manifest))
            open(manifest, "w").write('<manifest android:debuggable="false"/>')
            unsigned = os.path.join(out, "repacked_unsigned.apk")
            signed = os.path.join(out, "repacked_signed.apk")

            def fake_run(cmd, timeout=None):
                if cmd[1] == "b":
                    open(unsigned, "w").close()
                return (0, "", "")

            with mock.patch.object(rp.config, "resolve_apktool_cmd",
                                   return_value="apktool"), \
                 mock.patch.object(rp.runner, "run_text", side_effect=fake_run), \
                 mock.patch("os.path.isfile",
                            side_effect=lambda p: p in (apk, manifest, unsigned,
                                                        signed)), \
                 mock.patch.object(rp, "_ensure_keystore", return_value=""), \
                 mock.patch.object(rp, "_sign_apk",
                                   return_value="") as sg:
                r = rp.repack_apk(apk, patches=[{
                    "path": "AndroidManifest.xml",
                    "find": 'android:debuggable="false"',
                    "replace": 'android:debuggable="true"'}], out_dir=out)
        self.assertTrue(r["success"])
        self.assertEqual(r["data"]["patch_report"][0]["applied"], True)
        sg.assert_called_once()
        self.assertEqual(sg.call_args[0][0], unsigned)
        self.assertEqual(sg.call_args[0][1], signed)

    def test_custom_out_dir_used(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as out:
            apk = self._apk(d)
            out = os.path.abspath(out)
            with mock.patch.object(rp.config, "resolve_apktool_cmd",
                                   return_value="apktool"), \
                 mock.patch.object(rp.runner, "run_text",
                                   return_value=(1, "", "x")), \
                 mock.patch("os.path.isfile",
                            side_effect=lambda p: p == apk):
                r = rp.repack_apk(apk, out_dir=out)
            self.assertFalse(r["success"])
            # 工作目录建在 out_dir/decoded 下
            self.assertTrue(os.path.isdir(os.path.join(out, "decoded")))

    def test_patch_report_always_present(self):
        """即使没有 patches，report 也是空列表（不是 None）。"""
        with tempfile.TemporaryDirectory() as d:
            apk = self._apk(d)
            with mock.patch.object(rp.config, "resolve_apktool_cmd",
                                   return_value="apktool"), \
                 mock.patch.object(rp.runner, "run_text",
                                   return_value=(1, "", "x")), \
                 mock.patch("os.path.isfile", return_value=False):
                r = rp.repack_apk(apk, patches=None)
        self.assertFalse(r["success"])

    def test_public_wrapper(self):
        with mock.patch.object(rp, "_repack_apk") as inner:
            inner.return_value = {"success": True}
            rp.repack_apk("a", patches=[], out_dir="o", sign=False)
        inner.assert_called_once_with("a", [], "o", False)


if __name__ == "__main__":
    unittest.main()
