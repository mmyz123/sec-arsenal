# -*- coding: utf-8 -*-
"""P10-1：static.py 原始抽取层补覆盖率。

覆盖对象（此前 49% 的未覆盖行大头，全部是【纯逻辑】函数）：
  - _extract_strings_xml：values*/strings.xml 全量收集 + 上限 + 坏文件跳过
  - _extract_java_literals：源码字符串字面量（含转义原样保留）+ OSError 降级
  - _extract_api_calls：八类 API 调用点扫描、未知类别、文件读失败降级
  - _recover_kotlin_names：Kotlin 元数据恢复（DebugMetadata.c 优先 / Metadata.d2 末项）
  - _extract_urls_from_text：URL 提取（去重 / 尾随标点剥离 / 白名单跳过 / 裸 scheme）
  - _collect_endpoints：URL + Retrofit 注解路径汇总
  - _scan_dex_strings：dex ASCII 串抽取 + max_strings 上限
  - _detect_packer：加固识别（文件名特征 / dex 串特征 / 坏 zip）
  - _meta_inf_libs：META-INF/*_version 抽取

这些函数都是"只出原料、不分析"的格式化层，测试按契约断言输出形状与
边界行为，不引入任何漏洞判定。
"""
import os
import tempfile
import unittest
import zipfile
from unittest import mock

from secdroid.detection import static as st


def _write(root, rel, text):
    """在临时目录里写一个 UTF-8 文件，返回绝对路径。"""
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)
    return p


# ---------------------------------------------------------------------------
# strings.xml 收集
# ---------------------------------------------------------------------------
class TestExtractStringsXml(unittest.TestCase):
    def test_empty_dir(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(st._extract_strings_xml(d), ([], False))

    def test_collects_values_and_values_en(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "resources/res/values/strings.xml",
                   '<resources><string name="app_name">SecDroid</string>'
                   '<string name="x">1</string></resources>')
            _write(d, "resources/res/values-en/strings.xml",
                   '<resources><string name="app_name">SecDroid EN</string></resources>')
            got, truncated = st._extract_strings_xml(d)
        self.assertEqual(len(got), 3)
        self.assertFalse(truncated)
        self.assertEqual(got[0], {"file": os.path.join(d, "resources", "res", "values",
                                                      "strings.xml"),
                                  "name": "app_name", "value": "SecDroid"})
        self.assertEqual(got[2]["value"], "SecDroid EN")

    def test_non_values_dir_skipped(self):
        """values* 之外的目录（layout/drawable）不进候选。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "resources/res/layout/strings.xml",
                   '<resources><string name="a">b</string></resources>')
            _write(d, "resources/res/values-v21/strings.xml",
                   '<resources><string name="a">b</string></resources>')
            got, _ = st._extract_strings_xml(d)
        self.assertEqual(len(got), 1)
        self.assertIn("values-v21", got[0]["file"])

    def test_other_filenames_skipped(self):
        """只认 strings.xml（arrays.xml / styles.xml 不取）。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "resources/res/values/arrays.xml",
                   '<resources><string-array name="a"><item>x</item></string-array></resources>')
            got, _ = st._extract_strings_xml(d)
        self.assertEqual(got, [])

    def test_broken_xml_skipped(self):
        """语法损坏的 strings.xml 跳过该文件，不影响其余文件（尽力而为）。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "resources/res/values/strings.xml",
                   '<resources><string name="a">broken')
            _write(d, "resources/res/values-en/strings.xml",
                   '<resources><string name="ok">fine</string></resources>')
            got, truncated = st._extract_strings_xml(d)
        self.assertEqual([e["name"] for e in got], ["ok"])
        self.assertFalse(truncated)

    def test_missing_name_attr_defaults_empty(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "resources/res/values/strings.xml",
                   '<resources><string>no name</string></resources>')
            got, _ = st._extract_strings_xml(d)
        self.assertEqual(got[0]["name"], "")
        self.assertEqual(got[0]["value"], "no name")

    def test_empty_text_element_defaults_empty(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "resources/res/values/strings.xml",
                   '<resources><string name="e"></string></resources>')
            got, _ = st._extract_strings_xml(d)
        self.assertEqual(got[0]["value"], "")

    def test_value_is_stripped(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "resources/res/values/strings.xml",
                   '<resources><string name="p">  spaced  </string></resources>')
            got, _ = st._extract_strings_xml(d)
        self.assertEqual(got[0]["value"], "spaced")

    def test_truncated_at_cap(self):
        """达到 MAX_STRING_LITERALS 立即返回 truncated=True（不再看后面的文件）。"""
        cap = 3
        with tempfile.TemporaryDirectory() as d:
            _write(d, "resources/res/values/strings.xml",
                   '<resources>' + "".join(
                       f'<string name="n{i}">v{i}</string>' for i in range(2)) +
                   '</resources>')
            _write(d, "resources/res/values-en/strings.xml",
                   '<resources>' + "".join(
                       f'<string name="m{i}">v{i}</string>' for i in range(5)) +
                   '</resources>')
            with mock.patch.object(st.config, "MAX_STRING_LITERALS", cap):
                got, truncated = st._extract_strings_xml(d)
        self.assertTrue(truncated)
        self.assertEqual(len(got), cap)


# ---------------------------------------------------------------------------
# Java 字符串字面量
# ---------------------------------------------------------------------------
class TestExtractJavaLiterals(unittest.TestCase):
    def test_empty_dir(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(st._extract_java_literals(d), ([], False))

    def test_collects_literals_verbatim(self):
        """原样保留（含转义序列，不解读）。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/B.java", 'String s = "he said \\"hi\\"";\n'
                                  'String p = "C:\\\\path";\n'
                                  'int n = 42;  // 无引号')
            got, truncated = st._extract_java_literals(d)
        self.assertFalse(truncated)
        self.assertEqual([e["literal"] for e in got], ['he said \\"hi\\"', 'C:\\\\path'])

    def test_non_java_files_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/B.kt", 'val s = "kotlin"')
            _write(d, "a/AndroidManifest.xml", 'package="com.x"')
            self.assertEqual(st._extract_java_literals(d), ([], False))

    def test_kt_file_not_scanned(self):
        """.kt 不在扫描范围（本函数只认 .java）。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/C.kt", 'val t = "hi"')
            self.assertEqual(st._extract_java_literals(d), ([], False))

    def test_empty_string_not_recorded(self):
        """空字面量 "" 不记录（`if lit` 过滤）。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/D.java", 'String e = "";\nString f = "x";')
            got, _ = st._extract_java_literals(d)
        self.assertEqual([e["literal"] for e in got], ["x"])

    def test_oserror_recorded_to_skips(self):
        """读失败 -> skips.skip(path, e) 记录并继续（不扩散）。

        注意 ScanSkips 默认阈值 20：单次跳过只累计计数，达到阈值才写
        degraded。这里显式 threshold=1 才能观察到 emit 路径。
        """
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/E.java", 'String s = "x";')
            degraded = []
            with mock.patch("secdroid.core.io.read_text_limited",
                                   side_effect=OSError("Permission denied")):
                got, truncated = st._extract_java_literals(
                    d, skips=st.ScanSkips(degraded, threshold=1, label="t"))
            self.assertEqual((got, truncated), ([], False))
            self.assertEqual(len(degraded), 1)
            # ScanSkips 的 examples 只记【文件名 + 异常类型】，不记异常消息
            self.assertIn("E.java", degraded[0])
            self.assertIn("OSError", degraded[0])
            self.assertIn("file_read_skipped", degraded[0])

    def test_oserror_below_threshold_not_reported(self):
        """低于阈值：只累计计数，不写 degraded（防噪声刷屏）。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/E2.java", 'String s = "x";')
            degraded = []
            with mock.patch("secdroid.core.io.read_text_limited",
                                   side_effect=OSError("nope")):
                st._extract_java_literals(d, skips=st.ScanSkips(degraded))
            self.assertEqual(degraded, [])

    def test_oserror_without_skips_object(self):
        """skips=None 时读失败静默跳过（无 skips 可用）。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/F.java", 'String s = "x";')
            with mock.patch("secdroid.core.io.read_text_limited",
                                   side_effect=OSError("nope")):
                got, truncated = st._extract_java_literals(d, skips=None)
        self.assertEqual((got, truncated), ([], False))

    def test_truncated_flag(self):
        """超过上限后：不再追加，但把 truncated 置 True（只置一次）。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/G.java", '"a"\n"b"\n"c"\n"d"\n')
            with mock.patch.object(st.config, "MAX_STRING_LITERALS", 2):
                got, truncated = st._extract_java_literals(d)
        self.assertTrue(truncated)
        self.assertEqual([e["literal"] for e in got], ["a", "b"])


# ---------------------------------------------------------------------------
# API 调用点扫描
# ---------------------------------------------------------------------------
class TestExtractApiCalls(unittest.TestCase):
    def test_nonexistent_dir(self):
        with tempfile.TemporaryDirectory() as d:
            r = st.extract_api_calls(os.path.join(d, "nope"))
        self.assertFalse(r["success"])
        self.assertIn("源码目录不存在", r["error"])

    def test_unknown_category(self):
        with tempfile.TemporaryDirectory() as d:
            r = st.extract_api_calls(d, categories=["nope"])
        self.assertFalse(r["success"])
        self.assertIn("未知类别", r["error"])

    def test_default_categories_all(self):
        """categories 缺省 = 全部八类。"""
        with tempfile.TemporaryDirectory() as d:
            r = st.extract_api_calls(d)
        self.assertTrue(r["success"])
        self.assertEqual(sorted(r["data"]["categories"]),
                         sorted(["retrofit", "okhttp", "volley", "ktor", "apollo",
                                 "koin", "urls", "auth"]))

    def test_retrofit_and_url_hits(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/Api.java",
                   'public interface Api {\n'
                   '  @GET("users/{id}")\n'
                   '  Call<User> user();\n'
                   '  @POST(value = "login")\n'
                   '  Call<Void> login();\n'
                   '  String base = "https://api.example.com/v1";\n'
                   '}\n')
            r = st.extract_api_calls(d, categories=["retrofit", "urls"])
        data = r["data"]
        self.assertEqual(data["counts"]["retrofit"], 2)
        self.assertEqual(data["counts"]["urls"], 1)
        m = data["matches"]["retrofit"]
        self.assertEqual([e["snippet"] for e in m],
                         ['@GET("users/{id}")', '@POST(value = "login")'])
        self.assertEqual(m[0]["line"], 2)
        self.assertEqual(m[0]["file"], os.path.join(d, "a", "Api.java"))
        self.assertEqual(data["matches"]["urls"][0]["snippet"],
                         'String base = "https://api.example.com/v1";')

    def test_kt_files_also_scanned(self):
        """.kt 与 .java 同等对待（与 _extract_java_literals 不同，此处两者都扫）。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/K.kt", 'HttpClient()')
            r = st.extract_api_calls(d, categories=["ktor"])
        self.assertEqual(r["data"]["counts"]["ktor"], 1)

    def test_other_extensions_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/B.xml", '<string name="bearer">x</string>')
            r = st.extract_api_calls(d)
        self.assertEqual(sum(r["data"]["counts"].values()), 0)

    def test_oserror_recorded_to_skips(self):
        with tempfile.TemporaryDirectory() as d:
            p = _write(d, "a/H.java", 'Volley.newRequestQueue(ctx);')
            real_open = open

            def fake_open(path, *a, **kw):
                if path == p:
                    raise OSError("locked")
                return real_open(path, *a, **kw)

            with mock.patch("builtins.open", side_effect=fake_open):
                r = st.extract_api_calls(d, categories=["volley"])
            # 内部 ScanSkips 用默认阈值 20，单文件失败不 emit degraded
            # （静默跳过是阈值内的正常噪声，见 core/scan_skips.py 设计）
            self.assertEqual(r["data"]["degraded"], [])
            self.assertEqual(r["data"]["counts"]["volley"], 0)

    def test_oserror_below_threshold_not_reported(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/H2.java", 'Volley.newRequestQueue(ctx);')
            r = st.extract_api_calls(d, categories=["volley"])
        self.assertEqual(r["data"]["degraded"], [])
        self.assertEqual(r["data"]["counts"]["volley"], 1)

    def test_cap_applied_per_category(self):
        """每类最多 cap 条，超出部分被切掉。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/I.java",
                   "".join(f'String u{i} = "https://h{i}.example.com";\n'
                           for i in range(5)))
            with mock.patch.object(st.config, "MAX_STRING_LITERALS", 2):
                r = st.extract_api_calls(d, categories=["urls"])
        self.assertEqual(len(r["data"]["matches"]["urls"]), 2)
        self.assertEqual(r["data"]["counts"]["urls"], 5)

    def test_counts_exceed_cap(self):
        """counts 是全量命中数，matches 受 cap 限制（两者可以不一致）。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/J.java", 'Volley.newRequestQueue(ctx);\nRequestQueue q;\n')
            r = st.extract_api_calls(d, categories=["volley"])
        self.assertEqual(r["data"]["counts"]["volley"], 2)


# ---------------------------------------------------------------------------
# Kotlin 类名恢复
# ---------------------------------------------------------------------------
class TestRecoverKotlinNames(unittest.TestCase):
    def test_missing_sources_dir(self):
        with tempfile.TemporaryDirectory() as d:
            r = st._recover_kotlin_names(os.path.join(d, "nope"), "")
        self.assertFalse(r["success"])
        self.assertIn("源码目录不存在", r["error"])

    def test_debug_metadata_c_takes_priority(self):
        """@DebugMetadata(c="real.Fqn") 直接给真名，优先于 @Metadata。

        注意：_DEBUG_META_RE 要求 '@' 与 'DebugMetadata' 之间**不能有内容**
        （`@DebugMetadata\\s*\\(`），所以全限定名
        `@kotlin.coroutines.jvm.internal.DebugMetadata` 反而不匹配。
        """
        with tempfile.TemporaryDirectory() as d:
            _write(d, "com/obf/a.java",
                   'package com.obf;\n'
                   'public final class a {\n'
                   '  @DebugMetadata(c = "com.real.Widget")\n'
                   '  private final Object f() { return null; }\n'
                   '}\n')
            r = st._recover_kotlin_names(d, "")
        m = r["data"]["mapping"]
        self.assertEqual(m.get("com.obf.a"), "com.real.Widget")
        ev = r["data"]["evidence"]
        self.assertEqual(ev[0]["source"], "DebugMetadata.c")
        self.assertEqual(ev[0]["obfuscated"], "com.obf.a")

    def test_debug_metadata_c_slashes_normalized(self):
        """c 值里的 '/' 归一为 '.'（javac 内部名形式）。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/b.java",
                   'package a;\n'
                   'public final class b {\n'
                   '  @DebugMetadata(c = "com/real/Thing")\n'
                   '  Object g() { return null; }\n'
                   '}\n')
            r = st._recover_kotlin_names(d, "")
        self.assertEqual(r["data"]["mapping"]["a.b"], "com.real.Thing")

    def test_debug_metadata_without_c_skipped(self):
        """@DebugMetadata 里没有 c= -> handled 保持 False，继续走次选逻辑。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/c.java",
                   'package a;\n'
                   'public final class c {\n'
                   '  @DebugMetadata(m = "m")\n'
                   '  Object h() { return null; }\n'
                   '}\n')
            r = st._recover_kotlin_names(d, "")
        self.assertEqual(r["data"]["mapping"], {})

    def test_metadata_d2_last_entry(self):
        """次选：@Metadata(d2=[...]) 取最后一个非空条目为候选真名。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/d.java",
                   'package a;\n'
                   'public final class d {\n'
                   '  @Metadata(d2 = {"a/d", "", "com/real/Last"}, d1 = {"x"})\n'
                   '  Object i() { return null; }\n'
                   '}\n')
            r = st._recover_kotlin_names(d, "")
        self.assertEqual(r["data"]["mapping"]["a.d"], "com.real.Last")
        self.assertEqual(r["data"]["evidence"][0]["source"], "Metadata.d2(last)")

    def test_metadata_without_d2_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/e.java",
                   'package a;\npublic final class e {\n'
                   '  @Metadata(d1 = {"only"})\nObject j() { return null; }\n}\n')
            r = st._recover_kotlin_names(d, "")
        self.assertEqual(r["data"]["mapping"], {})

    def test_d2_all_empty_ignored(self):
        """d2 条目全为空字符串 -> 无候选，跳过。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/f.java",
                   'package a;\npublic final class f {\n'
                   '  @Metadata(d2 = {"", "", ""})\nObject k() { return null; }\n}\n')
            r = st._recover_kotlin_names(d, "")
        self.assertEqual(r["data"]["mapping"], {})

    def test_kotlinx_serialization_metadata_accepted(self):
        """@kotlinx.serialization.Metadata 也走次选逻辑。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/g.java",
                   'package a;\npublic final class g {\n'
                   '  @kotlinx.serialization.Metadata(d2 = {"com/real/Ser"})\n'
                   '  Object l() { return null; }\n}\n')
            r = st._recover_kotlin_names(d, "")
        self.assertEqual(r["data"]["mapping"]["a.g"], "com.real.Ser")

    def test_no_package_decl_uses_filename(self):
        """无 package 声明 -> obf_fqn 退化为文件名去扩展名。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/h.java",
                   'public final class h {\n'
                   '  @DebugMetadata(c = "com.real.NoPkg")\nObject m() { return null; }\n}\n')
            r = st._recover_kotlin_names(d, "")
        self.assertEqual(r["data"]["mapping"]["h"], "com.real.NoPkg")

    def test_no_class_decl_uses_filename(self):
        """有 package 但无 class 声明 -> obf_simple 用文件名。

        注意：没有元数据注解时不会进 mapping（mapping 只由
        DebugMetadata.c / Metadata.d2 两条路径写入）。
        """
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/i.java",
                   'package a.i;\ninterface OnlyAnInterface { }\n')
            r = st._recover_kotlin_names(d, "")
        self.assertEqual(r["data"]["mapping"], {})

    def test_no_class_decl_with_metadata_uses_filename(self):
        """无 class 声明 + 有元数据 -> obf_fqn = package + 文件名。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/i.java",
                   'package a.i;\ninterface OnlyAnInterface {\n'
                   '  @DebugMetadata(c = "com.real.Iface")\n}\n')
            r = st._recover_kotlin_names(d, "")
        self.assertEqual(r["data"]["mapping"], {"a.i.i": "com.real.Iface"})

    def test_non_java_files_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/j.kt", '@DebugMetadata(c = "x.y")\nclass j')
            r = st._recover_kotlin_names(d, "")
        self.assertEqual(r["data"]["mapping"], {})

    def test_unreadable_file_goes_to_skips(self):
        """读失败 -> ScanSkips 累计，但默认阈值 20 内不 emit degraded。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/k.java",
                   'package a;\npublic final class k {\n'
                   '  @DebugMetadata(c = "com.real.K")\nObject n() { return null; }\n}\n')
            with mock.patch("secdroid.core.io.read_text_limited",
                                   side_effect=OSError("Permission denied")):
                r = st._recover_kotlin_names(d, "")
        self.assertEqual(r["data"]["mapping"], {})
        self.assertEqual(r["data"]["recovered_count"], 0)
        self.assertEqual(r["data"]["degraded"], [])

    def test_out_dir_writes_mapping_files(self):
        """out_dir 非空 -> 落盘 mapping.tsv / mapping.json，saved_to 回填。

        注意 saved_to 是 os.path.abspath(out_dir) 归一化后的路径，
        不能直接拿传入目录比较（Windows 上 tempfile 短路径会被展开）。
        """
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as out:
            _write(d, "a/o.java",
                   'package a;\npublic final class o {\n'
                   '  @DebugMetadata(c = "com.real.O")\nObject p() { return null; }\n}\n')
            r = st._recover_kotlin_names(d, out)
            data = r["data"]
            saved = data["saved_to"]
            self.assertIsNotNone(saved)
            tsv = saved["tsv"]
            js = saved["json"]
            self.assertTrue(os.path.isfile(tsv))
            self.assertTrue(os.path.isfile(js))
            self.assertEqual(os.path.basename(tsv), "mapping.tsv")
            self.assertEqual(os.path.basename(js), "mapping.json")
            with open(tsv, encoding="utf-8") as f:
                self.assertEqual(f.read(), "a.o\tcom.real.O\n")
            with open(js, encoding="utf-8") as f:
                import json
                self.assertEqual(json.load(f), {"a.o": "com.real.O"})

    def test_out_dir_empty_no_files(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/q.java", 'package a;\nclass q { }')
            r = st._recover_kotlin_names(d, "")
        self.assertIsNone(r["data"]["saved_to"])

    def test_mapping_cap(self):
        """超过 MAX_STRING_LITERALS 的映射按机械上限截断。"""
        with tempfile.TemporaryDirectory() as d:
            for i in range(3):
                _write(d, f"a/c{i}.java",
                       f'package a;\npublic final class c{i} {{\n'
                       f'  @DebugMetadata(c = "com.real.C{i}")\n'
                       f'  Object m() {{ return null; }}\n}}\n')
            with mock.patch.object(st.config, "MAX_STRING_LITERALS", 2):
                r = st._recover_kotlin_names(d, "")
        self.assertEqual(len(r["data"]["mapping"]), 2)
        self.assertEqual(len(r["data"]["evidence"]), 2)

    def test_debug_meta_break_after_first(self):
        """多个 @DebugMetadata 时只取第一个带 c 的（break 后 continue）。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/r.java",
                   'package a;\npublic final class r {\n'
                   '  @DebugMetadata(c = "com.real.First")\nObject a() { return null; }\n'
                   '  @DebugMetadata(c = "com.real.Second")\nObject b() { return null; }\n}\n')
            r = st._recover_kotlin_names(d, "")
        self.assertEqual(r["data"]["mapping"]["a.r"], "com.real.First")

    def test_meta_break_after_first_d2(self):
        """多个 @Metadata 时只取第一个含 d2 的（break）。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/s.java",
                   'package a;\npublic final class s {\n'
                   '  @Metadata(d2 = {"com/real/One"})\nObject a() { return null; }\n'
                   '  @Metadata(d2 = {"com/real/Two"})\nObject b() { return null; }\n}\n')
            r = st._recover_kotlin_names(d, "")
        self.assertEqual(r["data"]["mapping"]["a.s"], "com.real.One")


# ---------------------------------------------------------------------------
# URL / 端点提取
# ---------------------------------------------------------------------------
class TestExtractUrlsFromText(unittest.TestCase):
    """_extract_urls_from_text 是模块级私有函数，直接调用。"""

    def test_basic_http_and_https(self):
        self.assertEqual(st._extract_urls_from_text(
            'a "https://x.com/a" b "http://y.com/b"'),
            ["https://x.com/a", "http://y.com/b"])

    def test_no_urls(self):
        self.assertEqual(st._extract_urls_from_text("plain text"), [])

    def test_stops_at_quote(self):
        self.assertEqual(st._extract_urls_from_text(
            's = "https://a.com/x"; t = "https://b.com/y";'),
            ["https://a.com/x", "https://b.com/y"])

    def test_stops_at_whitespace_and_brackets(self):
        self.assertEqual(st._extract_urls_from_text(
            'a https://a.com/x b https://b.com/y)'),
            ["https://a.com/x", "https://b.com/y"])

    def test_trailing_punctuation_stripped(self):
        """URL 尾随 .,; 被剥掉（句末/列举常见）。"""
        self.assertEqual(st._extract_urls_from_text(
            'see https://a.com/x, and https://b.com/y.'),
            ["https://a.com/x", "https://b.com/y"])

    def test_dedup(self):
        got = st._extract_urls_from_text(
            '"https://a.com/x" "https://a.com/x" "https://a.com/x"')
        self.assertEqual(got, ["https://a.com/x"])

    def test_case_sensitive_dedup(self):
        """去重按原样字符串（大小写不同算两个）。"""
        got = st._extract_urls_from_text(
            '"https://a.com/x" "https://A.com/x"')
        self.assertEqual(len(got), 2)

    def test_skip_list_domains(self):
        for dom in ("schemas.android.com", "www.w3.org", "apache.org",
                    "github.com", "purl.org", "ns.adobe.com", "example.com",
                    "android.com"):
            with self.subTest(dom=dom):
                self.assertEqual(st._extract_urls_from_text(f'"{dom}/x"'), [])

    def test_skip_list_matches_as_substring(self):
        """白名单是子串匹配（含路径里的 example.com）。"""
        self.assertEqual(st._extract_urls_from_text(
            '"https://cdn.com/lib/example.com/x"'), [])

    def test_bare_scheme_only(self):
        """裸 "https://" 被 endswith("://") 拦掉。"""
        self.assertEqual(st._extract_urls_from_text('"https://"'), [])

    def test_scheme_with_dot_only(self):
        """"https://." 形态被 endswith("://.") 拦掉。"""
        self.assertEqual(st._extract_urls_from_text('"https://."'), [])

    def test_scheme_not_at_end(self):
        """scheme 出现在文本末尾但无后续字符 -> 空 URL 被 endswith 拦掉。"""
        self.assertEqual(st._extract_urls_from_text('x https://'), [])

    def test_both_schemes_scanned(self):
        """先扫 https:// 后扫 http:// —— 返回顺序是 https 优先。"""
        got = st._extract_urls_from_text('a http://a.com b https://b.com')
        self.assertEqual(got, ["https://b.com", "http://a.com"])


class TestCollectEndpoints(unittest.TestCase):
    def test_invalid_dir(self):
        for bad in ("", None):
            with self.subTest(sources_dir=bad):
                r = st.collect_endpoints(bad)
                self.assertFalse(r["success"])
                self.assertIn("sources_dir 不是有效目录", r["error"])

    def test_urls_deduped_case_insensitively(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/A.java", 'String u = "https://api.example.org/v1";')
            _write(d, "a/B.kt", 'val u = "https://API.EXAMPLE.ORG/v1"')
            r = st._collect_endpoints(d)
        urls = r["data"]["urls"]
        self.assertEqual(len(urls), 1)
        self.assertEqual(urls[0]["url"], "https://api.example.org/v1")
        # rel 用 os.path.relpath -> Windows 下是反斜杠分隔
        self.assertEqual(sorted(urls[0]["locations"]),
                         sorted([os.path.relpath(os.path.join(d, "a/A.java"), d),
                                 os.path.relpath(os.path.join(d, "a/B.kt"), d)]))

    def test_skip_list_domains_not_collected(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "res/values/strings.xml",
                   '<string name="ns">http://schemas.android.com/x</string>')
            r = st._collect_endpoints(d)
        self.assertEqual(r["data"]["url_count"], 0)

    def test_retrofit_paths_collected(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/Api.java",
                   'public interface Api {\n'
                   '  @GET("users/{id}")\n  Call<User> u();\n'
                   '  @POST("login")\n  Call<Void> l();\n'
                   '  @PUT("users/{id}")\n  Call<Void> p();\n'
                   '  @DELETE("users/{id}")\n  Call<Void> d();\n'
                   '  @PATCH("users/{id}")\n  Call<Void> pa();\n'
                   '}\n')
            r = st._collect_endpoints(d)
        rp = r["data"]["retrofit_paths"]
        self.assertEqual([e["method"] for e in rp],
                         ["GET", "POST", "PUT", "DELETE", "PATCH"])
        self.assertEqual(rp[0]["path"], "users/{id}")
        # rel 用 os.path.relpath -> Windows 下是反斜杠分隔
        self.assertEqual(rp[0]["file"], os.path.relpath(os.path.join(d, "a/Api.java"), d))

    def test_retrofit_full_url_not_collected_as_path(self):
        """startswith("http") 的注解参数算 URL 不算路径。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/Api.java", '@GET("https://api.example.com/v1")\nCall<Void> c();')
            r = st._collect_endpoints(d)
        self.assertEqual(r["data"]["retrofit_paths"], [])

    def test_retrofit_unterminated_quote_skipped(self):
        """@GET( 后没有成对引号 -> 该处不产出。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/Api.java", '@GET( "unterminated\nCall<Void> c();')
            r = st._collect_endpoints(d)
        self.assertEqual(r["data"]["retrofit_paths"], [])

    def test_retrofit_empty_path_not_collected(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/Api.java", '@GET("")\nCall<Void> c();')
            r = st._collect_endpoints(d)
        self.assertEqual(r["data"]["retrofit_paths"], [])

    def test_retrofit_repeated_annotations(self):
        """同一注解出现多次 -> idx 从 idx+1 继续，全部产出。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/Api.java",
                   '@GET("a")\n@GET("b")\n@GET("c")\nCall<Void> c();')
            r = st._collect_endpoints(d)
        self.assertEqual([e["path"] for e in r["data"]["retrofit_paths"]],
                         ["a", "b", "c"])

    def test_scan_extensions(self):
        """.java/.kt/.xml/.properties/.json 都扫，其余不扫。"""
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a/A.java", 'String u = "https://a.example.org/1";')
            _write(d, "a/B.kt", 'val u = "https://b.example.org/2";')
            _write(d, "a/C.xml", '<string name="s">https://c.example.org/3</string>')
            _write(d, "a/D.properties", 'url=https://d.example.org/4')
            _write(d, "a/E.json", '{"u": "https://e.example.org/5"}')
            _write(d, "a/F.txt", 'https://f.example.org/6')
            r = st._collect_endpoints(d)
        self.assertEqual(r["data"]["url_count"], 5)

    def test_example_com_in_skip_list(self):
        """example.com 在 _URL_SKIP 白名单里 —— 当测试域名会被跳过。"""
        self.assertIn("example.com", st._URL_SKIP)

    def test_unreadable_file_recorded(self):
        with tempfile.TemporaryDirectory() as d:
            p = _write(d, "a/G.java", 'String u = "https://g.example.org/7";')
            real_open = open

            def fake_open(path, *a, **kw):
                if path == p:
                    raise OSError("Permission denied")
                return real_open(path, *a, **kw)

            with mock.patch("builtins.open", side_effect=fake_open):
                r = st._collect_endpoints(d)
        # 内部 ScanSkips 用默认阈值 20，单文件失败不 emit degraded
        self.assertEqual(r["data"]["degraded"], [])
        self.assertEqual(r["data"]["url_count"], 0)


# ---------------------------------------------------------------------------
# dex 字符串扫描
# ---------------------------------------------------------------------------
class _FakeZf:
    """最小 zipfile 替身：read 返回给定字节，namelist 给条目名。"""

    def __init__(self, blobs):
        self._blobs = blobs

    def read(self, name):
        return self._blobs.get(name, b"")


class TestScanDexStrings(unittest.TestCase):
    def test_only_classes_dex(self):
        zf = _FakeZf({
            "classes.dex": b"abc\x00hello",
            "classes2.dex": b"world",
            "AndroidManifest.xml": b"binary\x01\x02",
            "res/classes.dex": b"nested",
        })
        out = st._scan_dex_strings(zf, ["classes.dex", "classes2.dex",
                                        "AndroidManifest.xml", "res/classes.dex"])
        self.assertEqual(out, {"hello", "world"})

    def test_min_length_4(self):
        """可打印 ASCII 串至少 4 字符才收（正则 {4,} 是最小匹配数）。

        注意 [\\x20-\\x7e] **含空格**，所以 b"abc abcd" 是一整条 8 字符串。
        要造"太短被丢弃"必须用不可打印字节分隔。
        """
        zf = _FakeZf({"classes.dex": b"abc\x00abcd"})
        out = st._scan_dex_strings(zf, ["classes.dex"])
        self.assertEqual(out, {"abcd"})

    def test_dedup_set(self):
        zf = _FakeZf({"classes.dex": b"same\x00same\x00same"})
        out = st._scan_dex_strings(zf, ["classes.dex"])
        self.assertEqual(out, {"same"})

    def test_max_strings_cap(self):
        zf = _FakeZf({"classes.dex": b"aaaa\x00bbbb\x00cccc\x00dddd\x00eeee"})
        out = st._scan_dex_strings(zf, ["classes.dex"], max_strings=2)
        self.assertEqual(len(out), 2)

    def test_read_error_skipped(self):
        class BadZf(_FakeZf):
            def read(self, name):
                raise zipfile.BadZipFile("crc")

        out = st._scan_dex_strings(BadZf({}), ["classes.dex"])
        self.assertEqual(out, set())


# ---------------------------------------------------------------------------
# 加固识别
# ---------------------------------------------------------------------------
def _make_apk(path, entries):
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)


class TestDetectPacker(unittest.TestCase):
    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as d:
            r = st.detect_packer(os.path.join(d, "nope.apk"))
        self.assertFalse(r["success"])
        self.assertIn("APK 文件不存在", r["error"])

    def test_bad_zip(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "bad.apk")
            with open(p, "wb") as f:
                f.write(b"not a zip")
            r = st.detect_packer(p)
        self.assertFalse(r["success"])
        self.assertIn("无法读取 APK(zip)", r["error"])

    def test_no_packer(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "clean.apk")
            _make_apk(p, {"AndroidManifest.xml": "x" * 8,
                          "classes.dex": "dex\x00\x01"})
            r = st.detect_packer(p)
        self.assertTrue(r["success"])
        self.assertEqual(r["data"]["count"], 0)
        self.assertEqual(r["data"]["detected"], [])

    def test_filename_signature(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "p.apk")
            _make_apk(p, {"lib/arm64-v8a/libjiagu.so": "x" * 8})
            r = st.detect_packer(p)
        got = {e["packer"] for e in r["data"]["detected"]}
        self.assertEqual(got, {"jiagu_360"})
        self.assertEqual(r["data"]["detected"][0]["hits"], ["libjiagu"])

    def test_dot_signature_matches_dex_strings_only(self):
        """com.stub.StubApp 这类带点签名：zip 条目名用 '/' 分隔不命中，
        只有 classes.dex 里的 ASCII 串（保留点号）才命中。"""
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "p.apk")
            _make_apk(p, {"com/stub/StubApp.class": "x" * 8})
            r = st.detect_packer(p)
            self.assertEqual([e["packer"] for e in r["data"]["detected"]], [])
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "p.apk")
            _make_apk(p, {"classes.dex": b"x\x00com.stub.StubApp\x00"})
            r = st.detect_packer(p)
            self.assertEqual([e["packer"] for e in r["data"]["detected"]],
                             ["jiagu_360"])

    def test_dex_string_signature(self):
        """classes.dex 里的 ASCII 串命中特征（如 libbaiduprotect）。"""
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "p.apk")
            _make_apk(p, {"classes.dex": b"xx\x00libbaiduprotect\x00"})
            r = st.detect_packer(p)
        self.assertEqual([e["packer"] for e in r["data"]["detected"]], ["baidu"])

    def test_no_classes_dex_no_dex_scan(self):
        """无 classes.dex -> 不扫 dex 串（haystack 只有 namelist）。"""
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "p.apk")
            _make_apk(p, {"lib/libjiagu.so": "x" * 8})
            r = st.detect_packer(p)
        self.assertEqual([e["packer"] for e in r["data"]["detected"]], ["jiagu_360"])


# ---------------------------------------------------------------------------
# META-INF 版本文件
# ---------------------------------------------------------------------------
class TestMetaInfLibs(unittest.TestCase):
    def test_no_meta_inf(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.apk")
            _make_apk(p, {"classes.dex": "x" * 8})
            self.assertEqual(st._meta_inf_libs(p), [])

    def test_reads_version_files(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.apk")
            _make_apk(p, {
                "META-INF/androidx.core_core_version": "1.2.3",
                "META-INF/com.google.guava_guava_version": "31.0.1",
                "META-INF/not_version.txt": "1.0.0",
                "META-INF/MANIFEST.MF": "x",
            })
            got = st._meta_inf_libs(p)
        self.assertEqual(got, [
            {"name": "androidx.core_core", "version": "1.2.3", "source": "meta_inf"},
            {"name": "com.google.guava_guava", "version": "31.0.1",
             "source": "meta_inf"},
        ])

    def test_non_version_content_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.apk")
            _make_apk(p, {"META-INF/lib_lib_version": "not-a-version"})
            self.assertEqual(st._meta_inf_libs(p), [])

    def test_bad_zip_returns_empty(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "bad.apk")
            with open(p, "wb") as f:
                f.write(b"nope")
            self.assertEqual(st._meta_inf_libs(p), [])


if __name__ == "__main__":
    unittest.main()
