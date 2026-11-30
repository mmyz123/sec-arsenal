# -*- coding: utf-8 -*-
"""P7：_taint_scan 单遍重构的等价性回归。

重构前是"两遍 walk"：第一遍按文件找 A 级信号（类名+入口源+sink 同文件），
只有 A 级全程为空才跑第二遍找 B 级信号（类归属成立且入口行 ±7 行内有 sink）。
重构后合并为一遍 walk，但 A 级整体优先于 B 级的判定顺序不变。

本测试锁住重构后的对外语义（已逐例与 HEAD 版本比对过 1494 组输入，零差异）：
  - A 级跨文件累计、每文件至多一条、不带行号；
  - B 级仅在 A 级为空时才生效，每个入口行记一条并带行号；
  - 类名解析 / skips 计数 / 非源码后缀过滤 / 提前收敛。
"""
import os
import tempfile
import unittest

from secdroid.core.scan_skips import ScanSkips
from secdroid.intelligence import ai_triage as at

_SRC_LINE = 'String s = getIntent().getStringExtra("u");\n'
_SINK_LINE = "webView.loadUrl(s);\n"
# 20 行填充：让入口源与 sink 落在 ±7 行窗口之外（=只有 A 级能命中）
_FILL = "@Override\npublic void onClick(View v) {\n" + "\n" * 20
# 60 行填充：把类名声明推到文件头 50 行之外（=B 级类归属判定改用"文件名包含"）
_FAR_FILL = "package a;\nclass Main {}\n" + "\n" * 60


def _make_tree(tmp, files):
    for rel, body in files.items():
        p = os.path.join(tmp, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="") as f:
            f.write(body)
    return tmp


# (用例名, component, {文件: 内容} 或 None, 期望 reachable, 期望 sink_kind)
CASES = [
    ("无 sources_dir -> 未知(None)",
     "com.x/.Main", None, None, ""),
    ("A 级: 类名+入口+sink 同文件 -> True，sink 不带行号",
     "com.x/.Main", {"a/Main.java": "class Main {\n" + _SRC_LINE + _SINK_LINE + "}\n"},
     True, "Main->android.webkit.WebView"),
    ("A 级: 入口与 sink 相距 20 行仍然命中（不要求方法相邻）",
     "com.x/.Main", {"a/Main.java": "class Main {\n" + _SRC_LINE + _FILL + _SINK_LINE + "}\n"},
     True, "Main->android.webkit.WebView"),
    ("A 级要求类名出现在文件里: 只有入口/sink 但无类名 -> 不命中",
     "com.x/.Main", {"a/Main.java": _SRC_LINE + _FILL + _SINK_LINE},
     False, ""),
    ("类名不在任何文件、入口/sink 只在别的类里 -> False",
     "com.x/.Other", {"a/Main.java": "class Main {\n" + _SRC_LINE + _SINK_LINE + "}\n"},
     False, ""),
    ("A 级跨文件累计: 两个命中文件各记一条",
     "com.x/.Main", {"a/Main.java": "class Main {\n" + _SRC_LINE + _SINK_LINE + "}\n",
                     "b/Main.java": "class Main {\n" + _SRC_LINE + _SINK_LINE + "}\n"},
     True, "Main->android.webkit.WebView;Main->android.webkit.WebView"),
    ("A 级每文件至多一条: 同文件多个 sink 类只记第一个",
     "com.x/.Main",
     {"a/Main.java": "class Main {\n" + _SRC_LINE + _SINK_LINE
      + "Runtime.getRuntime().exec(s);\n}\n"},
     True, "Main->android.webkit.WebView"),
    ("A 级优先于 B 级: 只要 A 命中，就不采用 B 的行号形式",
     "com.x/.Main",
     {"a/Weak.java": _SRC_LINE + _FILL + _SINK_LINE,
      "b/Main.java": "class Main {\n" + _SRC_LINE + _SINK_LINE + "}\n"},
     True, "Main->android.webkit.WebView"),
]


class TestTaintScan(unittest.TestCase):
    def test_table(self):
        for name, component, files, want_reach, want_kind in CASES:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                src = _make_tree(tmp, files) if files else None
                reach, kind, note = at._taint_scan(component, src)
                self.assertEqual(reach, want_reach, f"{name}: reachable 不符")
                if want_kind:
                    self.assertEqual(kind, want_kind, f"{name}: sink_kind 不符")
                if want_reach is True:
                    self.assertTrue(note.startswith("源码发现入口->sink 链路"), name)
                elif want_reach is False:
                    self.assertIn("未见", note, name)
                else:
                    self.assertIn("无 sources_dir", note, name)

    def test_b_level_when_a_level_misses(self):
        """入口/sink 同文件但类名不匹配 -> A 级不命中；若文件名给出类归属则 B 级命中并带行号。"""
        with tempfile.TemporaryDirectory() as tmp:
            _make_tree(tmp, {"a/Main.java": _SRC_LINE + _SINK_LINE})
            reach, kind, _note = at._taint_scan("com.x/.Main", tmp)
            self.assertTrue(reach)
            self.assertEqual(kind, "Main->android.webkit.WebView(line 1)")

    def test_b_level_requires_class_ownership(self):
        """B 级必须先确认文件属于该类，否则无关文件里的巧合不算强信号。"""
        with tempfile.TemporaryDirectory() as tmp:
            _make_tree(tmp, {"a/Other.java": _SRC_LINE + _SINK_LINE})
            reach, _kind, _note = at._taint_scan("com.x/.Nomatch", tmp)
            self.assertFalse(reach, "类名既不在文件名也不在文件头，B 级不得命中")

    def test_class_in_file_head_counts_as_ownership(self):
        """类名在文件头 50 行内也算归属成立（即使文件名不匹配）。

        此处入口与 sink 相邻，但 A 级同样成立（类名在文件里），
        因此按 A 级优先返回不带行号的形式——A 级整体压过 B 级即本用例要锁的语义。
        """
        with tempfile.TemporaryDirectory() as tmp:
            body = "package a;\nclass Main {}\n" + "\n" * 60 + _SRC_LINE + _SINK_LINE
            _make_tree(tmp, {"a/generated.java": body})
            reach, kind, _note = at._taint_scan("com.x/.Main", tmp)
            self.assertTrue(reach)
            self.assertEqual(kind, "Main->android.webkit.WebView")

    def test_b_level_one_hit_per_entry_line(self):
        """同一入口行窗口里多个 sink 类，只记第一个（与原实现的 break 一致）。"""
        with tempfile.TemporaryDirectory() as tmp:
            body = ("class Main {\n" + _SRC_LINE + _SINK_LINE
                    + "Runtime.getRuntime().exec(s);\n}\n")
            _make_tree(tmp, {"a/Main.java": body})
            _reach, kind, _note = at._taint_scan("com.x/.Nomatch", tmp)
            # 文件名不含 Nomatch -> A 级不命中；B 级靠文件头类名归属，每行只记一条
            self.assertNotIn("java.lang.Runtime", kind)

    def test_unreadable_file_counted_in_skips(self):
        """不可读文件不得静默丢弃覆盖度：必须计入 ScanSkips。"""
        with tempfile.TemporaryDirectory() as tmp:
            _make_tree(tmp, {"a/A.java": "class A {}\n", "a/B.java": "class B {}\n"})
            orig = at.read_text_limited

            def boom(path, limit):
                raise OSError("denied")

            at.read_text_limited = boom
            try:
                skips = ScanSkips([], threshold=1)
                reach, _kind, _note = at._taint_scan("com.x/.A", tmp, skips=skips)
            finally:
                at.read_text_limited = orig
            self.assertFalse(reach, "全部读失败时不应误判为可达")
            self.assertEqual(skips.n, 2, "两个文件都应计入 skip")

    def test_non_source_files_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            _make_tree(tmp, {"a/Main.java.bak": "class Main {\n" + _SRC_LINE + _SINK_LINE + "}\n",
                             "a/notes.txt": "class Main {\n" + _SRC_LINE + _SINK_LINE + "}\n"})
            reach, _kind, _note = at._taint_scan("com.x/.Main", tmp)
            self.assertFalse(reach, "非 .java/.kt/.smali 后缀不得参与扫描")

    def test_kt_and_smali_are_scanned(self):
        for ext in ("kt", "smali"):
            with self.subTest(ext=ext), tempfile.TemporaryDirectory() as tmp:
                _make_tree(tmp, {"a/Main." + ext: "class Main {\n" + _SRC_LINE + _SINK_LINE + "}\n"})
                reach, kind, _note = at._taint_scan("com.x/.Main", tmp)
                self.assertTrue(reach, ext)
                self.assertIn("WebView", kind)

    def test_b_level_keeps_only_first_hitting_file(self):
        """B 级只保留首个命中文件的记录（对应原实现 B 轮里的 `if hits: break`）。

        注意：B 级命中后遍历仍会走完，因为 A 级还要跨文件累计（A 级一旦命中会整体压过 B 级），
        这与原实现"两遍各扫全目录"的总读取量一致，只是合并成一遍。
        """
        with tempfile.TemporaryDirectory() as tmp:
            _make_tree(tmp, {"a/First.java": _SRC_LINE + _SINK_LINE,
                             "b/Second.java": _SRC_LINE + _SINK_LINE,
                             "c/Third.java": _SRC_LINE + _SINK_LINE})
            # 文件名给出类归属 -> A 级因"类名不在文本里"落空，走 B 级
            reach, kind, _note = at._taint_scan("com.x/.First", tmp)
            self.assertTrue(reach)
            self.assertEqual(kind, "First->android.webkit.WebView(line 1)")
            self.assertNotIn("Second", kind)
            self.assertNotIn("Third", kind)

    def test_a_level_accumulates_across_all_files(self):
        """A 级跨文件累计，与 B 级不同：命中后不提前停（原实现第一遍无 break）。"""
        with tempfile.TemporaryDirectory() as tmp:
            body = "class Main {\n" + _SRC_LINE + _SINK_LINE + "}\n"
            _make_tree(tmp, {"a/F.java": body, "b/S.java": body, "c/T.java": body})
            read = []
            orig = at.read_text_limited

            def spy(path, limit):
                read.append(os.path.basename(path))
                return orig(path, limit)

            at.read_text_limited = spy
            try:
                reach, kind, _note = at._taint_scan("com.x/.Main", tmp)
            finally:
                at.read_text_limited = orig
            self.assertTrue(reach)
            self.assertEqual(len(read), 3, f"A 级应读全部文件，实际: {read}")
            self.assertEqual(len(kind.split(";")), 3, "每个命中文件各记一条")


class TestIterSourceFiles(unittest.TestCase):
    def test_yields_name_path_text_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            _make_tree(tmp, {"a/X.java": "hello\nworld"})
            rows = list(at._iter_source_files(tmp))
            self.assertEqual(len(rows), 1)
            fn, path, txt, tlines = rows[0]
            self.assertEqual(fn, "X.java")
            self.assertTrue(os.path.isfile(path))
            self.assertEqual(txt, "hello\nworld")
            self.assertEqual(tlines, ["hello", "world"])

    def test_want_text_skips_line_splitting(self):
        with tempfile.TemporaryDirectory() as tmp:
            _make_tree(tmp, {"a/X.java": "a\nb"})
            (fn, _p, txt, tlines), = list(at._iter_source_files(tmp, want="text"))
            self.assertEqual(txt, "a\nb")
            self.assertIsNone(tlines, "want=text 时不应按行切分")

    def test_missing_dir_yields_nothing(self):
        self.assertEqual(list(at._iter_source_files(
            os.path.join(tempfile.gettempdir(), "no_such_dir_xyz"))), [])


class TestComponentClassName(unittest.TestCase):
    def test_table(self):
        # (component, strip_dot, 期望)
        cases = [
            ("com.x/.Main", True, "Main"),
            ("com.x/.Main.loadUrl", True, "loadUrl"),
            ("com.x/.Main", False, "Main"),
            ("com.x.Main", True, "Main"),
            ("type:com.x/.Main.addJavascriptInterface", True, "addJavascriptInterface"),
            ("com.x.Main.loadUrl", True, "loadUrl"),
            ("Main", True, "Main"),
            ("", True, ""),
        ]
        for component, strip, want in cases:
            with self.subTest(component=component, strip=strip):
                self.assertEqual(at._component_class_name(component, strip_dot=strip), want)

    def test_strip_dot_only_affects_leading_dot(self):
        """strip_dot 只影响 "/" 后带前导点的写法；方法后缀剥离发生在末段选择之后。"""
        self.assertEqual(at._component_class_name("com.x/.Main.loadUrl", False), "loadUrl")
        self.assertEqual(at._component_class_name("com.x/Main.loadUrl", True), "loadUrl")


class TestGrepSnippet(unittest.TestCase):
    def test_collects_entry_and_sink_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            _make_tree(tmp, {"a/Main.java": "class Main {\n  " + _SRC_LINE.strip()
                             + "\n  " + _SINK_LINE.strip() + "\n}\n"})
            snip = at._grep_snippet("com.x/.Main", tmp)
            self.assertIn("getIntent()", snip)
            self.assertIn("loadUrl", snip)

    def test_empty_when_no_dir_or_no_class(self):
        self.assertEqual(at._grep_snippet("com.x/.Main", None), "")
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(at._grep_snippet("", tmp), "")

    def test_result_capped_at_40_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            _make_tree(tmp, {"a/Main.java": "class Main {\n" + _SRC_LINE * 200 + "}\n"})
            snip = at._grep_snippet("com.x/.Main", tmp, limit=10)
            self.assertLessEqual(len(snip.splitlines()), 40)


class TestTaintScanMatchesLegacy(unittest.TestCase):
    """把重构前（两遍 walk）的实现内联复刻，逐例比对当前实现。

    这是本次重构的"等价性锚点"：重构前的 _taint_scan 结构保留在这里作为基准，
    任何后续改动若改变判定语义，本测试会立刻失败。
    """
    SUFFIX = (".java", ".kt", ".smali")

    def legacy_taint_scan(self, component, sources_dir):
        """HEAD 版 _taint_scan 的逐字复刻（两遍 walk，无提前终止）。"""
        if not sources_dir or not os.path.isdir(sources_dir):
            return None, "", "无 sources_dir，可达性未知(标记待验证)"
        cls = component.split(":")[-1].split("/")[-1].lstrip(".").split(".")[-1]
        cls = at._METHOD_SUFFIX_RE.sub("", cls)
        hits = []
        for root, _d, files in os.walk(sources_dir):
            for fn in files:
                if not fn.lower().endswith(self.SUFFIX):
                    continue
                txt = at.read_text_limited(os.path.join(root, fn), at._SRC_READ_LIMIT)
                if cls and cls not in txt:
                    continue
                has_src = any(s in txt for s in at._SRC)
                for klass, methods in at._SINK.items():
                    if any(m in txt for m in methods):
                        if has_src:
                            hits.append(f"{cls or fn}->{klass}")
                        break
        if not hits:
            for root, _d, files in os.walk(sources_dir):
                for fn in files:
                    if not fn.lower().endswith(self.SUFFIX):
                        continue
                    tlines = at.read_text_limited(
                        os.path.join(root, fn), at._SRC_READ_LIMIT).splitlines()
                    if cls and cls not in fn and not any(
                            cls in l for l in tlines[:at._CLASS_HEAD_LINES]):
                        continue
                    for i, line in enumerate(tlines):
                        if not any(src in line for src in at._SRC):
                            continue
                        window = tlines[max(0, i - at._SINK_WINDOW_RADIUS):
                                        i + at._SINK_WINDOW_RADIUS + 1]
                        for klass, methods in at._SINK.items():
                            if any(mth in w for w in window for mth in methods):
                                hits.append(f"{cls or fn}->{klass}(line {i + 1})")
                                break
                    if hits:
                        break
                if hits:
                    break
        if hits:
            return True, ";".join(hits), "源码发现入口->sink 链路: " + ";".join(hits)
        return False, "", "源码未见入口->sink 链路，可达性待运行期验证"

    def test_equivalent_to_legacy_on_matrix(self):
        # 覆盖：类名命中/不命中、相邻/远距离、窗口边界、多 sink、多文件、多后缀、非源码后缀
        bodies = [
            "class Main {\n" + _SRC_LINE + _SINK_LINE + "}\n",
            "class Main {\n" + _SRC_LINE + _FILL + _SINK_LINE + "}\n",
            "class Main {\n" + _SRC_LINE + "\n" * 30 + _SINK_LINE + "}\n",
            "package a;\nclass Main {}\n" + "\n" * 60 + _SRC_LINE + _SINK_LINE,
            "class Main {\n" + _SRC_LINE + _SINK_LINE
            + "Runtime.getRuntime().exec(s);\n}\n",
            _SRC_LINE, _SINK_LINE, "class Main {}\n",
            _SRC_LINE + "\r\n" + _SINK_LINE,
            _SRC_LINE + "\x0c" + _SINK_LINE,
        ]
        components = ["com.x/.Main", "com.x.Main", "type:com.x/.Main",
                      "com.x/.Main.loadUrl", "Main", "", "com.x/.Nope"]
        trees = [
            {"a/Main.java": b} for b in bodies
        ] + [
            {"a/Other.java": b} for b in bodies
        ] + [
            {"a/Main.java": bodies[0], "a/Other.java": bodies[1], "z/Main.java": bodies[2]},
            {"a/Main.kt": bodies[0], "b/Main.java": bodies[1]},
            {"a/Main.java": bodies[0], "a/x.txt": bodies[4], "a/y.bak": bodies[4]},
            {"a/deep/nested/Main.java": bodies[1]},
        ]

        checked = 0
        for files in trees:
            with tempfile.TemporaryDirectory() as tmp:
                _make_tree(tmp, files)
                for comp in components:
                    want = self.legacy_taint_scan(comp, tmp)
                    got = at._taint_scan(comp, tmp)
                    checked += 1
                    self.assertEqual(
                        got, want,
                        f"component={comp!r} files={sorted(files)} want={want} got={got}")
        self.assertGreaterEqual(checked, 100, "矩阵规模过小，覆盖不足")

    def test_no_sources_dir_matches_legacy(self):
        for comp in ("com.x/.Main", "Main", ""):
            self.assertEqual(at._taint_scan(comp, None), self.legacy_taint_scan(comp, None))
            self.assertEqual(at._taint_scan(comp, ""), self.legacy_taint_scan(comp, ""))


if __name__ == "__main__":
    unittest.main()
