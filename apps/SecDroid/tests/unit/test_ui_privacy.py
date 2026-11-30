# -*- coding: utf-8 -*-
"""P8-5：masvs_checks._detect_ui_privacy 拆阶段函数的回归测试。

重构前 _detect_ui_privacy 是单函数 16 分支（C901=16）：行级扫描（剪贴板/键盘缓存）、
文件级聚合（FLAG_SECURE）、files 注入模式的整文件重扫、三类 finding 组装挤在一个
函数里，两条聚合路径（目录 vs 注入）各写一遍。现在拆成：

  _collect_ui_privacy_hits(sources_dir, files, suffixes)  行级：剪贴板 + 键盘缓存
  _is_source_rel(rel)                                     是否源码后缀
  _collect_activity_and_secure_files(...)                 行级聚合（目录模式）
  _collect_activity_and_secure_by_file(files)             整文件聚合（注入模式）
  _ui_privacy_findings(...)                               三类 finding 组装
  _UI_PRIVACY_RULES                                       (kind, severity, CWE, 控制项, 建议)

TestDetectUiPrivacyMatchesLegacy 内联复刻重构前实现作为等价性锚点。
"""
import os
import tempfile
import unittest

from secdroid.detection import masvs_checks as mc

ACTIVITY = "public class A extends BaseActivity { void f() { setContentView(R.layout.x); } }"
SECURE = "getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, FLAG_SECURE);"
CLIP = "ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);"
CLIP2 = "cm.setPrimaryClip(ClipData.newPlainText(\"t\", secret));"
INPUTTYPE = '<EditText android:inputType="textAutoComplete" />'
PLAIN_INPUTTYPE = '<EditText android:inputType="text" />'


class _LegacyUiPrivacy:
    """重构前 _detect_ui_privacy 的逐字复刻（C901=16 的原形态）。"""

    def legacy_detect(self, sources_dir, files):
        okv, err = mc._resolve(sources_dir, files)
        if not okv:
            return mc.fail(err)
        clipboard, inputtype = [], []
        activity_files = set()
        secure_files = set()
        suffixes = mc.SRC_SUFFIXES + mc.XML_SUFFIXES
        for rel, _i, line, _lines, _idx in mc._iter_units(sources_dir, files, suffixes):
            if mc._CLIPBOARD_RE.search(line):
                clipboard.append(f"{rel}:{_i + 1}")
            if mc._INPUT_TYPE_RE.search(line):
                inputtype.append(f"{rel}:{_i + 1}")
            if rel.lower().endswith(mc.SRC_SUFFIXES):
                if mc._ACTIVITY_UI_RE.search(line):
                    activity_files.add(rel)
                if mc._FLAG_SECURE_RE.search(line):
                    secure_files.add(rel)

        if files and not sources_dir:
            activity_files, secure_files = set(), set()
            for f in files:
                if not isinstance(f, dict):
                    continue
                text = f.get("content", "") or ""
                path = str(f.get("path", "?"))
                if mc._ACTIVITY_UI_RE.search(text):
                    activity_files.add(path)
                if mc._FLAG_SECURE_RE.search(text):
                    secure_files.add(path)

        findings = []
        hit = mc._group("clipboard_usage", [(l, "") for l in clipboard], "medium",
                        "CWE-359", "MASVS-STORAGE-4",
                        "剪贴板写入敏感内容会跨应用可见：改用内部存储/加密，"
                        "用完即清（clearPrimaryClip）",
                        "ui_privacy")
        if hit:
            findings.append(hit)
        missing = sorted(activity_files - secure_files)
        hit = mc._group("flag_secure_missing", [(l + ":1", "") for l in missing], "low",
                        "CWE-200", "MASVS-STORAGE-5",
                        "含界面的 Activity 未设置 WindowManager.LayoutParams.FLAG_SECURE，"
                        "截图/录屏会泄露页面内容",
                        "ui_privacy")
        if hit:
            findings.append(hit)
        hit = mc._group("keyboard_cache_inputtype", [(l, "") for l in inputtype], "low",
                        "CWE-312", "MASVS-STORAGE-5",
                        "inputType 含 textAutoComplete/textAutoCorrect 会把输入缓存进词库："
                        "改用 textNoSuggestions",
                        "ui_privacy")
        if hit:
            findings.append(hit)
        return mc.ok({"findings": findings, "count": len(findings),
                      "scanned_files": mc._count_files(sources_dir, files, suffixes)})


# ---------------------------------------------------------------------------
# 目录模式样本：{rel: content}
# ---------------------------------------------------------------------------
_TREES = {
    "空": {},
    "无相关": {"a.java": "class A { int x = 1; }"},
    "仅剪贴板": {"a.java": CLIP + "\n" + CLIP2},
    "仅键盘缓存": {"layout.xml": PLAIN_INPUTTYPE + "\n" + INPUTTYPE},
    "仅UI无FLAG_SECURE": {"a.java": ACTIVITY},
    "UI+FLAG_SECURE": {"a.java": ACTIVITY + "\n" + SECURE},
    "UI在不同文件": {"ui.java": ACTIVITY, "sec.java": SECURE},
    "UI在非源码后缀": {"a.xml": ACTIVITY},          # xml 不参与 FLAG_SECURE 判定
    "两类命中": {"a.java": CLIP + "\n" + ACTIVITY, "b.xml": INPUTTYPE},
    "全部命中": {"a.java": CLIP + "\n" + ACTIVITY, "b.java": SECURE, "c.xml": INPUTTYPE},
    "多个UI文件": {"a.java": ACTIVITY, "b.java": ACTIVITY + "\n" + SECURE, "c.kt": ACTIVITY},
    "子目录": {"sub/deep/a.java": CLIP + "\n" + ACTIVITY},
    "smali": {"a.smali": CLIP},                     # smali 是 SRC_SUFFIXES 之一
    "kt继承Activity": {"a.kt": "class A : AppCompatActivity() { }"},
    "setContentView调用": {"a.java": "setContentView(R.layout.main);"},
    "大小写混合": {"A.JAVA": CLIP},
}


def _write_tree(tmp, tree):
    d = tempfile.mkdtemp(dir=tmp)
    for rel, body in tree.items():
        p = os.path.join(d, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write(body)
    return d


# ---------------------------------------------------------------------------
# files 注入模式样本：[{path, content}]
# ---------------------------------------------------------------------------
_FILE_CASES = {
    "空列表": [],
    "非dict被跳过": ["a.java", 123, None],
    "仅剪贴板": [{"path": "a.java", "content": CLIP}],
    "UI无FLAG_SECURE": [{"path": "a.java", "content": ACTIVITY}],
    "UI+FLAG_SECURE同文件": [{"path": "a.java", "content": ACTIVITY + "\n" + SECURE}],
    "UI+FLAG_SECURE跨文件": [{"path": "a.java", "content": ACTIVITY},
                          {"path": "b.java", "content": SECURE}],
    "FLAG_SECURE跨行分割": [{"path": "a.java",
                          "content": ACTIVITY + "\ngetWindow().setFlags(\nFLAG_SECURE, 0);"}],
    "content为空": [{"path": "a.java", "content": ""}],
    "无content键": [{"path": "a.java"}],
    "路径为默认问号": [{"content": ACTIVITY}],
    "重复路径": [{"path": "a.java", "content": ACTIVITY}, {"path": "a.java", "content": CLIP}],
    "全部命中": [{"path": "a.java", "content": CLIP + "\n" + ACTIVITY},
              {"path": "c.xml", "content": INPUTTYPE}],
    "混合类型": ["x.java", {"path": "a.java", "content": ACTIVITY}, 42],
}


class TestDetectUiPrivacyMatchesLegacy(_LegacyUiPrivacy, unittest.TestCase):
    """以重构前实现为基准的逐例等价性。"""

    def test_directory_mode_equivalent(self):
        with tempfile.TemporaryDirectory() as tmp:
            for label, tree in _TREES.items():
                with self.subTest(mode="dir", tree=label):
                    d = _write_tree(tmp, tree)
                    self.assertEqual(mc._detect_ui_privacy(d, None),
                                     self.legacy_detect(d, None))

    def test_files_mode_equivalent(self):
        for label, files in _FILE_CASES.items():
            with self.subTest(mode="files", files=label):
                self.assertEqual(mc._detect_ui_privacy(None, files),
                                 self.legacy_detect(None, files))

    def test_invalid_args_equivalent(self):
        for sd, fl in [(None, None), ("", None), (123, None), (None, [])]:
            with self.subTest(sources_dir=sd, files=fl):
                self.assertEqual(mc._detect_ui_privacy(sd, fl),
                                 self.legacy_detect(sd, fl))


class TestDetectUiPrivacyBehaviour(unittest.TestCase):
    """可读行为断言（不依赖 legacy 复刻）。"""

    def _kinds(self, result):
        return [f["evidence"]["kind"] for f in result["data"]["findings"]]

    def test_both_sources_required(self):
        r = mc.detect_ui_privacy()
        self.assertFalse(r["success"])
        self.assertIn("sources_dir", r["error"])
        self.assertEqual(mc.detect_ui_privacy(None, None), mc.detect_ui_privacy(None, None))

    def test_non_str_sources_dir(self):
        r = mc.detect_ui_privacy(sources_dir=123)
        self.assertFalse(r["success"])
        self.assertIn("字符串", r["error"])

    def test_no_hits(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = _write_tree(tmp, {"a.java": "class A {}"})
            r = mc.detect_ui_privacy(sources_dir=d)
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["data"]["findings"], [])
        self.assertEqual(r["data"]["count"], 0)
        self.assertEqual(r["data"]["scanned_files"], 1)

    def test_finding_order_follows_rule_table(self):
        tree = {"a.java": CLIP + "\n" + ACTIVITY, "b.java": SECURE, "c.xml": INPUTTYPE}
        with tempfile.TemporaryDirectory() as tmp:
            d = _write_tree(tmp, tree)
            r = mc.detect_ui_privacy(sources_dir=d)
        # a.java 有 UI 但没 FLAG_SECURE（SECURE 在 b.java，且 b.java 不算 UI 文件）
        self.assertEqual(self._kinds(r),
                         ["clipboard_usage", "flag_secure_missing",
                          "keyboard_cache_inputtype"])

    def test_rule_table_order(self):
        self.assertEqual([r[0] for r in mc._UI_PRIVACY_RULES],
                         ["clipboard_usage", "flag_secure_missing",
                          "keyboard_cache_inputtype"])

    def test_flag_secure_missing_reports_file_plus_line1(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = _write_tree(tmp, {"a.java": ACTIVITY})
            r = mc.detect_ui_privacy(sources_dir=d)
        hit = [f for f in r["data"]["findings"]
               if f["evidence"]["kind"] == "flag_secure_missing"][0]
        self.assertEqual(hit["evidence"]["locations"], ["a.java:1"])
        self.assertEqual(hit["severity"], "low")
        self.assertEqual(hit["masvs_control"], "MASVS-STORAGE-5")

    def test_flag_secure_present_suppresses_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = _write_tree(tmp, {"a.java": ACTIVITY + "\n" + SECURE})
            r = mc.detect_ui_privacy(sources_dir=d)
        self.assertNotIn("flag_secure_missing", self._kinds(r))

    def test_xml_does_not_participate_in_flag_secure(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = _write_tree(tmp, {"a.xml": ACTIVITY})
            r = mc.detect_ui_privacy(sources_dir=d)
        self.assertNotIn("flag_secure_missing", self._kinds(r))

    def test_files_mode_uses_whole_file_view(self):
        """注入模式下 FLAG_SECURE 需整文件视角：跨行的 setFlags 也算命中。"""
        files = [{"path": "a.java",
                  "content": ACTIVITY + "\ngetWindow().setFlags(\nFLAG_SECURE, 0);"}]
        r = mc.detect_ui_privacy(files=files)
        self.assertTrue(r["success"], r.get("error"))
        self.assertNotIn("flag_secure_missing", self._kinds(r))

    def test_files_mode_skips_non_dict(self):
        r = mc.detect_ui_privacy(files=["a.java", 123, None])
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["data"]["scanned_files"], 3)

    def test_clipboard_evidence_carries_lineno(self):
        r = mc.detect_ui_privacy(files=[{"path": "a.java",
                                       "content": "\n\n" + CLIP}])
        hit = r["data"]["findings"][0]
        self.assertEqual(hit["evidence"]["kind"], "clipboard_usage")
        self.assertEqual(hit["evidence"]["locations"], ["a.java:3"])

    def test_keyboard_cache_findings(self):
        r = mc.detect_ui_privacy(files=[{"path": "l.xml", "content": INPUTTYPE}])
        kinds = self._kinds(r)
        self.assertEqual(kinds, ["keyboard_cache_inputtype"])
        self.assertIn("textNoSuggestions", r["data"]["findings"][0]["suggest_fix"])


class TestUiPrivacyHelpers(unittest.TestCase):
    def test_is_source_rel(self):
        cases = [("a.java", True), ("a.kt", True), ("a.smali", True),
                 ("a.xml", False), ("A.JAVA", True), ("a.txt", False)]
        for rel, want in cases:
            with self.subTest(rel=rel):
                self.assertEqual(mc._is_source_rel(rel), want)

    def test_collect_hits(self):
        files = [{"path": "a.java", "content": CLIP + "\n" + INPUTTYPE}]
        clipboard, inputtype = mc._collect_ui_privacy_hits(
            None, files, mc.SRC_SUFFIXES + mc.XML_SUFFIXES)
        self.assertEqual(clipboard, ["a.java:1"])
        self.assertEqual(inputtype, ["a.java:2"])

    def test_collect_activity_secure_dir_mode(self):
        files = [{"path": "a.java", "content": ACTIVITY},
                 {"path": "b.java", "content": SECURE},
                 {"path": "c.xml", "content": ACTIVITY}]
        act, sec = mc._collect_activity_and_secure_files(
            None, files, mc.SRC_SUFFIXES + mc.XML_SUFFIXES)
        # b.java 只有 FLAG_SECURE 行、无 UI 特征 -> 不算"含界面的文件"
        # c.xml 有 UI 特征但非源码后缀 -> 不参与
        self.assertEqual(act, {"a.java"})
        self.assertEqual(sec, {"b.java"})

    def test_collect_by_file_handles_bad_entries(self):
        act, sec = mc._collect_activity_and_secure_by_file(["x", None, 5, {"path": "a.java"}])
        self.assertEqual(act, set())
        self.assertEqual(sec, set())
        act, _sec = mc._collect_activity_and_secure_by_file([{"path": "a.java",
                                                            "content": ACTIVITY}])
        self.assertEqual(act, {"a.java"})

    def test_findings_aggregation(self):
        # 全空 -> 无 finding
        self.assertEqual(mc._ui_privacy_findings([], [], []), [])
        got = mc._ui_privacy_findings(["a.java:1"], ["b.java"], ["c.xml:2"])
        self.assertEqual([f["evidence"]["kind"] for f in got],
                         ["clipboard_usage", "flag_secure_missing",
                          "keyboard_cache_inputtype"])
        # locations 排序去重
        got = mc._ui_privacy_findings(["b.java:2", "a.java:1", "a.java:1"], [], [])
        self.assertEqual(got[0]["evidence"]["locations"], ["a.java:1", "b.java:2"])

    def test_scanned_files_counts_matching_suffixes_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = _write_tree(tmp, {"a.java": "x", "b.xml": "y", "c.txt": "z"})
            r = mc.detect_ui_privacy(sources_dir=d)
        self.assertEqual(r["data"]["scanned_files"], 2)


if __name__ == "__main__":
    unittest.main()
