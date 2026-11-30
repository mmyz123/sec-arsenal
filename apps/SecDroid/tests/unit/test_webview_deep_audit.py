# -*- coding: utf-8 -*-
"""P7-5：_webview_deep_audit 拆分为三类扫描函数的回归测试。

重构前是单函数 19 分支（C901=19）：一次 walk 里同时做桥名抽取、@JavascriptInterface
方法枚举、onReceivedSslError 放行检测、PoC 生成，四件事互相嵌套。现在拆成：

  _scan_bridges()        addJavascriptInterface("name", ...) 里的桥名
  _scan_js_methods()     @JavascriptInterface 标注的方法（类名懒解析）
  _scan_ssl_proceed()    onReceivedSslError 内直接 proceed()
  _write_jsbridge_poc()  (桥名 x 方法名) -> PoC HTML

魔数常量化：
  _DEEP_AUDIT_SUFFIXES / _JS_ANNOTATION_LOOKAHEAD / _JS_ANNOTATION_DECL_LINES
  _SSL_LOOKAHEAD_LINES / _SSL_SNIPPET_LIMIT / _POC_SUBDIR / _POC_FILENAME
  _SSL_FINDING          onReceivedSslError 放行 finding 的固定字段（原为内联 kwargs）

TestDeepAuditMatchesLegacy 内联复刻重构前实现作为等价性锚点，
覆盖 17 组源码布局 x (gen_poc True/False) = 34 组，并逐字节比对 PoC 文件内容。
"""
import os
import tempfile
import unittest

from secdroid.detection import webview as wv

SSL = ("public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) {\n"
       "    h.proceed();\n}\n")
JSIF = ('class Web {\n  @JavascriptInterface\n'
        '  public String getToken(String a) { return a; }\n'
        '  @JavascriptInterface\n  public void doThing() { }\n}\n')
BRIDGE = 'web.addJavascriptInterface(new JsApi(), "androidBridge");\n'
BRIDGE2 = 'w.addJavascriptInterface(obj, "second");\n'

SOURCE_TREES = {
    "空目录": {},
    "只有注释": {"a.java": "// nothing\n"},
    "仅SSLproceed": {"SSL.java": SSL},
    "仅JS注解": {"W.java": JSIF},
    "仅桥名": {"B.java": BRIDGE},
    "桥名+注解": {"B.java": BRIDGE + JSIF},
    "多桥多方法": {"B.java": BRIDGE + BRIDGE2 + JSIF},
    "SSL在前12行外": {"S.java": "onReceivedSslError\n" + "\n" * 20 + "h.proceed();\n"},
    "SSL无proceed": {"S.java": "onReceivedSslError\n  h.cancel();\n"},
    "非源码后缀": {"a.txt": BRIDGE + JSIF},
    "smali和kt": {"a.smali": BRIDGE, "b.kt": JSIF},
    "注解后无声明": {"W.java": "@JavascriptInterface\n\n\n\n"},
    "注解后第4行声明": {"W.java": "@JavascriptInterface\n// c1\n// c2\npublic void x() {}\n"},
    "桥名无引号": {"B.java": "addJavascriptInterface(obj)\n"},
    "桥名引号未闭合": {"B.java": 'addJavascriptInterface(o, "x\n'},
    "多文件": {"a.java": BRIDGE, "sub/b.kt": JSIF, "c.java": SSL},
    "类名缺失": {"a.java": "@JavascriptInterface\npublic void m(){}\n"},
}


def _build(tmp, files):
    d = tempfile.mkdtemp(dir=tmp)
    for rel, body in files.items():
        p = os.path.join(d, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="") as f:
            f.write(body)
    return d


class TestDeepAuditMatchesLegacy(unittest.TestCase):
    def legacy_audit(self, sources_dir, gen_poc):
        """HEAD 版 _webview_deep_audit 的逐字复刻。"""
        bridges, js_methods, ssl_hits = {}, [], []
        degraded = []
        skips = wv.ScanSkips(degraded, label="webview_deep_audit")
        for root, _dirs, files in os.walk(sources_dir):
            for fn in files:
                if not fn.endswith((".java", ".kt", ".smali")):
                    continue
                path = os.path.join(root, fn)
                rel = os.path.relpath(path, sources_dir)
                try:
                    with open(path, encoding="utf-8", errors="ignore") as fh:
                        text = fh.read()
                except OSError as e:
                    skips.skip(path, e)
                    continue
                idx = text.find("addJavascriptInterface")
                while idx != -1:
                    q1 = text.find(chr(34), idx)
                    if q1 != -1:
                        q2 = text.find(chr(34), q1 + 1)
                        if q2 != -1:
                            bridges.setdefault(text[q1 + 1:q2], []).append(rel)
                    idx = text.find("addJavascriptInterface", idx + 1)
                aidx = text.find("@JavascriptInterface")
                while aidx != -1:
                    seg_lines = text[aidx: aidx + 400].splitlines()
                    for ml in seg_lines[1:4]:
                        name = wv._method_name_from_decl(ml)
                        if name:
                            cls = wv._class_name_from_text(text)
                            entry = f"{cls}.{name}" if cls else name
                            if entry not in js_methods:
                                js_methods.append(entry)
                            break
                    aidx = text.find("@JavascriptInterface", aidx + 1)
                eidx = text.find("onReceivedSslError")
                if eidx != -1:
                    for ml in text[eidx:].splitlines()[:12]:
                        if "proceed()" in ml:
                            snippet = ml.strip()[:160]
                            ssl_hits.append(wv.make_finding(
                                check="webview_ssl_error_proceed", severity="high",
                                cwe="CWE-295", masvs_control="MASVS-NETWORK-2",
                                evidence=snippet,
                                suggest_fix="onReceivedSslError 默认 cancel()，"
                                            "禁止 proceed() 忽略证书错误",
                                file=rel, snippet=snippet))
                            break
        poc_path = ""
        if gen_poc and bridges and js_methods:
            import secdroid.config as _cfg
            _cfg.ensure_dirs()
            poc_dir = os.path.join(str(_cfg.DATA_DIR), "poc")
            os.makedirs(poc_dir, exist_ok=True)
            poc_path = os.path.join(poc_dir, "jsbridge_poc.html")
            script_lines = []
            for name in bridges:
                for m in js_methods:
                    short = m.split(".")[-1]
                    script_lines.append(
                        f'  try {{ {name}[{chr(34) + short + chr(34)}](); }} catch(e) {{ }}')
            html = ("<!DOCTYPE html><html><body><h1>SecDroid JSBridge PoC</h1>"
                    "<script>" + chr(10) + chr(10).join(script_lines) + chr(10)
                    + "</script></body></html>")
            with open(poc_path, "w", encoding="utf-8") as f:
                f.write(html)
        skips.flush()
        return {
            "bridges": {k: sorted(set(v)) for k, v in bridges.items()},
            "bridge_count": len(bridges),
            "js_methods": js_methods,
            "ssl_error_proceed": ssl_hits,
            "poc_html_path": poc_path,
            "degraded": degraded,
            "note": "机械枚举不含形参签名，PoC 调用可能因参数不符失败，需按实际签名调整",
        }

    def test_equivalent_to_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            for label, files in SOURCE_TREES.items():
                d = _build(tmp, files)
                for gen_poc in (False, True):
                    with self.subTest(tree=label, gen_poc=gen_poc):
                        want = self.legacy_audit(d, gen_poc)
                        got = wv._webview_deep_audit(d, gen_poc)["data"]
                        wp, gp = want.pop("poc_html_path"), got.pop("poc_html_path")
                        self.assertEqual(got, want)
                        self.assertEqual(bool(gp), bool(wp), "PoC 生成与否应一致")
                        if wp and gp:
                            with open(wp, encoding="utf-8") as a, \
                                    open(gp, encoding="utf-8") as b:
                                self.assertEqual(b.read(), a.read(), "PoC 内容应逐字节一致")


class TestDeepAuditBehaviour(unittest.TestCase):
    def _audit(self, files, gen_poc=False):
        with tempfile.TemporaryDirectory() as tmp:
            return wv._webview_deep_audit(_build(tmp, files), gen_poc)["data"]

    def test_invalid_sources_dir(self):
        r = wv.webview_deep_audit(sources_dir="", gen_poc=False)
        self.assertFalse(r["success"])
        self.assertIn("sources_dir", r["error"])
        r = wv.webview_deep_audit(sources_dir=None, gen_poc=False)
        self.assertFalse(r["success"])

    def test_bridge_and_methods(self):
        data = self._audit({"B.java": BRIDGE + JSIF})
        self.assertEqual(data["bridge_count"], 1)
        self.assertIn("androidBridge", data["bridges"])
        self.assertIn("Web.getToken", data["js_methods"])
        self.assertIn("Web.doThing", data["js_methods"])

    def test_ssl_proceed_finding_fields(self):
        data = self._audit({"S.java": SSL})
        hits = data["ssl_error_proceed"]
        self.assertEqual(len(hits), 1)
        h = hits[0]
        self.assertEqual(h["severity"], "high")
        self.assertEqual(h["cwe"], "CWE-295")
        self.assertEqual(h["masvs_control"], "MASVS-NETWORK-2")
        self.assertIn("proceed()", h["snippet"])
        self.assertIn("file", h)

    def test_ssl_proceed_outside_lookahead_ignored(self):
        data = self._audit({"S.java": "onReceivedSslError\n" + "\n" * 20 + "h.proceed();\n"})
        self.assertEqual(data["ssl_error_proceed"], [])

    def test_poc_generated_only_with_both_signals(self):
        # 只有桥名没有方法 -> 不生成
        self.assertEqual(self._audit({"B.java": BRIDGE}, gen_poc=True)["poc_html_path"], "")
        # 两者都有 -> 生成
        data = self._audit({"B.java": BRIDGE + JSIF}, gen_poc=True)
        self.assertTrue(os.path.isfile(data["poc_html_path"]))
        with open(data["poc_html_path"], encoding="utf-8") as f:
            body = f.read()
        self.assertIn("androidBridge", body)
        self.assertIn("getToken", body)

    def test_non_source_suffix_ignored(self):
        data = self._audit({"a.txt": BRIDGE + JSIF})
        self.assertEqual(data["bridge_count"], 0)
        self.assertEqual(data["js_methods"], [])

    def test_note_is_always_present(self):
        self.assertIn("note", self._audit({}))


class TestScanHelpers(unittest.TestCase):
    def test_scan_bridges_table(self):
        cases = [
            ("", []),
            ('addJavascriptInterface(o, "x");', ["x"]),
            ('addJavascriptInterface(o, "a");addJavascriptInterface(o, "b");', ["a", "b"]),
            ("addJavascriptInterface(o)", []),
            ('addJavascriptInterface(o, "unterminated', []),
        ]
        for text, want in cases:
            with self.subTest(text=text[:40]):
                bridges = {}
                wv._scan_bridges(text, "r.java", bridges)
                self.assertEqual(sorted(bridges), sorted(want))

    def test_scan_js_methods_table(self):
        cases = [
            ("", []),
            ("@JavascriptInterface\npublic void m(){}\n", ["m"]),
            ("class C {\n@JavascriptInterface\npublic void m(){}\n}", ["C.m"]),
            ("@JavascriptInterface\n@Other\npublic void m(){}\n", ["m"]),
            ("@JavascriptInterface\n\n\n\n\npublic void m(){}\n", []),  # 超出 1~3 行
            ("@JavascriptInterface\nprivate void m(){}\n", []),        # 非 public/protected
        ]
        for text, want in cases:
            with self.subTest(text=text[:40]):
                out = []
                wv._scan_js_methods(text, out)
                self.assertEqual(out, want)

    def test_scan_ssl_proceed_table(self):
        cases = [
            ("", 0),
            ("onReceivedSslError\n  h.proceed();\n", 1),
            ("onReceivedSslError\n  h.cancel();\n", 0),
            ("onReceivedSslError\n" + "\n" * 12 + "h.proceed();\n", 0),
            ("onReceivedSslError\n  // proceed() 注释也算命中（原文即如此）\n", 1),
        ]
        for text, want in cases:
            with self.subTest(text=text[:40]):
                self.assertEqual(len(wv._scan_ssl_proceed(text, "r.java")), want)


if __name__ == "__main__":
    unittest.main()
