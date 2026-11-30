# -*- coding: utf-8 -*-
"""P10-2：intelligence/explore.py 补覆盖率。

覆盖对象（此前 39%，未覆盖行大头）：
  - _cls_hit / _select_click_targets：UI 树可点击节点抽取（纯函数）
  - _ui_crawl：自动点击遍历（mock m2.get_ui_tree/click/press_back）
  - _fuzz_intent / _fuzz_deeplink：载荷生成（纯函数）
  - frida_*_bypass_script：脚本模板返回（纯函数）
  - _frida_run：脚本下发（mock m5.frida_exec_script）
  - _diff_significant：响应差异判定（纯函数）
  - _deeplink_param_injection：无 send_fn 只出候选、有 send_fn 逐发比对
  - _fuzz_crash_monitor：崩溃监控闭环（mock m7.get_logcat / m3.send_intent）
  - _gen_intent_payloads / _broadcast_leak_test：载荷生成 + 广播泄露实测

边界：fuzz_* 只生成"待执行载荷"，不直接发；测试只断言候选列表形状，
不涉及真实设备交互。
"""
import unittest
from unittest import mock

from secdroid.intelligence import explore as ex


def _ui_xml(nodes):
    """把 (class, clickable, bounds, rid, text) 列表拼成 UI hierarchy XML。"""
    parts = ['<hierarchy rotation="0">']
    for cls, clickable, bounds, rid, text in nodes:
        parts.append(
            f'<node class="{cls}" clickable="{clickable}" bounds="{bounds}" '
            f'resource-id="{rid}" text="{text}" />')
    parts.append("</hierarchy>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# UI 树可点击节点抽取
# ---------------------------------------------------------------------------
class TestSelectClickTargets(unittest.TestCase):
    def test_empty_and_none(self):
        self.assertEqual(ex._select_click_targets(""), [])
        self.assertEqual(ex._select_click_targets(None), [])

    def test_broken_xml(self):
        self.assertEqual(ex._select_click_targets("<hierarchy><node"), [])

    def test_clickable_true_selected(self):
        xml = _ui_xml([("android.view.View", "true", "[0,0][100,100]",
                        "id/a", "")])
        got = ex._select_click_targets(xml)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["bounds"], [0, 0, 100, 100])
        self.assertEqual(got[0]["rid"], "id/a")
        self.assertEqual(got[0]["cls"], "android.view.View")

    def test_class_endswith_whitelist_selected(self):
        """class 末端精确命中白名单（不要求 clickable）。"""
        for cls in ex.CLICKABLE_CLS:
            with self.subTest(cls=cls):
                xml = _ui_xml([(f"android.widget.{cls.capitalize()}", "false",
                                "[1,2][3,4]", "", "")])
                got = ex._select_click_targets(xml)
                self.assertEqual(len(got), 1)
                self.assertEqual(got[0]["cls"], f"android.widget.{cls.capitalize()}")

    def test_view_class_not_selected(self):
        """笼统的 'view' 末端不再命中（避免选中一切控件）。"""
        xml = _ui_xml([("android.view.View", "false", "[0,0][1,1]", "", "")])
        self.assertEqual(ex._select_click_targets(xml), [])

    def test_viewgroup_not_selected(self):
        xml = _ui_xml([("android.view.ViewGroup", "false", "[0,0][1,1]", "", "")])
        self.assertEqual(ex._select_click_targets(xml), [])

    def test_clickable_false_and_not_whitelisted(self):
        xml = _ui_xml([("android.widget.TextView", "false", "[0,0][1,1]", "", "")])
        self.assertEqual(ex._select_click_targets(xml), [])

    def test_missing_bounds_skipped(self):
        """无 bounds 的节点不进候选。"""
        xml = ('<hierarchy><node class="android.widget.Button" '
               'clickable="true" /></hierarchy>')
        self.assertEqual(ex._select_click_targets(xml), [])

    def test_less_than_4_numbers_skipped(self):
        """bounds 数字不足 4 个 -> 跳过。"""
        xml = _ui_xml([("android.widget.Button", "true", "[0,0][1]", "", "")])
        self.assertEqual(ex._select_click_targets(xml), [])

    def test_text_field_extracted(self):
        xml = _ui_xml([("android.widget.EditText", "true", "[0,0][9,9]",
                        "id/user", "hello")])
        got = ex._select_click_targets(xml)
        self.assertEqual(got[0]["text"], "hello")

    def test_nested_nodes_all_scanned(self):
        """root.iter() 递归全节点（不限直接子级）。"""
        xml = ('<hierarchy><node class="android.widget.FrameLayout" '
               'bounds="[0,0][9,9]">'
               '<node class="android.widget.Button" clickable="true" '
               'bounds="[1,1][2,2]" resource-id="id/b" text="" />'
               '</node></hierarchy>')
        got = ex._select_click_targets(xml)
        self.assertEqual([g["rid"] for g in got], ["id/b"])

    def test_clickable_true_case_insensitive(self):
        xml = _ui_xml([("android.widget.Button", "TRUE", "[0,0][1,1]", "", "")])
        self.assertEqual(len(ex._select_click_targets(xml)), 1)

    def test_negative_bounds(self):
        """bounds 数字可为负（正则 \\d+ 不吃负号，取的是绝对值片段）。"""
        xml = _ui_xml([("android.widget.Button", "true",
                        "[-1,-2][3,4]", "", "")])
        got = ex._select_click_targets(xml)
        self.assertEqual(got[0]["bounds"], [1, 2, 3, 4])

    def test_cls_hit_none_safe(self):
        self.assertFalse(ex._cls_hit(None))
        self.assertFalse(ex._cls_hit(""))
        self.assertTrue(ex._cls_hit("Button"))
        self.assertTrue(ex._cls_hit("BUTTON"))
        self.assertFalse(ex._cls_hit("Buttonbar"))

    def test_cls_hit_exact_endswith(self):
        """是 endswith 匹配，不是精确相等（含前缀包名）。"""
        self.assertTrue(ex._cls_hit("com.x.MyImageButton"))
        self.assertFalse(ex._cls_hit("ImageButtonish"))


# ---------------------------------------------------------------------------
# UI 自动遍历
# ---------------------------------------------------------------------------
class TestUiCrawl(unittest.TestCase):
    def test_get_tree_failure_returns_error(self):
        with mock.patch("secdroid.device.ui.get_ui_tree") as gt:
            gt.return_value = {"success": False, "error": "no device"}
            r = ex._ui_crawl("com.x", max_steps=3)
        self.assertTrue(r["success"])
        self.assertEqual(r["data"]["findings"], [])
        self.assertEqual(r["data"]["error"], "no device")
        self.assertEqual(r["data"]["visited"], [])

    def test_no_targets_breaks_immediately(self):
        with mock.patch("secdroid.device.ui.get_ui_tree") as gt, \
             mock.patch("secdroid.device.ui.click") as clk, \
             mock.patch("time.sleep"):
            gt.return_value = {"success": True,
                               "data": {"xml": "<hierarchy></hierarchy>"}}
            r = ex._ui_crawl("com.x", max_steps=3)
        self.assertEqual(r["data"]["steps"], 0)
        self.assertEqual(r["data"]["visited"], [])
        clk.assert_not_called()

    def test_clicks_first_target_and_presses_back(self):
        xml = _ui_xml([("android.widget.Button", "true", "[1,1][2,2]",
                        "id/a", ""),
                       ("android.widget.Button", "true", "[3,3][4,4]",
                        "id/b", "")])
        with mock.patch("secdroid.device.ui.get_ui_tree") as gt, \
             mock.patch("secdroid.device.ui.click") as clk, \
             mock.patch("secdroid.device.ui.press_back") as pb, \
             mock.patch("time.sleep"):
            gt.return_value = {"success": True, "data": {"xml": xml}}
            clk.return_value = {"success": True}
            r = ex._ui_crawl("com.x", max_steps=3)
        # 每次循环都点第一个未访问目标，共 2 个 -> 2 步
        self.assertEqual(r["data"]["steps"], 2)
        self.assertEqual(len(clk.call_args_list), 2)
        self.assertEqual(pb.call_count, 2)
        self.assertEqual(r["data"]["visited"][0]["rid"], "id/a")
        self.assertTrue(r["data"]["visited"][0]["clicked"])
        self.assertEqual(r["data"]["findings"][0]["type"], "ui_crawl")

    def test_click_failure_recorded(self):
        xml = _ui_xml([("android.widget.Button", "true", "[1,1][2,2]",
                        "id/a", "")])
        with mock.patch("secdroid.device.ui.get_ui_tree") as gt, \
             mock.patch("secdroid.device.ui.click") as clk, \
             mock.patch("secdroid.device.ui.press_back"), \
             mock.patch("time.sleep"):
            gt.return_value = {"success": True, "data": {"xml": xml}}
            clk.return_value = {"success": False, "error": "x"}
            r = ex._ui_crawl("com.x", max_steps=1)
        self.assertFalse(r["data"]["visited"][0]["clicked"])
        self.assertEqual(r["data"]["steps"], 1)

    def test_click_filter_applied(self):
        xml = _ui_xml([("android.widget.Button", "true", "[1,1][2,2]",
                        "id/a", ""),
                       ("android.widget.Button", "true", "[3,3][4,4]",
                        "id/b", "")])
        with mock.patch("secdroid.device.ui.get_ui_tree") as gt, \
             mock.patch("secdroid.device.ui.click") as clk, \
             mock.patch("secdroid.device.ui.press_back"), \
             mock.patch("time.sleep"):
            gt.return_value = {"success": True, "data": {"xml": xml}}
            clk.return_value = {"success": True}
            r = ex._ui_crawl("com.x", max_steps=5,
                             click_filter=lambda t: t["rid"] == "id/b")
        self.assertEqual(r["data"]["steps"], 1)
        self.assertEqual(r["data"]["visited"][0]["rid"], "id/b")

    def test_dedup_same_bounds(self):
        """同一 bounds 不重复点（死循环防护）。"""
        xml = _ui_xml([("android.widget.Button", "true", "[1,1][2,2]",
                        "id/a", "")])
        with mock.patch("secdroid.device.ui.get_ui_tree") as gt, \
             mock.patch("secdroid.device.ui.click") as clk, \
             mock.patch("secdroid.device.ui.press_back"), \
             mock.patch("time.sleep"):
            gt.return_value = {"success": True, "data": {"xml": xml}}
            clk.return_value = {"success": True}
            r = ex._ui_crawl("com.x", max_steps=5)
        self.assertEqual(r["data"]["steps"], 1)
        self.assertEqual(clk.call_count, 1)

    def test_press_back_failure_recorded_in_warnings(self):
        xml = _ui_xml([("android.widget.Button", "true", "[1,1][2,2]",
                        "id/a", "")])
        with mock.patch("secdroid.device.ui.get_ui_tree") as gt, \
             mock.patch("secdroid.device.ui.click") as clk, \
             mock.patch("secdroid.device.ui.press_back") as pb, \
             mock.patch("time.sleep"):
            gt.return_value = {"success": True, "data": {"xml": xml}}
            clk.return_value = {"success": True}
            pb.side_effect = RuntimeError("back boom")
            r = ex._ui_crawl("com.x", max_steps=1)
        self.assertEqual(len(r["data"]["warnings"]), 1)
        self.assertIn("press_back 失败", r["data"]["warnings"][0])
        self.assertIn("RuntimeError", r["data"]["warnings"][0])

    def test_settle_sleep_called_when_positive(self):
        xml = _ui_xml([("android.widget.Button", "true", "[1,1][2,2]",
                        "id/a", "")])
        with mock.patch("secdroid.device.ui.get_ui_tree") as gt, \
             mock.patch("secdroid.device.ui.click") as clk, \
             mock.patch("secdroid.device.ui.press_back"), \
             mock.patch("time.sleep") as sl:
            gt.return_value = {"success": True, "data": {"xml": xml}}
            clk.return_value = {"success": True}
            ex._ui_crawl("com.x", max_steps=1, settle_seconds=0.5)
        self.assertIn(mock.call(0.5), sl.call_args_list)

    def test_settle_zero_no_sleep(self):
        xml = _ui_xml([("android.widget.Button", "true", "[1,1][2,2]",
                        "id/a", "")])
        with mock.patch("secdroid.device.ui.get_ui_tree") as gt, \
             mock.patch("secdroid.device.ui.click") as clk, \
             mock.patch("secdroid.device.ui.press_back"), \
             mock.patch("time.sleep") as sl:
            gt.return_value = {"success": True, "data": {"xml": xml}}
            clk.return_value = {"success": True}
            ex._ui_crawl("com.x", max_steps=1, settle_seconds=0)
        sl.assert_not_called()

    def test_public_wrapper(self):
        with mock.patch.object(ex, "_ui_crawl") as inner:
            inner.return_value = {"success": True, "data": {}}
            r = ex.ui_crawl("com.x", max_steps=2, settle_seconds=0)
        inner.assert_called_once_with("com.x", 2, None, 0, None)
        self.assertTrue(r["success"])


# ---------------------------------------------------------------------------
# 载荷生成（纯函数）
# ---------------------------------------------------------------------------
class TestFuzzIntent(unittest.TestCase):
    def test_default_templates_and_actions(self):
        r = ex._fuzz_intent("com.x/.Act")
        d = r["data"]
        # 1 个 action * (4 个单模板 + 1 个组合 + 1 个 FLAG 变体) = 6
        self.assertEqual(d["count"], 6)
        self.assertEqual(len(d["intents"]), 6)
        for cfg in d["intents"]:
            self.assertEqual(cfg["action"], "android.intent.action.VIEW")
            self.assertEqual(cfg["component"], "com.x/.Act")

    def test_custom_templates_and_actions(self):
        r = ex._fuzz_intent("com.x/.A",
                            extra_templates=[["--es", "k", "v"]],
                            actions=["A.ONE", "A.TWO"])
        d = r["data"]
        # 2 actions * (1 单 + 1 组合 + 1 FLAG) = 6
        self.assertEqual(d["count"], 6)
        self.assertEqual({c["action"] for c in d["intents"]}, {"A.ONE", "A.TWO"})

    def test_combined_extras_contains_all(self):
        r = ex._fuzz_intent("com.x/.A",
                            extra_templates=[["--es", "a", "1"],
                                             ["--ei", "b", "2"]])
        combined = [c for c in r["data"]["intents"]
                    if c["extras"] == ["--es", "a", "1", "--ei", "b", "2"]]
        self.assertEqual(len(combined), 1)

    def test_flag_variant_uses_first_template(self):
        r = ex._fuzz_intent("com.x/.A",
                            extra_templates=[["--es", "a", "1"], ["--ei", "b", "2"]])
        flagged = [c for c in r["data"]["intents"] if "flags" in c]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0]["extras"], ["--es", "a", "1"])
        self.assertEqual(flagged[0]["flags"],
                         ["FLAG_GRANT_READ_URI_PERMISSION",
                          "FLAG_DEBUG_LOG_RESOLUTION"])

    def test_extra_templates_not_mutated(self):
        """输入模板不被就地修改（list(tmpl) 拷贝）。"""
        tmpl = [["--es", "a", "1"]]
        ex._fuzz_intent("com.x/.A", extra_templates=tmpl)
        self.assertEqual(tmpl, [["--es", "a", "1"]])

    def test_public_wrapper(self):
        with mock.patch.object(ex, "_fuzz_intent") as inner:
            inner.return_value = {"success": True}
            ex.fuzz_intent("c", extra_templates=[], actions=[])
        inner.assert_called_once_with("c", [], [])

    def test_gen_intent_payloads(self):
        got = ex._gen_intent_payloads("com.x/.A")
        self.assertEqual(len(got), 6)
        for kind, cfg in got:
            self.assertEqual(kind, "intent")
            self.assertIn("action", cfg)


class TestFuzzDeeplink(unittest.TestCase):
    def test_default_templates(self):
        r = ex._fuzz_deeplink("myapp://host/path")
        d = r["data"]
        # 5 个默认模板 + 2 个 scheme 混淆 = 7
        self.assertEqual(d["count"], 7)
        self.assertIn("myapp://host/path?token=admin", d["deeplinks"])
        self.assertIn("myapp://host/path/../secret", d["deeplinks"])
        self.assertIn("myapp://host/path#", d["deeplinks"])
        self.assertIn("myapp://host/path//evil.com", d["deeplinks"])

    def test_trailing_slash_stripped(self):
        r = ex._fuzz_deeplink("myapp://host/path/")
        self.assertEqual(r["data"]["deeplinks"][0], "myapp://host/path")

    def test_scheme_confusion_variants(self):
        r = ex._fuzz_deeplink("myapp://host")
        self.assertIn("myapp:/host", r["data"]["deeplinks"])
        self.assertIn("myapp:////host", r["data"]["deeplinks"])

    def test_custom_templates(self):
        r = ex._fuzz_deeplink("myapp://h", param_templates=["?a=1"])
        self.assertEqual(r["data"]["count"], 3)   # 1 + 2 scheme 变体

    def test_public_wrapper(self):
        with mock.patch.object(ex, "_fuzz_deeplink") as inner:
            inner.return_value = {"success": True}
            ex.fuzz_deeplink("d", param_templates=[])
        inner.assert_called_once_with("d", [])


# ---------------------------------------------------------------------------
# Frida 脚本模板
# ---------------------------------------------------------------------------
class TestFridaScripts(unittest.TestCase):
    def test_ssl_script_shape(self):
        r = ex.frida_ssl_pinning_bypass_script()
        self.assertTrue(r["success"])
        s = r["data"]["script"]
        self.assertIn("Java.perform", s)
        self.assertIn("X509TrustManager", s)

    def test_root_script_shape(self):
        r = ex.frida_root_bypass_script()
        self.assertTrue(r["success"])
        s = r["data"]["script"]
        self.assertIn("Java.perform", s)

    def test_frida_scripts_are_valid_javascript(self):
        """绕过脚本必须能通过 JS 引擎语法编译。

        实战发现的真实缺陷：root bypass 脚本用正则字面量
        `/su$|/s?bin/su|magisk|busybox/`，其中未转义的 `/` 提前关闭了正则，
        后半段被当成除法表达式 -> frida 加载即 SyntaxError
        (Unexpected token '.')。纯 Python 单测抓不到，这里用 node --check
        做语法校验（环境无 node 时跳过，不阻断 CI）。
        """
        import os
        import shutil
        import subprocess
        import tempfile

        node = shutil.which("node")
        if not node:
            self.skipTest("node 未安装，跳过 JS 语法校验")

        scripts = [
            ex.frida_root_bypass_script()["data"]["script"],
            ex.frida_ssl_pinning_bypass_script()["data"]["script"],
        ]
        for src in scripts:
            tf = tempfile.NamedTemporaryFile("w", suffix=".js", delete=False,
                                            encoding="utf-8")
            tf.write(src)
            tf.close()
            try:
                p = subprocess.run([node, "--check", tf.name],
                                   capture_output=True, text=True, timeout=30)
                self.assertEqual(
                    p.returncode, 0,
                    f"Frida 脚本语法错误:\n{p.stderr[-400:]}{src[:300]}")
            finally:
                os.unlink(tf.name)

    def test_frida_run_ssl(self):
        with mock.patch("secdroid.collection.frida.frida_exec_script") as fe:
            fe.return_value = {"success": True, "data": {}}
            r = ex._frida_run("com.x", "ssl", True, None)
        self.assertTrue(r["success"])
        args = fe.call_args[0]
        self.assertEqual(args[0], "com.x")
        self.assertIn("X509TrustManager", args[1])
        self.assertEqual(fe.call_args[1]["spawn"], True)

    def test_frida_run_root(self):
        with mock.patch("secdroid.collection.frida.frida_exec_script") as fe:
            fe.return_value = {"success": True, "data": {}}
            ex._frida_run("com.x", "root", False, 3.0, serial="dev1")
        self.assertEqual(fe.call_args[1]["wait_seconds"], 3.0)
        self.assertEqual(fe.call_args[1]["serial"], "dev1")

    def test_frida_run_unknown_kind_falls_to_root(self):
        """kind 非 "ssl" 一律按 root 处理（else 分支）。"""
        with mock.patch("secdroid.collection.frida.frida_exec_script") as fe:
            fe.return_value = {"success": True, "data": {}}
            ex._frida_run("com.x", "whatever", True, None)
        self.assertNotIn("X509TrustManager", fe.call_args[0][1])

    def test_frida_run_script_failure_propagates(self):
        with mock.patch.object(ex, "frida_ssl_pinning_bypass_script",
                               return_value={"success": False, "error": "tpl"}):
            r = ex._frida_run("com.x", "ssl", True, None)
        self.assertFalse(r["success"])
        self.assertEqual(r["error"], "tpl")

    def test_public_wrappers(self):
        with mock.patch.object(ex, "_frida_run") as inner:
            inner.return_value = {"success": True}
            ex.frida_ssl_pinning_bypass("com.x", spawn=False, wait_seconds=1.0,
                                        serial="d")
            inner.assert_called_once_with("com.x", "ssl", False, 1.0, "d")
        with mock.patch.object(ex, "_frida_run") as inner:
            inner.return_value = {"success": True}
            ex.frida_root_bypass("com.x")
            inner.assert_called_once_with("com.x", "root", True, None, None)


# ---------------------------------------------------------------------------
# 响应差异判定
# ---------------------------------------------------------------------------
class TestDiffSignificant(unittest.TestCase):
    def test_missing_base_or_resp(self):
        d = ex._diff_significant(None, "x")
        self.assertFalse(d["significant"])
        self.assertEqual(d["reason"], "缺失基线或响应")
        d = ex._diff_significant("x", None)
        self.assertFalse(d["significant"])

    def test_identical(self):
        d = ex._diff_significant("same", "same")
        self.assertFalse(d["significant"])
        self.assertEqual(d["reason"], "响应一致")

    def test_length_change_over_50pct(self):
        d = ex._diff_significant("short", "x" * 200)
        self.assertTrue(d["significant"])
        self.assertEqual(d["reason"], "响应长度显著变化")

    def test_length_change_under_50pct(self):
        d = ex._diff_significant("x" * 100, "x" * 130)
        self.assertFalse(d["significant"])
        self.assertEqual(d["reason"], "响应有差异但非显著")

    def test_sensitive_keyword_appears(self):
        """长度差必须 ≤50%，否则先触发长度分支（长度优先于关键字）。"""
        for kw in ("error", "exception", "stacktrace", "sql", "secret", "root"):
            with self.subTest(kw=kw):
                b = "x" * 40
                r = ("y" * 20) + kw + ("z" * 20)   # 45 vs 40 -> 12.5%
                d = ex._diff_significant(b, r)
                self.assertTrue(d["significant"])
                self.assertIn(kw, d["reason"])

    def test_length_branch_takes_priority_over_keyword(self):
        """长度差 >50% 时 reason 是长度，即使同时出现新关键字。"""
        d = ex._diff_significant("benign ok", "now has error here")
        self.assertTrue(d["significant"])
        self.assertEqual(d["reason"], "响应长度显著变化")

    def test_keyword_already_in_base(self):
        """基线里已有关键字 -> 不算新增敏感词（需长度差也不超 50%）。"""
        d = ex._diff_significant("error page", "error page 12")
        self.assertFalse(d["significant"])

    def test_length_change_over_50pct_reported(self):
        d = ex._diff_significant("error page", "error page again")
        self.assertTrue(d["significant"])
        self.assertEqual(d["reason"], "响应长度显著变化")

    def test_keyword_case_insensitive(self):
        d = ex._diff_significant("ok", "SECRET found")
        self.assertTrue(d["significant"])

    def test_non_string_serialized_as_json(self):
        d = ex._diff_significant({"a": 1}, {"a": 2})
        self.assertFalse(d["significant"])
        d = ex._diff_significant({"a": 1}, {"a": 1, "b": "secret"})
        self.assertTrue(d["significant"])

    def test_empty_base_length_branch_skipped(self):
        """lb==0 时 `if lb` 为假，长度分支被跳过 -> 不显著。"""
        d = ex._diff_significant("", "x")
        self.assertFalse(d["significant"])
        self.assertEqual(d["reason"], "响应有差异但非显著")


# ---------------------------------------------------------------------------
# Deep link 参数注入
# ---------------------------------------------------------------------------
class TestDeeplinkParamInjection(unittest.TestCase):
    def test_no_send_fn_returns_candidates_only(self):
        r = ex._deeplink_param_injection("myapp://h/")
        d = r["data"]
        self.assertEqual(d["tested"], 0)
        self.assertEqual(d["flagged"], [])
        self.assertEqual(len(d["candidates"]), 5)
        self.assertIn("myapp://h?token=admin'--", d["candidates"])
        self.assertIn("myapp://h?id=1 OR 1=1", d["candidates"])
        self.assertIn("myapp://h/../secret", d["candidates"])
        self.assertIn("myapp://h?debug=true", d["candidates"])
        self.assertIn("myapp://h?redirect=http://evil.com", d["candidates"])
        self.assertIn("未执行不伪造", d["note"])

    def test_non_callable_send_fn_treated_as_absent(self):
        r = ex._deeplink_param_injection("myapp://h", send_fn="not callable")
        self.assertEqual(r["data"]["tested"], 0)

    def test_trailing_slash_stripped(self):
        r = ex._deeplink_param_injection("myapp://h/")
        self.assertTrue(all(c.startswith("myapp://h?") or c.startswith("myapp://h/")
                            for c in r["data"]["candidates"]))

    def test_send_fn_called_for_each_candidate(self):
        calls = []

        def send(url):
            calls.append(url)
            return "benign"

        r = ex._deeplink_param_injection("myapp://h", send_fn=send)
        self.assertEqual(r["data"]["tested"], 5)
        # 基线 1 次 + 5 个候选
        self.assertEqual(len(calls), 6)
        self.assertEqual(calls[0], "myapp://h")

    def test_significant_diff_flagged(self):
        def send(url):
            return "SQLException: near secret" if "token" in url else "ok"

        r = ex._deeplink_param_injection("myapp://h", send_fn=send)
        self.assertIn("myapp://h?token=admin'--", r["data"]["flagged"])
        d = r["data"]["details"]["myapp://h?token=admin'--"]
        self.assertTrue(d["significant"])

    def test_no_diff_not_flagged(self):
        r = ex._deeplink_param_injection("myapp://h",
                                          send_fn=lambda u: "always same")
        self.assertEqual(r["data"]["flagged"], [])
        self.assertEqual(r["data"]["details"], {})

    def test_baseline_failure_becomes_none(self):
        def send(url):
            if "?" not in url:
                raise RuntimeError("boom")
            return "response"

        r = ex._deeplink_param_injection("myapp://h", send_fn=send)
        # 基线缺失 -> _diff_significant 一律不显著
        self.assertEqual(r["data"]["flagged"], [])

    def test_send_failure_becomes_none(self):
        def send(url):
            raise RuntimeError("boom")

        r = ex._deeplink_param_injection("myapp://h", send_fn=send)
        self.assertEqual(r["data"]["flagged"], [])
        self.assertEqual(r["data"]["tested"], 5)

    def test_custom_templates(self):
        r = ex._deeplink_param_injection("myapp://h",
                                         param_templates=["?a=1"],
                                         send_fn=lambda u: "same")
        self.assertEqual(len(r["data"]["candidates"]), 1)

    def test_public_wrapper(self):
        with mock.patch.object(ex, "_deeplink_param_injection") as inner:
            inner.return_value = {"success": True}
            ex.deeplink_param_injection("d", param_templates=[], send_fn=None)
        inner.assert_called_once_with("d", [], None)


# ---------------------------------------------------------------------------
# Fuzz 崩溃监控
# ---------------------------------------------------------------------------
class TestFuzzCrashMonitor(unittest.TestCase):
    def _logcat(self, lines):
        return {"success": True, "data": {"lines": lines}}

    def test_logcat_clear_failure(self):
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl:
            gl.return_value = {"success": False, "error": "no logcat"}
            r = ex._fuzz_crash_monitor("com.x", component="com.x/.A",
                                       deeplink=None, settle_seconds=0.1)
        self.assertFalse(r["success"])
        self.assertIn("logcat 清屏失败", r["error"])

    def test_no_payloads_generated(self):
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl:
            gl.return_value = self._logcat([])
            r = ex._fuzz_crash_monitor("com.x", component=None, deeplink=None,
                                       settle_seconds=0.1)
        self.assertFalse(r["success"])
        self.assertIn("未生成任何载荷", r["error"])

    def test_component_payloads_sent(self):
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.device.intent.send_intent") as si, \
             mock.patch("time.sleep"):
            gl.side_effect = [self._logcat([]), self._logcat([])]
            si.return_value = {"success": True}
            r = ex._fuzz_crash_monitor("com.x", component="com.x/.A",
                                       deeplink=None, settle_seconds=0.1)
        self.assertTrue(r["success"])
        self.assertEqual(r["data"]["payloads"], 6)
        self.assertEqual(r["data"]["sent"], 6)
        self.assertEqual(r["data"]["crash_count"], 0)
        self.assertEqual(si.call_count, 6)

    def test_deeplink_payloads_sent(self):
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.device.intent.send_intent") as si, \
             mock.patch("time.sleep"):
            gl.side_effect = [self._logcat([]), self._logcat([])]
            si.return_value = {"success": True}
            r = ex._fuzz_crash_monitor("com.x", component=None,
                                       deeplink="myapp://h", settle_seconds=0.1)
        self.assertEqual(r["data"]["payloads"], 7)   # 5 模板 + 2 scheme 混淆
        cfg = si.call_args_list[0][0][0]
        self.assertEqual(cfg["action"], "android.intent.action.VIEW")
        self.assertEqual(cfg["data"], "myapp://h")
        self.assertIn("android.intent.category.BROWSABLE", cfg["categories"])

    def test_send_failures_not_counted(self):
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.device.intent.send_intent") as si, \
             mock.patch("time.sleep"):
            gl.side_effect = [self._logcat([]), self._logcat([])]
            si.return_value = {"success": False}
            r = ex._fuzz_crash_monitor("com.x", component="com.x/.A",
                                       deeplink=None, settle_seconds=0.1)
        self.assertEqual(r["data"]["sent"], 0)
        self.assertEqual(r["data"]["payloads"], 6)

    def test_crash_block_extracted_and_filtered(self):
        lines = [
            "01-01 10:00:00.000  1000  1000 I System: hello",
            "01-01 10:00:01.000  2000  2000 E AndroidRuntime: FATAL EXCEPTION: main",
            "01-01 10:00:01.001  2000  2000 E AndroidRuntime: Process: com.x, PID: 2000",
            "01-01 10:00:02.000  3000  3000 E AndroidRuntime: FATAL EXCEPTION: main",
            "01-01 10:00:02.001  3000  3000 E AndroidRuntime: Process: com.other",
        ]
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.device.intent.send_intent") as si, \
             mock.patch("time.sleep"):
            gl.side_effect = [self._logcat([]), self._logcat(lines)]
            si.return_value = {"success": True}
            r = ex._fuzz_crash_monitor("com.x", component="com.x/.A",
                                       deeplink=None, settle_seconds=0.1)
        # 只有含 com.x 的块被收
        self.assertEqual(r["data"]["crash_count"], 1)
        self.assertIn("FATAL EXCEPTION", r["data"]["crashes"][0])
        self.assertIn("com.x", r["data"]["crashes"][0])

    def test_crash_block_stops_at_process_line(self):
        """块在 Process: 行结束（最多 40 行）。"""
        lines = ["E AndroidRuntime: FATAL EXCEPTION: main in com.x"]
        lines += [f"E AndroidRuntime: at frame{i}" for i in range(50)]
        lines.append("E AndroidRuntime: Process: com.x")
        lines.append("E AndroidRuntime: trailing")
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.device.intent.send_intent") as si, \
             mock.patch("time.sleep"):
            gl.side_effect = [self._logcat([]), self._logcat(lines)]
            si.return_value = {"success": True}
            r = ex._fuzz_crash_monitor("com.x", component="com.x/.A",
                                       deeplink=None, settle_seconds=0.1)
        self.assertEqual(r["data"]["crash_count"], 1)
        self.assertNotIn("trailing", r["data"]["crashes"][0])

    def test_crash_block_capped_at_40_lines(self):
        """无 Process: 行时最多收 40 行。"""
        lines = ["E AndroidRuntime: FATAL EXCEPTION: main in com.x"]
        lines += [f"E AndroidRuntime: frame{i}" for i in range(60)]
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.device.intent.send_intent") as si, \
             mock.patch("time.sleep"):
            gl.side_effect = [self._logcat([]), self._logcat(lines)]
            si.return_value = {"success": True}
            r = ex._fuzz_crash_monitor("com.x", component="com.x/.A",
                                       deeplink=None, settle_seconds=0.1)
        self.assertEqual(len(r["data"]["crashes"][0].splitlines()), 40)

    def test_crash_block_truncated_to_2000_chars(self):
        lines = ["E AndroidRuntime: FATAL EXCEPTION: main"]
        lines += ["E AndroidRuntime: Process: com.x " + "z" * 100 for _ in range(30)]
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.device.intent.send_intent") as si, \
             mock.patch("time.sleep"):
            gl.side_effect = [self._logcat([]), self._logcat(lines)]
            si.return_value = {"success": True}
            r = ex._fuzz_crash_monitor("com.x", component="com.x/.A",
                                       deeplink=None, settle_seconds=0.1)
        self.assertLessEqual(len(r["data"]["crashes"][0]), 2000)

    def test_second_logcat_failure_no_crashes(self):
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.device.intent.send_intent") as si, \
             mock.patch("time.sleep"):
            gl.side_effect = [self._logcat([]),
                              {"success": False, "error": "gone"}]
            si.return_value = {"success": True}
            r = ex._fuzz_crash_monitor("com.x", component="com.x/.A",
                                       deeplink=None, settle_seconds=0.1)
        self.assertEqual(r["data"]["crashes"], [])

    def test_public_wrapper(self):
        with mock.patch.object(ex, "_fuzz_crash_monitor") as inner:
            inner.return_value = {"success": True}
            ex.fuzz_crash_monitor("p", component="c", deeplink="d",
                                  settle_seconds=1.0, serial="s")
        inner.assert_called_once_with("p", "c", "d", 1.0, "s")


# ---------------------------------------------------------------------------
# 广播泄露实测
# ---------------------------------------------------------------------------
class TestBroadcastLeakTest(unittest.TestCase):
    def test_success_with_observed_marker(self):
        """observed = 任一 marker 出现在日志即计一条。"""
        lines = ["01-01 10:00:00 I System: got mysecret",
                 "01-01 10:00:01 I System: got othersecret"]
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.core.adb.shell") as sh, \
             mock.patch("time.sleep"):
            gl.return_value = {"success": True, "data": {"lines": lines}}
            sh.return_value = (0, "Broadcast completed: result=0", "")
            r = ex._broadcast_leak_test("com.x.ACTION", extras={"k": "mysecret"},
                                        target_component=None, settle_seconds=0.1)
        d = r["data"]
        self.assertTrue(d["leaked"])
        self.assertEqual(len(d["observed"]), 1)
        self.assertTrue(d["token"].startswith("LEAKMARK"))
        self.assertEqual(d["action"], "com.x.ACTION")
        self.assertEqual(d["target_component"], "")

    def test_no_marker_not_leaked(self):
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.core.adb.shell") as sh, \
             mock.patch("time.sleep"):
            gl.return_value = {"success": True, "data": {"lines": ["unrelated"]}}
            sh.return_value = (0, "ok", "")
            r = ex._broadcast_leak_test("com.x.A", extras=None,
                                        target_component=None,
                                        settle_seconds=0.1)
        self.assertFalse(r["data"]["leaked"])
        self.assertEqual(r["data"]["observed"], [])

    def test_broadcast_command_construction(self):
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.core.adb.shell") as sh, \
             mock.patch("time.sleep"):
            gl.return_value = {"success": True, "data": {"lines": []}}
            sh.return_value = (0, "", "")
            ex._broadcast_leak_test("com.x.A", extras={"a": "1", "b": "2"},
                                    target_component="com.x/.R",
                                    settle_seconds=0.1)
        cmd = sh.call_args[0][0]
        self.assertIn("am broadcast -a com.x.A", cmd)
        self.assertIn("-n com.x/.R", cmd)
        self.assertIn("--es a 1", cmd)
        self.assertIn("--es b 2", cmd)
        self.assertIn("--es leakmark ", cmd)

    def test_no_extras_no_target(self):
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.core.adb.shell") as sh, \
             mock.patch("time.sleep"):
            gl.return_value = {"success": True, "data": {"lines": []}}
            sh.return_value = (0, "", "")
            ex._broadcast_leak_test("com.x.A", extras=None, target_component=None,
                                    settle_seconds=0.1)
        cmd = sh.call_args[0][0]
        self.assertNotIn("-n ", cmd)
        self.assertIn("--es leakmark ", cmd)

    def test_broadcast_failure(self):
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.core.adb.shell") as sh, \
             mock.patch("time.sleep"):
            gl.return_value = {"success": True, "data": {"lines": []}}
            sh.return_value = (1, "", "Permission denied")
            r = ex._broadcast_leak_test("com.x.A", extras=None,
                                        target_component=None,
                                        settle_seconds=0.1)
        self.assertFalse(r["success"])
        self.assertIn("am broadcast 失败(code=1)", r["error"])
        self.assertIn("Permission denied", r["error"])

    def test_logcat_failure_no_lines(self):
        """第二次 logcat 失败 -> lines 空，不崩。"""
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.core.adb.shell") as sh, \
             mock.patch("time.sleep"):
            gl.return_value = {"success": False, "error": "gone"}
            sh.return_value = (0, "", "")
            r = ex._broadcast_leak_test("com.x.A", extras=None,
                                        target_component=None,
                                        settle_seconds=0.1)
        self.assertEqual(r["data"]["observed"], [])

    def test_observed_lines_truncated_to_200(self):
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.core.adb.shell") as sh, \
             mock.patch("time.sleep"):
            gl.return_value = {"success": True,
                               "data": {"lines": ["mysecret" + "z" * 500]}}
            sh.return_value = (0, "", "")
            r = ex._broadcast_leak_test("com.x.A", extras={"k": "mysecret"},
                                        target_component=None,
                                        settle_seconds=0.1)
        self.assertLessEqual(len(r["data"]["observed"][0]), 200)

    def test_broadcast_output_truncated_to_200(self):
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.core.adb.shell") as sh, \
             mock.patch("time.sleep"):
            gl.return_value = {"success": True, "data": {"lines": []}}
            sh.return_value = (0, "o" * 500, "e" * 500)
            r = ex._broadcast_leak_test("com.x.A", extras=None,
                                        target_component=None,
                                        settle_seconds=0.1)
        self.assertLessEqual(len(r["data"]["broadcast_output"]), 200)

    def test_token_is_time_based(self):
        with mock.patch("secdroid.collection.logcat.get_logcat") as gl, \
             mock.patch("secdroid.core.adb.shell") as sh, \
             mock.patch("time.sleep"), \
             mock.patch("secdroid.intelligence.explore.time.time",
                        return_value=1234.567):
            gl.return_value = {"success": True, "data": {"lines": []}}
            sh.return_value = (0, "", "")
            r = ex._broadcast_leak_test("com.x.A", extras=None,
                                        target_component=None,
                                        settle_seconds=0.1)
        self.assertEqual(r["data"]["token"],
                         f"LEAKMARK{int(1234.567 * 1000) % 100000000}")

    def test_public_wrapper(self):
        with mock.patch.object(ex, "_broadcast_leak_test") as inner:
            inner.return_value = {"success": True}
            ex.broadcast_leak_test("a", extras={"k": "v"},
                                   target_component="c", settle_seconds=1.0,
                                   serial="s")
        inner.assert_called_once_with("a", {"k": "v"}, "c", 1.0, "s")


if __name__ == "__main__":
    unittest.main()
