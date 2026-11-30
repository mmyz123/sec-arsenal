# -*- coding: utf-8 -*-
"""
分段手势 / 条件等待 / UI 树谓词查询 验收测试（全 mock，不碰真设备）。

对应验收点：
  1. 三段手势命令序列 DOWN -> MOVE -> UP；
  2. long_press_drag 的 steps / hold 真实停留；
  3. wait_for_text 超时返回 fail（绝不假成功）；
  4. wait_for_idle 稳定即返回、内容一直变化时超时 fail、dump 失败继续重试；
  5. Flutter 结构（text 为空、仅 content-desc）可命中；
  6. assert_no_text 存在命中时 fail、拿不到 UI 树也 fail；
  7. motionevent 不支持时如实 fail、不降级 input swipe；
  + serial 签名 / secdroid 导出 / 路由注册与 serial 透传。
运行： pytest tests/test_ui_gestures.py -q
"""
import inspect
import time
import unittest
from unittest import mock

from secdroid.device import ui  # noqa: E402

# Flutter 风格 UI 树：Button 的 text 为空、可访问文本只在 content-desc
XML_FLUTTER = (
    "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>"
    '<hierarchy rotation="0">'
    '<node index="0" text="" resource-id="" class="android.widget.FrameLayout"'
    ' package="com.demo" content-desc="" clickable="false"'
    ' bounds="[0,0][1080,1920]">'
    '<node index="0" text="" resource-id="pay/btn"'
    ' class="android.widget.Button" package="com.demo"'
    ' content-desc="确认支付" clickable="true" bounds="[80,1600][1000,1720]"/>'
    '<node index="1" text="设置" resource-id=""'
    ' class="android.widget.TextView" package="com.demo"'
    ' content-desc="" clickable="false" bounds="[0,100][200,160]"/>'
    '</node></hierarchy>'
)
# 没有目标文本的普通页面
XML_PLAIN = (
    "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>"
    '<hierarchy rotation="0">'
    '<node index="0" text="设置" resource-id=""'
    ' class="android.widget.TextView" package="com.demo"'
    ' content-desc="" clickable="false" bounds="[0,100][200,160]"/>'
    '</hierarchy>'
)


def tree_ok(xml):
    """get_ui_tree 成功返回的三字段形状。"""
    return {"success": True, "data": {"xml": xml, "xml_length": len(xml)}, "error": None}


def tree_err(msg="dump 失败: window not found"):
    """get_ui_tree 失败返回的三字段形状。"""
    return {"success": False, "data": None, "error": msg}


def shell_ok(cmd, timeout=None, root=False, serial=None):
    return 0, "", ""


class TestGestureSegments(unittest.TestCase):
    """分段手势：三段命令序列 / 真实停留 / 位置槽位。"""

    def setUp(self):
        ui._gesture_pos.clear()   # 手势位置槽是进程级状态，逐测清空

    def tearDown(self):
        ui._gesture_pos.clear()

    def test_three_phase_command_sequence(self):
        cmds = []

        def fake(cmd, timeout=None, root=False, serial=None):
            cmds.append(cmd)
            return 0, "", ""

        with mock.patch.object(ui.adb, "shell", side_effect=fake):
            r1 = ui.gesture_start(100, 200)
            r2 = ui.gesture_move(150, 260, hold_ms=0)
            r3 = ui.gesture_end()
        self.assertTrue(r1["success"], r1)
        self.assertTrue(r2["success"], r2)
        self.assertTrue(r3["success"], r3)
        self.assertEqual(cmds, [
            "input motionevent DOWN 100 200",
            "input motionevent MOVE 150 260",
            "input motionevent UP 150 260",
        ])
        self.assertEqual(r1["data"]["action"], "DOWN")
        self.assertEqual(r2["data"]["hold_ms"], 0)
        self.assertEqual(r3["data"]["moved"], False)
        self.assertEqual(r3["data"]["position"], [150, 260])

    def test_move_hold_is_real_sleep(self):
        """hold_ms 必须是真实 time.sleep（观测窗），不是发完命令立刻返回。"""
        with mock.patch.object(ui.adb, "shell", side_effect=shell_ok), \
                mock.patch.object(ui.time, "sleep") as sl:
            r = ui.gesture_move(10, 20, hold_ms=250)
        self.assertTrue(r["success"], r)
        sl.assert_called_once_with(0.25)

    def test_move_hold_wall_clock(self):
        """真实等待（不 patch sleep）：至少经过 hold_ms 毫秒。"""
        with mock.patch.object(ui.adb, "shell", side_effect=shell_ok):
            t0 = time.monotonic()
            r = ui.gesture_move(10, 20, hold_ms=60)
            elapsed = time.monotonic() - t0
        self.assertTrue(r["success"], r)
        self.assertGreaterEqual(elapsed, 0.05)

    def test_end_without_position_fails(self):
        """无坐标且该设备槽无进行中手势 -> 如实 fail（不猜坐标）。"""
        with mock.patch.object(ui.adb, "shell", side_effect=shell_ok):
            r = ui.gesture_end(serial="emu-none")
        self.assertFalse(r["success"])
        self.assertIn("无进行中的手势位置记录", r["error"])

    def test_end_with_explicit_coords_moves_then_ups(self):
        cmds = []

        def fake(cmd, timeout=None, root=False, serial=None):
            cmds.append(cmd)
            return 0, "", ""

        with mock.patch.object(ui.adb, "shell", side_effect=fake):
            ui.gesture_start(10, 10)
            r = ui.gesture_end(x=40, y=50)
        self.assertTrue(r["success"], r)
        self.assertEqual(r["data"]["moved"], True)
        self.assertEqual(cmds, [
            "input motionevent DOWN 10 10",
            "input motionevent MOVE 40 50",
            "input motionevent UP 40 50",
        ])
        self.assertEqual(len(r["data"]["commands"]), 2)

    def test_per_serial_position_slots(self):
        """多设备：手势位置按 serial 槽位记录，跨设备不串台。"""
        with mock.patch.object(ui.adb, "shell", side_effect=shell_ok):
            ui.gesture_start(10, 20, serial="emu-A")
            r_b = ui.gesture_end(serial="emu-B")
            r_a = ui.gesture_end(serial="emu-A")
        self.assertFalse(r_b["success"], r_b)
        self.assertTrue(r_a["success"], r_a)
        self.assertEqual(r_a["data"]["position"], [10, 20])

    def test_move_negative_hold_fails(self):
        with mock.patch.object(ui.adb, "shell", side_effect=shell_ok) as sh:
            r = ui.gesture_move(1, 2, hold_ms=-5)
        self.assertFalse(r["success"])
        self.assertIn("负数", r["error"])
        sh.assert_not_called()


class TestLongPressDrag(unittest.TestCase):
    """组合糖：steps / hold 次数 / 完整命令序列 / 失败补发 UP。"""

    def setUp(self):
        ui._gesture_pos.clear()

    def tearDown(self):
        ui._gesture_pos.clear()

    def test_steps_commands_and_hold(self):
        cmds = []

        def fake(cmd, timeout=None, root=False, serial=None):
            cmds.append(cmd)
            return 0, "", ""

        with mock.patch.object(ui.adb, "shell", side_effect=fake), \
                mock.patch.object(ui.time, "sleep") as sl:
            r = ui.long_press_drag([(10, 10), (20, 20), (30, 30)], hold_ms=250)
        self.assertTrue(r["success"], r)
        self.assertEqual(r["data"]["steps"], 2)          # len(path)-1
        self.assertEqual(r["data"]["hold_ms"], 250)
        self.assertEqual(cmds, [
            "input motionevent DOWN 10 10",
            "input motionevent MOVE 20 20",
            "input motionevent MOVE 30 30",
            "input motionevent UP 30 30",
        ])
        self.assertEqual(r["data"]["commands"], cmds)
        self.assertEqual(sl.call_count, 2)                # 每步 MOVE 真实停留一次
        sl.assert_called_with(0.25)

    def test_empty_path_fails(self):
        with mock.patch.object(ui.adb, "shell", side_effect=shell_ok) as sh:
            r = ui.long_press_drag([])
        self.assertFalse(r["success"])
        self.assertIn("path", r["error"])
        sh.assert_not_called()

    def test_invalid_point_fails(self):
        with mock.patch.object(ui.adb, "shell", side_effect=shell_ok) as sh:
            r = ui.long_press_drag([(10, 10), "not-a-point"])
        self.assertFalse(r["success"])
        self.assertIn("path[1]", r["error"])
        sh.assert_not_called()

    def test_move_failure_releases_finger(self):
        """移动被拒 -> 立即如实 fail，且补发 UP 让设备离开按下态。"""

        def fake(cmd, timeout=None, root=False, serial=None):
            if "motionevent MOVE" in cmd:
                return 1, "", "error: rejected"
            return 0, "", ""

        cmds = []

        def spy(cmd, timeout=None, root=False, serial=None):
            cmds.append(cmd)
            return fake(cmd)

        with mock.patch.object(ui.adb, "shell", side_effect=spy):
            r = ui.long_press_drag([(10, 10), (50, 50), (50, 300)], hold_ms=0)
        self.assertFalse(r["success"])
        self.assertEqual(r["data"]["failed_at"], "gesture_move")
        self.assertEqual(r["data"]["steps"], 0)
        self.assertEqual(r["data"]["released_after_failure"], True)
        self.assertEqual(cmds, [
            "input motionevent DOWN 10 10",
            "input motionevent MOVE 50 50",
            "input motionevent UP 10 10",   # 按下点 UP（MOVE 未生效，位置仍记录在起点）
        ])
        self.assertTrue(all("swipe" not in c for c in cmds),
                        f"失败路径绝不降级 swipe: {cmds}")


class TestMotioneventUnsupported(unittest.TestCase):
    """验收点 7：motionevent 不支持时如实 fail，绝不静默降级 input swipe。"""

    def setUp(self):
        ui._gesture_pos.clear()

    def tearDown(self):
        ui._gesture_pos.clear()

    def test_unknown_command_fails_no_swipe_fallback(self):
        calls = []

        def fake(cmd, timeout=None, root=False, serial=None):
            calls.append(cmd)
            return 0, "Unknown command: 'motionevent'", ""

        with mock.patch.object(ui.adb, "shell", side_effect=fake):
            r = ui.gesture_start(1, 2)
        self.assertFalse(r["success"])
        self.assertIn("motionevent", r["error"])
        self.assertIn("不降级", r["error"])
        self.assertEqual(len(calls), 1)                  # 没有任何后续动作
        self.assertTrue(all("swipe" not in c for c in calls), calls)

    def test_usage_exit0_fails(self):
        """老设备：退出码 0 但只打印 usage——必须看输出，不能只看退出码。"""
        def fake(cmd, timeout=None, root=False, serial=None):
            return 0, "usage: input [<command>] <arguments>", ""

        with mock.patch.object(ui.adb, "shell", side_effect=fake):
            r = ui.gesture_start(1, 2)
        self.assertFalse(r["success"])
        self.assertIn("被拒绝", r["error"])

    def test_nonzero_exit_fails(self):
        def fake(cmd, timeout=None, root=False, serial=None):
            return 1, "", "sh: input: not found"

        with mock.patch.object(ui.adb, "shell", side_effect=fake):
            r = ui.gesture_move(1, 2, hold_ms=0)
        self.assertFalse(r["success"])
        self.assertIn("motionevent", r["error"])


class TestWaitForText(unittest.TestCase):
    """验收点 3：超时返回 fail（绝不假成功）+ Flutter content-desc 兜底。"""

    def test_success_hits_flutter_content_desc(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)):
            r = ui.wait_for_text("确认支付", timeout=0)
        self.assertTrue(r["success"], r)
        self.assertEqual(r["data"]["text"], "确认支付")
        self.assertIn("waited_ms", r["data"])
        self.assertIn("polls", r["data"])

    def test_timeout_is_fail_not_success(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_PLAIN)):
            r = ui.wait_for_text("购物车", timeout=0)
        self.assertFalse(r["success"], "超时绝不能返回成功")
        self.assertIn("超时", r["error"])
        self.assertIn("购物车", r["error"])
        self.assertEqual(r["data"]["polls"], 1)
        self.assertEqual(r["data"]["timeout_s"], 0)

    def test_polls_until_appears(self):
        with mock.patch.object(ui, "get_ui_tree", side_effect=[
                tree_ok(XML_PLAIN), tree_ok(XML_FLUTTER)]):
            r = ui.wait_for_text("确认支付", timeout=1, interval=0)
        self.assertTrue(r["success"], r)
        self.assertEqual(r["data"]["polls"], 2)

    def test_dump_failures_retry_then_success(self):
        """单次 dump 失败（动画期常见）只计数，绝不整体报错。"""
        with mock.patch.object(ui, "get_ui_tree", side_effect=[
                tree_err("busy"), tree_err("busy"), tree_ok(XML_FLUTTER)]):
            r = ui.wait_for_text("确认支付", timeout=1, interval=0)
        self.assertTrue(r["success"], r)
        self.assertEqual(r["data"]["dump_failures"], 2)
        self.assertEqual(r["data"]["polls"], 3)

    def test_exact_mode(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)):
            hit = ui.wait_for_text("确认支付", exact=True, timeout=0)
            miss = ui.wait_for_text("确认", exact=True, timeout=0)
        self.assertTrue(hit["success"], hit)
        self.assertFalse(miss["success"], "exact 模式不得子串命中")
        self.assertIn("精确", miss["error"])

    def test_empty_text_fails(self):
        r = ui.wait_for_text("", timeout=0)
        self.assertFalse(r["success"])
        self.assertIn("不能为空", r["error"])


class TestWaitFor(unittest.TestCase):
    """自定义谓词（仅 SDK 侧）：成功带统计、超时 fail 点名 description。"""

    def test_predicate_success_reports_stats(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_PLAIN)):
            r = ui.wait_for(lambda xml: "设置" in xml, timeout=0,
                            description="设置页出现")
        self.assertTrue(r["success"], r)
        self.assertEqual(r["data"]["polls"], 1)
        self.assertIn("waited_ms", r["data"])
        self.assertEqual(r["data"]["description"], "设置页出现")

    def test_timeout_fail_includes_description(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_PLAIN)):
            r = ui.wait_for(lambda xml: False, timeout=0,
                            description="支付成功弹窗消失")
        self.assertFalse(r["success"])
        self.assertIn("支付成功弹窗消失", r["error"])
        self.assertIn("超时", r["error"])

    def test_non_callable_predicate_fails(self):
        r = ui.wait_for("not-a-predicate", timeout=0)
        self.assertFalse(r["success"])
        self.assertIn("可调用", r["error"])


class TestWaitForIdle(unittest.TestCase):
    """验收点 4：稳定即返回 / 一直变化超时 fail / dump 失败继续重试。"""

    def test_stable_rounds_returns_ok(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_PLAIN)):
            r = ui.wait_for_idle(timeout=1, interval=0, stable_rounds=2)
        self.assertTrue(r["success"], r)
        self.assertGreaterEqual(r["data"]["polls"], 2)
        self.assertEqual(r["data"]["stable_rounds"], 2)
        self.assertEqual(r["data"]["xml_length"], len(XML_PLAIN))

    def test_changing_content_times_out(self):
        n = {"i": 0}

        def changing(*args, **kw):
            n["i"] += 1
            return tree_ok("<h><n v='{}'/></h>".format(n["i"]))

        with mock.patch.object(ui, "get_ui_tree", side_effect=changing):
            r = ui.wait_for_idle(timeout=0.05, interval=0.005, stable_rounds=2)
        self.assertFalse(r["success"], "内容一直变化不能算静止")
        self.assertIn("超时", r["error"])
        self.assertGreater(r["data"]["polls"], 1)

    def test_dump_failure_retries_then_stable(self):
        """dump 失败作废已累计的稳定轮次后继续重试，而非直接报错。"""
        with mock.patch.object(ui, "get_ui_tree", side_effect=[
                tree_err("not ready"), tree_ok(XML_PLAIN), tree_ok(XML_PLAIN)]):
            r = ui.wait_for_idle(timeout=1, interval=0, stable_rounds=2)
        self.assertTrue(r["success"], r)
        self.assertEqual(r["data"]["dump_failures"], 1)
        self.assertEqual(r["data"]["polls"], 3)


class TestFindNodes(unittest.TestCase):
    """验收点 5：Flutter 结构（text 空、仅 content-desc）可命中。"""

    def test_content_desc_fallback_hit(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)):
            r = ui.find_nodes(text="确认支付")
        self.assertTrue(r["success"], r)
        self.assertEqual(r["data"]["count"], 1)
        node = r["data"]["nodes"][0]
        self.assertEqual(node["text"], "")                # Flutter: text 为空
        self.assertEqual(node["content_desc"], "确认支付")  # 兜底命中
        self.assertEqual(node["class"], "android.widget.Button")
        self.assertEqual(node["bounds"], [80, 1600, 1000, 1720])
        self.assertEqual(node["center"], [540, 1660])

    def test_partial_requires_contains_not_exact(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)):
            contains = ui.find_nodes(text="确认")
            exact = ui.find_nodes(text="确认", text_match="exact")
            regex = ui.find_nodes(text=r"确[认].付", text_match="regex")
        self.assertEqual(contains["data"]["count"], 1)
        self.assertEqual(exact["data"]["count"], 0)
        self.assertEqual(regex["data"]["count"], 1)

    def test_cls_simple_name_and_qualified(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)):
            simple = ui.find_nodes(cls="Button")
            full = ui.find_nodes(cls="android.widget.Button")
            prefix = ui.find_nodes(cls="Text")     # 不做子串模糊，不得命中 TextView
            tv = ui.find_nodes(cls="TextView")
        self.assertEqual(simple["data"]["count"], 1)
        self.assertEqual(full["data"]["count"], 1)
        self.assertEqual(prefix["data"]["count"], 0, '"Text" 不得误配 "TextView"')
        self.assertEqual(tv["data"]["count"], 1)

    def test_clickable_and_bounds_filters(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)):
            cl = ui.find_nodes(clickable=True)
            not_cl = ui.find_nodes(clickable=False)
            lower = ui.find_nodes(bounds_filter=lambda b: b[1] >= 1000)
        self.assertEqual(cl["data"]["count"], 1)          # 仅 Button
        self.assertEqual(not_cl["data"]["count"], 2)
        self.assertEqual(lower["data"]["count"], 1)
        self.assertEqual(lower["data"]["nodes"][0]["content_desc"], "确认支付")

    def test_invalid_text_match_and_bounds_filter_fail(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)):
            bad_match = ui.find_nodes(text="x", text_match="fuzzy")
            bad_filter = ui.find_nodes(bounds_filter="not-callable")
        self.assertFalse(bad_match["success"])
        self.assertIn("text_match", bad_match["error"])
        self.assertFalse(bad_filter["success"])
        self.assertIn("可调用", bad_filter["error"])

    def test_malformed_xml_fails_with_hint(self):
        with mock.patch.object(
                ui, "get_ui_tree",
                return_value=tree_ok("<?xml version='1.0'?><hierarchy><node")):
            r = ui.find_nodes(text="x")
        self.assertFalse(r["success"])
        self.assertIn("解析失败", r["error"])

    def test_zero_match_returns_ok_empty(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_PLAIN)):
            r = ui.find_nodes(text="确认支付")
        self.assertTrue(r["success"], r)
        self.assertEqual(r["data"]["count"], 0)
        self.assertEqual(r["data"]["nodes"], [])


class TestGetNodeText(unittest.TestCase):
    """取首个命中节点完整 label：兜底命中 / 未命中 fail / 空 label fail。"""

    def test_returns_full_label(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)):
            r = ui.get_node_text("确认支付")
        self.assertTrue(r["success"], r)
        self.assertEqual(r["data"]["text"], "确认支付")
        self.assertEqual(r["data"]["node"]["content_desc"], "确认支付")
        self.assertEqual(r["data"]["count"], 1)

    def test_not_found_fails(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_PLAIN)):
            r = ui.get_node_text("确认支付")
        self.assertFalse(r["success"], "未命中不得返回空串成功")
        self.assertIn("未找到", r["error"])

    def test_empty_label_fails(self):
        """仅按 cls 命中纯图标节点（text/content-desc 均空）-> 如实 fail。"""
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)):
            r = ui.get_node_text(text=None, cls="FrameLayout")
        self.assertFalse(r["success"])
        self.assertIn("均为空", r["error"])


class TestAssertNoText(unittest.TestCase):
    """验收点 6：存在命中 fail、拿不到 UI 树也 fail（拿不到 ≠ 通过）。"""

    def test_fails_when_present(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)):
            r = ui.assert_no_text("确认支付")
        self.assertFalse(r["success"])
        self.assertIn("断言失败", r["error"])
        self.assertEqual(r["data"]["count"], 1)
        self.assertEqual(len(r["data"]["found"]), 1)

    def test_ok_when_absent(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)):
            r = ui.assert_no_text("购物车")
        self.assertTrue(r["success"], r)
        self.assertEqual(r["data"]["count"], 0)

    def test_dump_failure_fails_not_pass(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_err("device offline")):
            r = ui.assert_no_text("确认支付")
        self.assertFalse(r["success"], "拿不到树绝不能当成断言通过")
        self.assertIn("device offline", r["error"])

    def test_empty_text_fails(self):
        r = ui.assert_no_text("")
        self.assertFalse(r["success"])
        self.assertIn("不能为空", r["error"])


class TestExportsAndSerial(unittest.TestCase):
    """导出完整性 + serial 签名 + swipe 向后兼容。"""

    NEW_FUNCS = ("gesture_start", "gesture_move", "gesture_end", "long_press_drag",
                 "wait_for", "wait_for_text", "wait_for_idle",
                 "find_nodes", "get_node_text", "assert_no_text")

    def test_public_funcs_accept_serial_kwarg(self):
        for name in self.NEW_FUNCS:
            params = inspect.signature(getattr(ui, name)).parameters
            self.assertIn("serial", params, name)
            self.assertIsNone(params["serial"].default, name)

    def test_secdroid_exports_are_same_objects(self):
        import secdroid as A
        for name in self.NEW_FUNCS:
            self.assertIs(getattr(A, name), getattr(ui, name), name)

    def test_swipe_signature_unchanged(self):
        params = list(inspect.signature(ui.swipe).parameters)
        self.assertEqual(params, ["x1", "y1", "x2", "y2", "duration", "serial"])


class TestRoutes(unittest.TestCase):
    """HTTP 路由：注册齐全 / serial 透传 / wait_for 诚实指路。"""

    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient

        from secdroid.server import app as app_mod
        cls.mod = app_mod
        cls.client = TestClient(app_mod.app)

    def test_new_routes_registered(self):
        paths = {getattr(r, "path", "") for r in self.mod.app.routes}
        for _x in self.mod.app.routes:  # S5: FastAPI>=0.139 _IncludedRouter
            paths |= {getattr(_y, "path", "") for _y in
                      getattr(getattr(_x, "original_router", None), "routes", []) or []}
        for p in ("/ui/gesture_start", "/ui/gesture_move", "/ui/gesture_end",
                  "/ui/long_press_drag", "/ui/wait_for", "/ui/wait_for_text",
                  "/ui/wait_for_idle", "/ui/find_nodes", "/ui/get_node_text",
                  "/ui/assert_no_text"):
            self.assertIn(p, paths, p)

    def test_gesture_start_route_passes_body_and_serial(self):
        with mock.patch.object(ui.adb, "shell",
                               side_effect=shell_ok) as sh:
            resp = self.client.post("/ui/gesture_start",
                                    json={"x": 10, "y": 20, "serial": "emu-7777"})
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["success"], body)
        args, kw = sh.call_args
        self.assertEqual(args[0], "input motionevent DOWN 10 20")
        self.assertEqual(kw.get("serial"), "emu-7777")

    def test_get_ui_tree_route_serial_passthrough(self):
        captured = {}

        def fake(serial=None, **kw):
            captured["serial"] = serial
            return tree_ok(XML_PLAIN)

        with mock.patch.object(ui, "get_ui_tree", fake):
            resp = self.client.post("/ui/get_ui_tree",
                                    json={"serial": "emu-8888"})
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["success"], body)
        self.assertEqual(captured.get("serial"), "emu-8888",
                         "serial 必须透传到底层（修复 lambda 吞参）")

    def test_wait_for_route_returns_honest_error(self):
        resp = self.client.post("/ui/wait_for", json={})
        body = resp.json()
        self.assertFalse(body["success"])
        self.assertIn("wait_for_text", body["error"])
        self.assertIn("wait_for_idle", body["error"])


class TestTapText(unittest.TestCase):
    """提案 A：按可见文字直接点，替代「看图估坐标」试错循环。"""

    def test_taps_center_of_matched_node(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)), \
                mock.patch.object(ui.adb, "shell", side_effect=shell_ok) as sh:
            r = ui.tap_text("确认支付")
        self.assertTrue(r["success"], r)
        self.assertEqual(r["data"]["bounds"], [80, 1600, 1000, 1720])
        self.assertEqual(r["data"]["center"], [540, 1660])
        self.assertEqual(r["data"]["matched_text"], "确认支付")
        self.assertEqual(r["data"]["via"], "uia")
        args, kw = sh.call_args
        self.assertEqual(args[0], "input tap 540 1660")
        self.assertIsNone(kw.get("serial"))

    def test_serial_passthrough(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)), \
                mock.patch.object(ui.adb, "shell", side_effect=shell_ok) as sh:
            r = ui.tap_text("确认支付", serial="emu-4242")
        self.assertTrue(r["success"], r)
        _, kw = sh.call_args
        self.assertEqual(kw.get("serial"), "emu-4242")

    def test_exact_mode_rejects_partial(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)):
            r = ui.tap_text("确认", exact=True)
        self.assertFalse(r["success"], "exact 不得子串命中")
        self.assertIn("未找到", r["error"])
        self.assertIn("wait_for_text", r["error"])   # 指路：先等它出现

    def test_not_found_fails_with_visual_hint(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_PLAIN)):
            r = ui.tap_text("确认支付")
        self.assertFalse(r["success"])
        self.assertEqual(r["data"]["count"], 0)
        self.assertIn("take_screenshot", r["error"])  # Flutter 无原生树时指路视觉路径

    def test_index_out_of_range_and_empty_text_fail(self):
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)):
            oor = ui.tap_text("确认支付", index=3)
        empty = ui.tap_text("")
        self.assertFalse(oor["success"])
        self.assertIn("只命中 1 个", oor["error"])
        self.assertFalse(empty["success"])
        self.assertIn("不能为空", empty["error"])


class TestDumpFlutterSemantics(unittest.TestCase):
    """提案 E：gfxinfo 渲染取证，区分「UI 树空」与「没渲染」。"""

    GFX = ("** Graphics info for pid 1234 [com.demo] **\n"
           "Total frames rendered:        1587\n"
           "\tJanky frames: 113 (7.12%)\n")

    def test_parses_total_and_janky_with_raw(self):
        with mock.patch.object(ui.adb, "shell",
                               return_value=(0, self.GFX, "")) as sh:
            r = ui.dump_flutter_semantics("com.demo")
        self.assertTrue(r["success"], r)
        args, _ = sh.call_args
        self.assertEqual(args[0], "dumpsys gfxinfo com.demo")
        d = r["data"]
        self.assertEqual(d["total_frames_rendered"], 1587)
        self.assertEqual(d["janky_frames"], 113)
        self.assertEqual(d["rendered"], True)
        self.assertIn("Total frames rendered", d["raw"])
        self.assertIn("无障碍树", d["hint"])

    def test_zero_frames_is_rendered_false(self):
        with mock.patch.object(ui.adb, "shell",
                               return_value=(0, "Total frames rendered: 0\n", "")):
            r = ui.dump_flutter_semantics("com.demo")
        self.assertTrue(r["success"], r)
        self.assertEqual(r["data"]["total_frames_rendered"], 0)
        self.assertEqual(r["data"]["rendered"], False)

    def test_unparseable_returns_none_honestly(self):
        """解析不到 -> rendered=None（不知道就是不知道），不谎报 False。"""
        with mock.patch.object(ui.adb, "shell",
                               return_value=(0, "some unrelated dumpsys blob", "")):
            r = ui.dump_flutter_semantics("com.demo")
        self.assertTrue(r["success"], r)
        self.assertIsNone(r["data"]["total_frames_rendered"])
        self.assertIsNone(r["data"]["rendered"])
        self.assertIn("未解析到", r["data"]["hint"])

    def test_exec_failure_with_empty_output_fails(self):
        with mock.patch.object(ui.adb, "shell", return_value=(1, "", "boom")):
            r = ui.dump_flutter_semantics("com.demo")
        self.assertFalse(r["success"])
        self.assertEqual(r["data"]["exit_code"], 1)
        self.assertIn("boom", r["error"])

    def test_empty_pkg_fails(self):
        with mock.patch.object(ui.adb, "shell", side_effect=shell_ok) as sh:
            r = ui.dump_flutter_semantics("  ")
        self.assertFalse(r["success"])
        self.assertIn("不能为空", r["error"])
        sh.assert_not_called()

    def test_route_registered_and_wired(self):
        from fastapi.testclient import TestClient

        from secdroid.server import app as app_mod
        client = TestClient(app_mod.app)
        paths = {getattr(x, "path", "") for x in app_mod.app.routes}
        for _x in app_mod.app.routes:  # S5: FastAPI>=0.139 _IncludedRouter
            paths |= {getattr(_y, "path", "") for _y in
                      getattr(getattr(_x, "original_router", None), "routes", []) or []}
        self.assertIn("/ui/tap_text", paths)
        self.assertIn("/ui/dump_flutter_semantics", paths)
        with mock.patch.object(ui, "get_ui_tree",
                               return_value=tree_ok(XML_FLUTTER)), \
                mock.patch.object(ui.adb, "shell", side_effect=shell_ok):
            resp = client.post("/ui/tap_text", json={"text": "确认支付"})
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["success"], resp.json())


if __name__ == "__main__":
    unittest.main()
