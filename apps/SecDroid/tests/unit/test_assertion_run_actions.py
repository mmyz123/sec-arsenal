# -*- coding: utf-8 -*-
"""P10-5：_run_actions 动作分派重构的等价性锚点 + 行为契约。

背景（第 ④ 项"深嵌套 + 大文件拆分"第一刀）：
  原 _run_actions 是 for -> try -> 7 分支 if/elif 链的单一函数体，
  拆为 _dispatch_action（单动作分派）+ _run_actions（循环与失败判定）
  两个函数。拆分必须逐字等价，故把重构前的实现**原样内联复刻**为
  _legacy_run_actions，对同一批输入逐例比对返回值。

比对上抓到过的真实破坏（已修正，此测试用于防回潮）：
  第一版把"动作无法识别"也走统一返回路径，导致错误消息被套双层
  （"第 1 个动作失败: 第 1 个动作无法识别: [...]"）。原实现在此处
  是直接 return fail(...)，绕过外层包装。故新版用 _UNRECOGNIZED 哨兵
  区分，由调用方原样返回。
"""
import time
import unittest
from unittest import mock

from secdroid.core.result import fail, ok
from secdroid.device.ui import assertion as A
from secdroid.device.ui.assertion import _run_actions


def _legacy_run_actions(actions, serial=None):
    """HEAD 版本 _run_actions 的逐字复刻（重构前，等价性基准）。"""
    for i, act in enumerate(actions):
        try:
            if "tap" in act:
                b = act["tap"]
                r = A._click(b, serial)
            elif "tap_text" in act:
                r = A._click_by_text(act["tap_text"], act.get("index", 0), serial)
            elif "swipe" in act:
                s = act["swipe"]
                r = A._swipe(s[0], s[1], s[2], s[3], int(act.get("duration", 300)), serial)
            elif "long_press_drag" in act:
                cfg = act["long_press_drag"]
                r = A._long_press_drag(cfg["path"], int(cfg.get("hold_ms", 250)), serial)
            elif "input" in act:
                r = A._input_text(act.get("bounds"), act["input"],
                                  bool(act.get("clear", True)), None, serial)
            elif "key" in act:
                r = A._press_key(int(act["key"]), "key{}".format(act["key"]), serial)
            elif "sleep" in act:
                time.sleep(float(act["sleep"]))
                continue
            else:
                return fail(f"第 {i + 1} 个动作无法识别: {list(act.keys())}")
            if not r.get("success"):
                return fail("第 {} 个动作失败: {}".format(i + 1, r.get("error")))
        except Exception as e:
            return fail(f"第 {i + 1} 个动作异常: {e}")
    return ok({"executed": len(actions)})


_ALL_MOCKS = ("_click", "_click_by_text", "_swipe", "_long_press_drag",
              "_input_text", "_press_key")


def _both(actions, serial=None):
    """同一批 mock 环境下分别跑新旧实现，返回 (new, old)。"""
    with mock.patch.multiple(A, **{n: mock.DEFAULT for n in _ALL_MOCKS}) as ms:
        for n in _ALL_MOCKS:
            ms[n].return_value = {"success": True}
        got_new = _run_actions(actions, serial)
    with mock.patch.multiple(A, **{n: mock.DEFAULT for n in _ALL_MOCKS}) as ms:
        for n in _ALL_MOCKS:
            ms[n].return_value = {"success": True}
        got_old = _legacy_run_actions(actions, serial)
    return got_new, got_old


# ---------------------------------------------------------------------------
# 等价性锚点：逐例与 HEAD 版本比对
# ---------------------------------------------------------------------------
class TestRunActionsMatchesLegacy(unittest.TestCase):
    """重构前后逐例等价——这是本次拆分的验收标准。"""

    CASES = [
        ("空列表", []),
        ("tap", [{"tap": [1, 2]}]),
        ("tap 参数为 None（_click 内抛异常）", [{"tap": None}]),
        ("tap_text", [{"tap_text": "abc"}]),
        ("tap_text 带 index", [{"tap_text": "abc", "index": 1}]),
        ("swipe", [{"swipe": [1, 2, 3, 4]}]),
        ("swipe 带 duration", [{"swipe": [1, 2, 3, 4], "duration": 100}]),
        ("swipe 少元素（IndexError）", [{"swipe": [1, 2]}]),
        ("long_press_drag", [{"long_press_drag": {"path": [[1, 2], [3, 4]]}}]),
        ("long_press_drag 带 hold_ms",
         [{"long_press_drag": {"path": [[1, 2]], "hold_ms": 10}}]),
        ("long_press_drag 缺 path（KeyError）", [{"long_press_drag": {"hold_ms": 1}}]),
        ("input", [{"input": "abc"}]),
        ("input 带 clear/bounds",
         [{"input": "abc", "clear": False, "bounds": [1, 2, 3, 4]}]),
        ("input clear 非布尔", [{"input": "abc", "clear": "x"}]),
        ("key", [{"key": 4}]),
        ("key 非整数（ValueError）", [{"key": "abc"}]),
        ("key 数字字符串", [{"key": "4"}]),
        ("sleep", [{"sleep": 0}]),
        ("sleep 非数值（ValueError）", [{"sleep": "abc"}]),
        ("sleep 布尔值", [{"sleep": True}]),
        ("无法识别", [{"nope": 1}]),
        ("无法识别-空 dict", [{}]),
        ("无法识别在第三个动作",
         [{"sleep": 0}, {"sleep": 0}, {"nope": 1}]),
        ("多键歧义-tap+key", [{"tap": [1, 2], "key": 4}]),
        ("多键歧义-key+sleep", [{"key": 4, "sleep": 0}]),
        ("多键歧义-sleep+tap", [{"sleep": 0, "tap": [1, 2]}]),
        ("多键歧义-nope+tap", [{"nope": 1, "tap": [1, 2]}]),
        ("多键歧义-tap_text+swipe", [{"tap_text": "a", "swipe": [1, 2, 3, 4]}]),
        ("第二个动作异常", [{"sleep": 0}, {"key": "abc"}]),
        ("混合成功串", [{"sleep": 0}, {"sleep": 0}, {"sleep": 0}]),
    ]

    def test_matches_legacy_for_every_case(self):
        for name, acts in self.CASES:
            with self.subTest(case=name):
                got_new, got_old = _both(acts)
                self.assertEqual(got_new, got_old)

    def test_serial_forwarded(self):
        """serial 透传给各动作实现（新旧实现调用参数一致）。"""
        with mock.patch.multiple(A, **{n: mock.DEFAULT for n in _ALL_MOCKS}) as ms:
            for n in _ALL_MOCKS:
                ms[n].return_value = {"success": True}
            _run_actions([{"tap": [1, 2]}, {"key": 4}], serial="dev1")
            self.assertEqual(ms["_click"].call_args[0][1], "dev1")
            self.assertEqual(ms["_press_key"].call_args[0][2], "dev1")
        with mock.patch.multiple(A, **{n: mock.DEFAULT for n in _ALL_MOCKS}) as ms:
            for n in _ALL_MOCKS:
                ms[n].return_value = {"success": True}
            _legacy_run_actions([{"tap": [1, 2]}, {"key": 4}], serial="dev1")
            self.assertEqual(ms["_click"].call_args[0][1], "dev1")
            self.assertEqual(ms["_press_key"].call_args[0][2], "dev1")


# ---------------------------------------------------------------------------
# 行为契约（同时约束新旧实现，防将来改动破坏）
# ---------------------------------------------------------------------------
class TestRunActionsContract(unittest.TestCase):
    def test_empty_list_succeeds(self):
        self.assertEqual(_run_actions([]),
                         {"success": True, "data": {"executed": 0}, "error": ""})

    def test_all_succeed_counts_all(self):
        with mock.patch.multiple(A, **{n: mock.DEFAULT for n in _ALL_MOCKS}) as ms:
            for n in _ALL_MOCKS:
                ms[n].return_value = {"success": True}
            r = _run_actions([{"sleep": 0}, {"tap": [1, 2]}, {"key": 4}])
        self.assertTrue(r["success"])
        self.assertEqual(r["data"], {"executed": 3})

    def test_sleep_not_counted_as_failure(self):
        """sleep 成功执行后继续（不计失败，也不中断）。"""
        with mock.patch.multiple(A, **{n: mock.DEFAULT for n in _ALL_MOCKS}) as ms:
            for n in _ALL_MOCKS:
                ms[n].return_value = {"success": True}
            with mock.patch.object(A.time, "sleep") as sl:
                r = _run_actions([{"sleep": 1.5}, {"key": 4}])
        sl.assert_called_once_with(1.5)
        self.assertTrue(r["success"])

    def test_action_failure_wrapped_with_index(self):
        with mock.patch.multiple(A, **{n: mock.DEFAULT for n in _ALL_MOCKS}) as ms:
            for n in _ALL_MOCKS:
                ms[n].return_value = {"success": True}
            ms["_press_key"].return_value = {"success": False, "error": "no key"}
            r = _run_actions([{"key": 4}])
        self.assertFalse(r["success"])
        self.assertEqual(r["error"], "第 1 个动作失败: no key")

    def test_unrecognized_not_double_wrapped(self):
        """无法识别的消息不被套 "第 N 个动作失败" 外层（回归锚点）。"""
        r = _run_actions([{"nope": 1}])
        self.assertFalse(r["success"])
        self.assertEqual(r["error"], "第 1 个动作无法识别: ['nope']")

    def test_unrecognized_reports_keys(self):
        r = _run_actions([{"a": 1, "b": 2}])
        self.assertEqual(r["error"], "第 1 个动作无法识别: ['a', 'b']")

    def test_exception_wrapped_with_index(self):
        with mock.patch.multiple(A, **{n: mock.DEFAULT for n in _ALL_MOCKS}) as ms:
            for n in _ALL_MOCKS:
                ms[n].return_value = {"success": True}
            ms["_click"].side_effect = RuntimeError("boom")
            r = _run_actions([{"sleep": 0}, {"tap": [1, 2]}])
        self.assertFalse(r["success"])
        self.assertEqual(r["error"], "第 2 个动作异常: boom")

    def test_stops_at_first_failure(self):
        """任一动作失败即停，不继续执行后续动作。"""
        with mock.patch.multiple(A, **{n: mock.DEFAULT for n in _ALL_MOCKS}) as ms:
            for n in _ALL_MOCKS:
                ms[n].return_value = {"success": True}
            ms["_press_key"].return_value = {"success": False, "error": "x"}
            _run_actions([{"key": 4}, {"tap": [1, 2]}])
            ms["_click"].assert_not_called()

    def test_dispatch_order_tap_before_key(self):
        """同一 dict 多键时按 tap 优先分派（与原 if/elif 链顺序一致）。"""
        with mock.patch.multiple(A, **{n: mock.DEFAULT for n in _ALL_MOCKS}) as ms:
            for n in _ALL_MOCKS:
                ms[n].return_value = {"success": True}
            _run_actions([{"tap": [1, 2], "key": 4}])
            ms["_click"].assert_called_once()
            ms["_press_key"].assert_not_called()

    def test_dispatch_order_key_before_sleep(self):
        with mock.patch.multiple(A, **{n: mock.DEFAULT for n in _ALL_MOCKS}) as ms:
            for n in _ALL_MOCKS:
                ms[n].return_value = {"success": True}
            with mock.patch.object(A.time, "sleep") as sl:
                _run_actions([{"key": 4, "sleep": 5}])
            ms["_press_key"].assert_called_once()
            sl.assert_not_called()

    def test_unrecognized_sentinel_is_string(self):
        """哨兵是字符串常量，不会与任何 SecResult 混淆。"""
        self.assertIsInstance(A._UNRECOGNIZED, str)
        self.assertNotEqual(A._UNRECOGNIZED, "")

    def test_dispatch_action_returns_sentinel_for_unknown(self):
        self.assertEqual(A._dispatch_action({"nope": 1}, 0, None), A._UNRECOGNIZED)


if __name__ == "__main__":
    unittest.main()
