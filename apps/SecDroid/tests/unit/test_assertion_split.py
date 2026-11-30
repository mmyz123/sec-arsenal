# -*- coding: utf-8 -*-
"""ui.assertion 拆分回归测试（P1）。

assert_ui 拆为 _assert_foreground / _assert_text / _assert_pixels 后，
用 mock 固定底层依赖，验证编排结果与拆分前一致：
- 前台包名不匹配 → fail 且中止后续
- 文本存在/缺失断言命中 passed/failed
- changed 像素断言走 snapshot_delta 差分
- 全部通过 → ok + all_passed=True

另含 expect 键名校验（实战发现）：白名单外的键此前会被静默忽略，
调用方传错键名会拿到 all_passed=true 的假绿 —— 现直接判失败。
"""
import unittest
from unittest import mock

from secdroid.core.result import ok
from secdroid.device.ui import assertion as m


class TestAssertUiSplit(unittest.TestCase):
    def setUp(self):
        self.mocks = []

    def _patch(self, target, fn):
        p = mock.patch.object(m, target, fn)
        p.start()
        self.mocks.append(p)

    def tearDown(self):
        for p in self.mocks:
            p.stop()

    def test_foreground_mismatch_aborts(self):
        def fake_shell(cmd, timeout=None, serial=None):
            # 返回别的包名，断言失败
            return (0, "topResumedActivity: com.other/.Main", "")
        self._patch("adb", mock.Mock(shell=fake_shell))

        r = m.assert_ui(actions=None, expect={"app_foreground": "com.target"},
                        serial=None)
        self.assertFalse(r["success"])
        self.assertIn("app_foreground", r["data"]["failed"])
        self.assertNotIn("passed", r["data"]["failed"])

    def test_text_present_and_absent(self):
        def fake_find(text, *a, **k):
            # text_present:"登录" → 命中 1；text_absent:"错误" → 0
            cnt = 1 if text == "登录" else 0
            return ok({"count": cnt, "nodes": [{"bounds": [0, 0, 1, 1]}] * cnt})
        self._patch("_find_nodes", fake_find)

        r = m.assert_ui(
            actions=None,
            expect={"text_present": ["登录"], "text_absent": ["错误"]},
            serial=None,
        )
        self.assertTrue(r["success"], r.get("error"))
        self.assertIn("text_present:登录", r["data"]["passed"])
        self.assertIn("text_absent:错误", r["data"]["passed"])
        self.assertEqual(r["data"]["all_passed"], True)

    def test_changed_pixel_assertion(self):
        self._patch("_shot_png", lambda serial: "/tmp/fake.png")
        # before/after 差分结果：实际变了，期望 changed=True
        self._patch("snapshot_delta",
                    lambda *a, **k: ok({"changed": True, "change_ratio": 0.5,
                                        "diff_bbox": [0, 0, 1, 1]}))
        self._patch("_find_nodes", lambda *a, **k: ok({"count": 0, "nodes": []}))

        r = m.assert_ui(actions=None, expect={"changed": True}, serial=None)
        self.assertTrue(r["success"], r.get("error"))
        self.assertIn("changed", r["data"]["passed"])

    def test_changed_pixel_mismatch_fails(self):
        self._patch("_shot_png", lambda serial: "/tmp/fake.png")
        self._patch("snapshot_delta",
                    lambda *a, **k: ok({"changed": False, "change_ratio": 0.0,
                                        "diff_bbox": None}))
        self._patch("_find_nodes", lambda *a, **k: ok({"count": 0, "nodes": []}))

        r = m.assert_ui(actions=None, expect={"changed": True}, serial=None)
        self.assertFalse(r["success"])
        self.assertIn("changed", r["data"]["failed"])

    def test_no_assertions_ok(self):
        r = m.assert_ui(actions=None, expect={}, serial=None)
        self.assertTrue(r["success"])
        self.assertEqual(r["data"]["all_passed"], True)


class TestExpectUnknownKeys(unittest.TestCase):
    """expect 键名校验（实战发现的静默失败）。

    背景：assert_ui(expect={"text_contains": [...]}) 此前会**静默忽略**未知键，
    返回 all_passed=true —— 什么都没检查却报「全部通过」，掩盖了调用方的键名错误。
    现改为 fail-fast 直接判失败并列出可用键。该校验不碰设备，故无需任何 mock。
    """

    def test_unknown_key_fails_instead_of_silent_pass(self):
        # 这条用例就是当初发现该缺陷的真实场景：text_present 被误写成 text_contains
        r = m.assert_ui(actions=None, expect={"text_contains": ["密码"]}, serial=None)
        self.assertFalse(r["success"], "未知键必须判失败，不能假绿")
        # failed 键沿用本函数既有的 "前缀:键名" 惯例（如 "text_present:登录"）
        self.assertIn("expect_unknown:text_contains", r["data"]["failed"])
        self.assertEqual(r["data"]["all_passed"], False)

    def test_error_lists_unknown_and_valid_keys(self):
        r = m.assert_ui(actions=None, expect={"text_presnt": ["x"]}, serial=None)
        msg = str(r["error"])
        self.assertIn("text_presnt", msg)          # 点名出错的键
        self.assertIn("text_present", msg)          # 给出正确键名作提示
        self.assertEqual(r["data"]["actions"], 0)

    def test_unknown_mixed_with_valid_still_fails(self):
        # 正确键 + 错误键混用时，不得只跑正确的就放行——整条调用应判失败
        r = m.assert_ui(
            actions=None,
            expect={"text_present": ["密码"], "text_contains": ["x"]},
            serial=None,
        )
        self.assertFalse(r["success"])
        self.assertIn("expect_unknown:text_contains", r["data"]["failed"])

    def test_unknown_key_checked_before_any_device_call(self):
        # fail-fast：不得先执行前台断言/动作。把所有底层依赖打成"调用即报错"，
        # 若校验次序错，这里会抛异常或返回别的失败原因。
        def boom(*a, **k):
            raise AssertionError("未知键校验必须发生在任何设备调用之前")

        with mock.patch.object(m, "adb", mock.Mock(shell=boom)), \
                mock.patch.object(m, "_find_nodes", boom), \
                mock.patch.object(m, "_shot_png", boom), \
                mock.patch.object(m, "_run_actions", boom):
            r = m.assert_ui(
                actions=[{"tap": [0, 0]}],
                expect={"text_contains": ["x"]},
                serial=None,
            )
        self.assertFalse(r["success"])
        self.assertEqual(r["data"]["actions"], 0, "未执行任何动作")
        self.assertIn("text_contains", str(r["error"]))

    def test_all_valid_keys_still_pass(self):
        # 白名单覆盖辅助键 region / region_diff_max_region —— 不能误伤
        for exp in (
            {"text_present": ["a"], "text_absent": ["b"]},
            {"changed": True},
            {"region_diff_max": 0.1, "region": [0, 0, 10, 10]},
            {"region_diff_max": 0.1, "region_diff_max_region": [0, 0, 10, 10]},
            {"color_at": [[[10, 10], (255, 255, 255), 18]]},  # pt / expect / tol
            {"center_x": {"y": 100, "expect_center_x": 450}},
            {"app_foreground": "com.example"},
            {},
        ):
            with self.subTest(expect=exp):
                # 只校验「不被判为未知键」；底层依赖一律打桩，避免真碰设备
                with mock.patch.object(m, "adb", mock.Mock(
                        shell=lambda *a, **k: (0, "topResumedActivity=com.example", ""))), \
                        mock.patch.object(m, "_find_nodes",
                                          lambda *a, **k: ok({"count": 0, "nodes": []})), \
                        mock.patch.object(m, "_shot_png", lambda serial: "/tmp/x.png"), \
                        mock.patch.object(m, "snapshot_delta",
                                          lambda *a, **k: ok({"changed": False})):
                    r = m.assert_ui(actions=None, expect=exp, serial=None)
                self.assertNotIn("expect_unknown", str(r.get("error") or ""),
                                 f"合法键 {list(exp)} 被误判为未知键")

    def test_expect_none_and_empty_unaffected(self):
        for exp in (None, {}):
            with self.subTest(expect=exp):
                r = m.assert_ui(actions=None, expect=exp, serial=None)
                self.assertTrue(r["success"], r.get("error"))
                self.assertEqual(r["data"]["all_passed"], True)


if __name__ == "__main__":
    unittest.main()
