# -*- coding: utf-8 -*-
"""P8-2：device/ui/nodes._build_node_filters 拆为四个匹配器工厂的回归测试。

重构前 _build_node_filters 是单函数 16 分支（C901=16）：一个函数里内嵌四个闭包
（label/class/clickable/bounds），每个闭包都自带 None 分支 + 模式分支，彼此叠加。
现在提成四个模块级工厂，各自可单测可复用：

    _build_label_matcher(text, text_match)  含/exact/regex 三种模式 + None 恒真
    _build_class_matcher(cls)               含 '.' 全等，否则简单名全等
    _build_clickable_matcher(clickable)     True/False 过滤，None 恒真
    _build_bounds_matcher(bounds_filter)    解析 bounds 后交给调用方谓词

常量化：_TEXT_MATCH_MODES / _ANY_NODE。

TestNodeFiltersMatchesLegacy 内联复刻重构前实现作为等价性锚点。
"""
import re
import unittest

from secdroid.device.ui import nodes as nd


class _El:
    """最小 Element 替身：只实现 get()（与 ET.Element 在本函数里的用法一致）。"""

    def __init__(self, **attrs):
        self._attrs = attrs

    def get(self, key, default=None):
        return self._attrs.get(key, default)


class TestNodeFiltersMatchesLegacy(unittest.TestCase):
    """以重构前实现为基准的逐例等价性。"""

    def legacy_build(self, text, text_match, cls, clickable, bounds_filter):
        """重构前 _build_node_filters 的逐字复刻。"""
        def _label_ok(el):
            target = None if text is None else str(text)
            if target is None:
                return True
            label = (el.get("text") or "") or (el.get("content-desc") or "")
            m = (text_match or "contains").lower()
            if m == "contains":
                return target in label
            if m == "exact":
                return label == target
            import re as _re
            return bool(_re.compile(target).search(label))

        def _cls_ok(el):
            if cls is None:
                return True
            c = el.get("class") or ""
            want = str(cls)
            if "." in want:
                return c == want
            return c.rsplit(".", 1)[-1] == want

        def _clickable_ok(el):
            if clickable is None:
                return True
            return (el.get("clickable") == "true") == bool(clickable)

        def _bounds_ok(el):
            if bounds_filter is None:
                return True
            from secdroid.device.ui.util import _parse_bounds
            try:
                parsed = _parse_bounds(el.get("bounds") or "")
            except (ValueError, IndexError):
                return False
            return bool(bounds_filter(parsed))

        def matcher(el):
            return _label_ok(el) and _cls_ok(el) and _clickable_ok(el) and _bounds_ok(el)

        m = (text_match or "contains").lower()
        query = {"text": None if text is None else str(text), "text_match": m,
                 "class": None if cls is None else str(cls),
                 "clickable": clickable,
                 "bounds_filter": callable(bounds_filter)}
        return matcher, query

    ELS = [
        _El(),
        _El(text="hello"),
        _El(**{"content-desc": "hello"}),
        _El(text="a", **{"content-desc": "b"}),
        _El(text="hello", **{"class": "android.widget.TextView", "clickable": "true"}),
        _El(text="hello", **{"class": "TextView"}),
        _El(text="hello", **{"class": "com.x.TextView"}),
        _El(text="hello", **{"class": "android.widget.TextView", "clickable": "false"}),
        _El(text="hello", bounds="[0,0][100,200]"),
        _El(text="hello", bounds="[10,10][30,30]"),
        _El(text="hello", bounds="broken"),
        _El(text="hello", bounds=""),
    ]

    PARAMS = [
        (None, None, None, None, None),
        ("hello", None, None, None, None),
        ("hello", "contains", None, None, None),
        ("hello", "exact", None, None, None),
        ("hello", "regex", None, None, None),
        ("^hel.*o$", "regex", None, None, None),
        (123, "exact", None, None, None),          # 非 str 目标文本
        ("nomatch", "contains", None, None, None),
        ("hello", None, "android.widget.TextView", None, None),
        ("hello", None, "TextView", None, None),
        ("hello", None, "com.x.TextView", None, None),
        ("hello", None, "Nope", None, None),
        ("hello", None, None, True, None),
        ("hello", None, None, False, None),
        ("hello", None, None, None, lambda b: b[2] > 50),
        ("hello", None, None, None, lambda b: b[2] > 500),
        (None, None, "TextView", True, lambda b: b[0] == 0),
        (None, "regex", None, None, None),
    ]

    def test_equivalent_to_legacy(self):
        for text, tm, cls, clickable, bf in self.PARAMS:
            with self.subTest(text=text, text_match=tm, cls=cls):
                want_m, want_q = self.legacy_build(text, tm, cls, clickable, bf)
                got_m, got_q = nd._build_node_filters(text, tm, cls, clickable, bf)
                self.assertEqual(got_q, want_q)
                for el in self.ELS:
                    self.assertEqual(got_m(el), want_m(el),
                                     f"el={el._attrs} 参数={(text, tm, cls, clickable)}")

    def test_invalid_text_match_raises_like_legacy(self):
        for bad in ("wrong", "part", "exactly", "regexm"):
            with self.subTest(text_match=bad), self.assertRaises(ValueError):
                nd._build_node_filters("x", bad, None, None, None)

    def test_empty_and_uppercase_text_match_normalised(self):
        """'' 走 `or` 回落到 contains；大小写经 .lower() 归一（与重构前一致）。"""
        el = _El(text="hello world")
        for tm in ("", "CONTAINS", "REGEX"):
            with self.subTest(text_match=tm):
                m, _q = nd._build_node_filters("hello", tm, None, None, None)
                self.assertTrue(m(el))
        m, _q = nd._build_node_filters("hello world", "Exact", None, None, None)
        self.assertTrue(m(el))
        self.assertEqual(nd._build_node_filters("x", "Exact", None, None, None)[1]["text_match"],
                         "exact")

    def test_invalid_bounds_filter_raises_like_legacy(self):
        for bad in (123, "abc", [lambda b: b]):
            with self.subTest(bounds_filter=bad), self.assertRaises(ValueError):
                nd._build_node_filters("x", None, None, None, bad)


class TestNodeFiltersBehaviour(unittest.TestCase):
    """可读行为断言（不依赖 legacy 复刻）。"""

    def _match(self, el, text=None, text_match=None, cls=None, clickable=None, bounds=None):
        m, _q = nd._build_node_filters(text, text_match, cls, clickable, bounds)
        return m(el)

    def test_no_filters_matches_everything(self):
        m, q = nd._build_node_filters(None, None, None, None, None)
        for el in TestNodeFiltersMatchesLegacy.ELS:
            self.assertTrue(m(el))
        self.assertEqual(q, {"text": None, "text_match": "contains",
                             "class": None, "clickable": None,
                             "bounds_filter": False})

    def test_label_fallback_to_content_desc(self):
        el = _El(**{"content-desc": "fallback text"})
        self.assertTrue(self._match(el, text="fallback", text_match="contains"))
        self.assertTrue(self._match(el, text="fallback text", text_match="exact"))
        # text 优先于 content-desc
        both = _El(text="primary", **{"content-desc": "secondary"})
        self.assertTrue(self._match(both, text="primary", text_match="exact"))
        self.assertFalse(self._match(both, text="secondary", text_match="exact"))

    def test_contains_is_whole_string(self):
        el = _El(text="TextView")
        self.assertTrue(self._match(el, text="TextView", text_match="contains"))
        # "Text" 是子串 -> contains 命中（与 class 匹配规则不同：不做简单名模糊）
        self.assertTrue(self._match(el, text="Text", text_match="contains"))

    def test_regex_mode(self):
        el = _El(text="abc123")
        self.assertTrue(self._match(el, text=r"\d{3}", text_match="regex"))
        self.assertFalse(self._match(el, text=r"^\d+$", text_match="regex"))

    def test_class_full_name_vs_simple_name(self):
        tv = _El(**{"class": "android.widget.TextView"})
        self.assertTrue(self._match(tv, cls="android.widget.TextView"))
        self.assertTrue(self._match(tv, cls="TextView"))
        self.assertFalse(self._match(tv, cls="Text"))   # 不做子串模糊

    def test_clickable_matches_string_attr(self):
        el = _El(clickable="true")
        self.assertTrue(self._match(el, clickable=True))
        self.assertFalse(self._match(el, clickable=False))
        none_el = _El()
        self.assertTrue(self._match(none_el, clickable=False))   # 无属性 != true

    def test_bounds_unparseable_is_false(self):
        el = _El(bounds="broken")
        self.assertFalse(self._match(el, bounds=lambda b: True))
        el = _El(bounds="[0,0][10,10]")
        self.assertTrue(self._match(el, bounds=lambda b: b[2] == 10))

    def test_query_reflects_normalised_values(self):
        _m, q = nd._build_node_filters(123, "EXACT", 456, 1, lambda b: b)
        self.assertEqual(q, {"text": "123", "text_match": "exact",
                             "class": "456", "clickable": 1, "bounds_filter": True})

    def test_bad_regex_propagates(self):
        """regex 语法错误在构造期抛出（与重构前一致，re.error 继承 ValueError）。"""
        with self.assertRaises(re.error):
            nd._build_node_filters("([", "regex", None, None, None)


class TestMatcherFactories(unittest.TestCase):
    def test_text_match_modes_constant(self):
        self.assertEqual(nd._TEXT_MATCH_MODES, ("contains", "exact", "regex"))

    def test_any_node_shared(self):
        self.assertIs(nd._build_class_matcher(None), nd._ANY_NODE)
        self.assertIs(nd._build_clickable_matcher(None), nd._ANY_NODE)
        self.assertIs(nd._build_bounds_matcher(None), nd._ANY_NODE)
        self.assertIs(nd._build_label_matcher(None, None), nd._ANY_LABEL)

    def test_each_factory_only_checks_its_own_dimension(self):
        """单个工厂只看自己那一维：目标元素缺其它属性时仍按该维判定。"""
        a = _El(text="hello", **{"class": "TextView", "clickable": "true",
                                 "bounds": "[0,0][1,1]"})
        cls_ok = nd._build_class_matcher("TextView")
        self.assertTrue(cls_ok(a))
        # 其它维度过滤器对同一个元素互不影响
        self.assertTrue(nd._build_label_matcher(None, None)(a))
        self.assertTrue(nd._build_clickable_matcher(None)(a))
        self.assertTrue(nd._build_bounds_matcher(None)(a))

    def test_class_empty_attr(self):
        """class 属性缺失时简单名为空串，与非空目标不匹配。"""
        self.assertFalse(nd._build_class_matcher("TextView")(_El()))
        self.assertTrue(nd._build_class_matcher("")(_El()))
        self.assertFalse(nd._build_class_matcher("TextView")(_El(**{"class": ""})))

    def test_bounds_matcher_is_reusable(self):
        bm = nd._build_bounds_matcher(lambda b: b[3] > 100)
        self.assertTrue(bm(_El(bounds="[0,0][10,200]")))
        self.assertFalse(bm(_El(bounds="[0,0][10,50]")))

    def test_any_node_is_predicate(self):
        self.assertTrue(nd._ANY_NODE(_El(text="x")))
        self.assertTrue(nd._ANY_NODE(_El()))


if __name__ == "__main__":
    unittest.main()
