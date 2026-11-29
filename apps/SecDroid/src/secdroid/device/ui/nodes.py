# -*- coding: utf-8 -*-
"""ui.nodes — 节点查询与 label 兜底（label = text or content-desc，整串 contains）。

（S6 拆分自 modules/device/ui.py；函数体原样迁移。）
"""
import re
import xml.etree.ElementTree as ET

from secdroid.core.result import SecResult, fail, ok, wrap_call
from secdroid.device import (
    ui as _ui,  # 包级转调：tests 以 mock.patch.object(ui, "get_ui_tree") 拦截
)

from .util import _center_of, _parse_bounds

# label 匹配模式（None -> contains）
_TEXT_MATCH_MODES = ("contains", "exact", "regex")

# 各维度过滤器的"不过滤"恒真实现（None 形参时复用，避免每次建 lambda）。
# 命名用大写以示"常量函数"而非业务函数。
def _ANY_NODE(el):
    return True


_ANY_LABEL = _ANY_NODE


def _node_label(el) -> str:
    """label 兜底约定（Flutter 强制，与 §8 _find_label_in_xml 共用）：
    text 为空时用 content-desc 顶上。Flutter 可访问文本常只落在 content-desc，
    且 desc 字段顺序不定——故匹配一律对**完整 label 整串 contains**，绝不按位切片。"""
    return (el.get("text") or "") or (el.get("content-desc") or "")


def _build_label_matcher(text, text_match):
    """构造 label 匹配器（element -> bool）。

    :param text:       目标文本，None = 不限文本（恒真）
    :param text_match: contains(默认,整串包含) | exact(全等) | regex(正则 search)
    """
    match = (text_match or "contains").lower()
    if match not in _TEXT_MATCH_MODES:
        raise ValueError(f"text_match 仅支持 {'/'.join(_TEXT_MATCH_MODES)}，收到: {text_match!r}")
    target = None if text is None else str(text)
    rx = re.compile(target) if (match == "regex" and target is not None) else None

    if target is None:
        return _ANY_LABEL
    if match == "contains":
        return lambda el: target in _node_label(el)
    if match == "exact":
        return lambda el: _node_label(el) == target
    return lambda el: bool(rx.search(_node_label(el)))


def _build_class_matcher(cls):
    """构造 class 匹配器：含 '.' 时全等，否则与简单名全等。"""
    if cls is None:
        return _ANY_NODE
    want = str(cls)
    if "." in want:
        return lambda el: (el.get("class") or "") == want
    return lambda el: (el.get("class") or "").rsplit(".", 1)[-1] == want


def _build_clickable_matcher(clickable):
    """构造 clickable 匹配器：None = 不过滤。"""
    if clickable is None:
        return _ANY_NODE
    want = bool(clickable)
    return lambda el: (el.get("clickable") == "true") == want


def _build_bounds_matcher(bounds_filter):
    """构造 bounds 匹配器：解析失败视为不匹配（不伪造坐标）。
    传入但不可调用时抛 ValueError（wrap_call 转标准 error）。"""
    if bounds_filter is None:
        return _ANY_NODE
    if not callable(bounds_filter):
        raise ValueError(f"bounds_filter 须为可调用（接收 (x1,y1,x2,y2)），收到: {bounds_filter!r}")

    def _bounds_ok(el):
        try:
            parsed = _parse_bounds(el.get("bounds") or "")
        except (ValueError, IndexError):
            return False
        return bool(bounds_filter(parsed))

    return _bounds_ok


def _build_node_filters(text, text_match, cls, clickable, bounds_filter) -> tuple:
    """构造节点过滤器 -> (matcher(el) -> bool, query 摘要 dict)。

    :param text:          目标文本，None=不限文本
    :param text_match:    contains(默认,整串包含) | exact(全等) | regex(正则 search)
    :param cls:           含 '.' 时与 class 全等；否则与简单名全等
                          （"TextView" 匹配 android.widget.TextView，
                          但 "Text" 不会误配 "TextView"——不做子串模糊）
    :param clickable:     True/False 过滤 clickable 属性，None=不过滤
    :param bounds_filter: callable((x1,y1,x2,y2)) -> bool，按解析后的 bounds 过滤；
                          传入但不可调用 -> ValueError（wrap_call 转标准 error）
    """
    # label 匹配器先构造：它是唯一会因参数非法而抛异常的（text_match 取值校验）
    label_ok = _build_label_matcher(text, text_match)
    cls_ok = _build_class_matcher(cls)
    clickable_ok = _build_clickable_matcher(clickable)
    bounds_ok = _build_bounds_matcher(bounds_filter)
    match = (text_match or "contains").lower()

    def matcher(el):
        return label_ok(el) and cls_ok(el) and clickable_ok(el) and bounds_ok(el)

    query = {"text": None if text is None else str(text), "text_match": match,
             "class": None if cls is None else str(cls),
             "clickable": clickable,
             "bounds_filter": callable(bounds_filter)}
    return matcher, query


def _node_dict(el) -> dict:
    """Element -> 结果节点 dict（字段：text / content_desc / class / bounds / center）。
    bounds 解析失败时如实置 None（不伪造坐标）。"""
    try:
        x1, y1, x2, y2 = _parse_bounds(el.get("bounds") or "")
        bounds = [x1, y1, x2, y2]
        center = list(_center_of(x1, y1, x2, y2))
    except (ValueError, IndexError):
        bounds, center = None, None
    return {"text": el.get("text") or "",
            "content_desc": el.get("content-desc") or "",
            "class": el.get("class") or "",
            "bounds": bounds, "center": center}


def find_nodes(text=None, text_match="contains", cls=None, clickable=None,
               bounds_filter=None, serial: str | None = None) -> SecResult:
    """
    按谓词查询当前 UI 树，返回全部命中节点（不排序，按文档序）。

    :param text:          目标 label（None=不限）；label = text 或 content-desc 兜底
    :param text_match:    contains(默认) | exact | regex
    :param cls:           控件类名（含 '.' 全等，否则简单名全等，如 "TextView"）
    :param clickable:     True/False 过滤可点击属性（None=不过滤）
    :param bounds_filter: callable((x1,y1,x2,y2)) -> bool 按 bounds 过滤
    :return data: {"count", "nodes": [{text, content_desc, class, bounds, center}...],
                   "query": 过滤条件摘要}
    XML 解析失败（截断/未静止）如实 fail，提示先 wait_for_idle / 调大 max_chars。
    """
    return wrap_call(_find_nodes, text, text_match, cls, clickable, bounds_filter, serial)


def _find_nodes(text, text_match, cls, clickable, bounds_filter, serial=None) -> SecResult:
    matcher, query = _build_node_filters(text, text_match, cls, clickable, bounds_filter)
    r = _ui.get_ui_tree(serial=serial)
    if not r.get("success"):
        return fail(r.get("error") or "获取 UI 树失败", data={"query": query})
    xml_text = (r.get("data") or {}).get("xml", "")
    try:
        root = ET.fromstring(xml_text)
    except (ET.ParseError, ValueError) as e:
        return fail(f"UI 树 XML 解析失败({e}); dump 可能被截断或界面未静止，"
                    "可先 wait_for_idle 或调大 _ui.get_ui_tree max_chars",
                    data={"query": query, "xml_length": len(xml_text)})
    nodes = [_node_dict(el) for el in root.iter("node") if matcher(el)]
    return ok({"count": len(nodes), "nodes": nodes, "query": query})


def get_node_text(text, text_match="contains", cls=None, clickable=None,
                  bounds_filter=None, serial: str | None = None) -> SecResult:
    """
    取**首个**命中节点的完整 label（text 非空用 text，否则 content-desc 兜底）。

    过滤参数与 find_nodes 完全一致（text_match/cls/clickable/bounds_filter）。
    :return data: {"text": 完整label, "node": 节点dict, "count": 命中总数}
    未命中 -> fail（不返回空串"成功"，防假阴性）；命中但 text/content-desc
    均为空（如仅按 cls 查询到纯图标节点）-> 如实 fail 并说明。
    """
    return wrap_call(_get_node_text, text, text_match, cls, clickable, bounds_filter, serial)


def _get_node_text(text, text_match, cls, clickable, bounds_filter, serial=None) -> SecResult:
    r = _find_nodes(text, text_match, cls, clickable, bounds_filter, serial)
    if not r.get("success"):
        return r   # 获取/解析失败原样透传（data.query 保留）
    data = r.get("data") or {}
    nodes = data.get("nodes") or []
    if not nodes:
        return fail(f"未找到匹配节点（text={text!r}, count=0）",
                    data=dict(data, text=""))
    node = nodes[0]
    label = node.get("text") or node.get("content_desc") or ""
    if not label:
        return fail("首个命中节点的 text 与 content-desc 均为空，无法返回 label",
                    data=dict(data, text=""))
    return ok({"text": label, "node": node, "count": len(nodes),
               "query": data.get("query")})


def assert_no_text(text, serial: str | None = None) -> SecResult:
    """
    断言当前 UI 树中**不存在**该文本（label = text 或 content-desc 兜底，
    整串包含语义——"确定"出现在"确定删除吗"里也算命中，宁可误报不漏报）。

    :return 成功 data: {"text", "count": 0, "query"}   —— 确认界面无此文本
    存在命中 -> fail，data 带 count 与前 5 个命中节点（如实指出谁出现了）。
    UI 树获取/解析失败同样 fail（拿不到树 ≠ 断言通过）。
    """
    return wrap_call(_assert_no_text, text, serial)


def _assert_no_text(text, serial=None) -> SecResult:
    if text is None or str(text) == "":
        return fail("text 不能为空（无法断言）")
    target = str(text)
    r = _find_nodes(target, "contains", None, None, None, serial)
    if not r.get("success"):
        return fail(r.get("error") or "断言前置的 UI 树获取失败", data=r.get("data"))
    data = r.get("data") or {}
    count = int(data.get("count", 0))
    if count > 0:
        return fail(f"断言失败: UI 树中存在文本 {target!r}（命中 {count} 个节点）",
                    data=dict(data, text=target, found=(data.get("nodes") or [])[:5]))
    return ok({"text": target, "count": 0, "query": data.get("query")})
