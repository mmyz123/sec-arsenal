# -*- coding: utf-8 -*-
"""ui.waits — 条件等待骨架（_poll_ui 单次 dump 失败只计数；超时一律 fail）。

（S6 拆分自 modules/device/ui.py；函数体原样迁移。）
"""
import time
import xml.etree.ElementTree as ET

from secdroid.core.result import SecResult, fail, ok, wrap_call
from secdroid.device import (
    ui as _ui,  # 包级转调：tests 以 mock.patch.object(ui, "get_ui_tree") 拦截
)

from .nodes import _build_node_filters, _node_label


def _poll_ui(on_xml, timeout, interval, description, serial=None,
             on_dump_error=None) -> tuple:
    """共享轮询骨架：反复 _ui.get_ui_tree -> 成功 dump 交 on_xml 判定（真值即满足）。

    - 单次 dump 失败（动画未静止/WebView 未加载时常见）只计数并回调
      on_dump_error，绝不因此整体报错，下一轮继续重试；
    - 超时返回 (False, data)，data 含 waited_ms/polls/dump_failures——
      调用方据此转 fail，绝不把超时包装成成功（防假阳性）。
    timeout/interval 为负数时抛 ValueError（由入口 wrap_call 转标准 error）。
    on_xml / on_dump_error 抛出的异常原样上抛（谓词 bug 由 wrap_call 如实转 error）。
    """
    timeout = float(timeout)
    interval = float(interval)
    if timeout < 0:
        raise ValueError(f"timeout 不能为负数: {timeout}")
    if interval < 0:
        raise ValueError(f"interval 不能为负数: {interval}")
    start = time.monotonic()
    polls = dump_failures = 0
    last_dump_error = ""
    while True:
        r = _ui.get_ui_tree(serial=serial)
        polls += 1
        if r.get("success"):
            if on_xml((r.get("data") or {}).get("xml", "")):
                return True, {"waited_ms": int((time.monotonic() - start) * 1000),
                              "polls": polls, "dump_failures": dump_failures,
                              "timeout_s": timeout, "description": description,
                              "last_dump_error": last_dump_error}
        else:
            dump_failures += 1
            last_dump_error = str(r.get("error", ""))
            if on_dump_error is not None:
                on_dump_error(last_dump_error)
        elapsed = time.monotonic() - start
        if elapsed >= timeout:
            return False, {"waited_ms": int(elapsed * 1000), "polls": polls,
                           "dump_failures": dump_failures, "timeout_s": timeout,
                           "description": description,
                           "last_dump_error": last_dump_error}
        time.sleep(min(interval, timeout - elapsed))


def _timeout_msg(data: dict) -> str:
    """超时错误文本：点名在等什么、轮询了多少次、dump 失败了几次（最后一条）。"""
    msg = "等待超时({}s): {}".format(
        data.get("timeout_s", "?"), data.get("description") or "（未提供 description）")
    msg += "；已轮询 {} 次，耗时 {}ms".format(
        data.get("polls", 0), data.get("waited_ms", 0))
    if data.get("dump_failures"):
        msg += "；{} 次 dump 失败，末次: {}".format(
            data["dump_failures"], str(data.get("last_dump_error", ""))[:160])
    return msg


def wait_for(predicate, timeout: float = 10.0, interval: float = 0.5,
             description: str = "", serial: str | None = None) -> SecResult:
    """
    轮询当前 UI 树直到 predicate(xml) 为真。**超时返回 fail**（不返回成功）。

    :param predicate:   接收 UI 树 XML 字符串，返回真值=满足；谓词异常转 error
    :param timeout:     总等待上限秒（0 = 只轮询一次）
    :param interval:    两轮之间休眠秒（0 = 不休眠）
    :param description: 失败时说明在等什么（超时错误文本会带上）
    成功 data: {"waited_ms", "polls", "dump_failures", "description", ...}
    """
    return wrap_call(_wait_for, predicate, timeout, interval, description, serial)


def _wait_for(predicate, timeout, interval, description, serial=None) -> SecResult:
    if not callable(predicate):
        return fail(f"predicate 必须可调用（接收 xml 返回真值），收到: {predicate!r}")
    done, data = _poll_ui(predicate, timeout, interval,
                          str(description or ""), serial=serial)
    return ok(data) if done else fail(_timeout_msg(data), data=data)


def _find_label_in_xml(xml_text, target, exact=False) -> str:
    """在 UI 树中按 label 兜底约定找匹配文本，返回首个命中节点的完整 label
    （找不到返回 ""）。解析失败按未命中处理（轮询中截断/未静止的 dump 会被
    后续轮次替代），label 提取路径与 find_nodes 完全共用（§9 _build_node_filters）。"""
    matcher, _q = _build_node_filters(target, "exact" if exact else "contains",
                                      None, None, None)
    try:
        root = ET.fromstring(xml_text)
    except (ET.ParseError, TypeError):
        return ""
    for el in root.iter("node"):
        if matcher(el):
            return _node_label(el)
    return ""


def wait_for_text(text, exact: bool = False, timeout: float = 10.0,
                  interval: float = 0.5, serial: str | None = None) -> SecResult:
    """
    等待某文本出现在当前 UI 树（Flutter 兼容：label = text 或 content-desc 兜底）。

    :param text:     目标文本（非空）
    :param exact:    True=label 全等匹配；默认 False=整串包含
    成功 data: 含 waited_ms/polls + "text"=首个命中节点的完整 label。
    超时如实 fail（data 保留轮询统计）。
    """
    return wrap_call(_wait_for_text, text, exact, timeout, interval, serial)


def _wait_for_text(text, exact, timeout, interval, serial=None) -> SecResult:
    if text is None or str(text) == "":
        return fail("text 不能为空")
    target = str(text)
    hit = {"label": ""}

    def pred(xml):
        label = _find_label_in_xml(xml, target, exact=bool(exact))
        if label:
            hit["label"] = label
            return True
        return False

    done, data = _poll_ui(pred, timeout, interval,
                          "{}匹配文本 {!r}".format("精确" if exact else "包含", target),
                          serial=serial)
    if not done:
        return fail(_timeout_msg(data), data=data)
    data["text"] = hit["label"]
    return ok(data)


def wait_for_idle(timeout: float = 8.0, interval: float = 0.5,
                  stable_rounds: int = 2, serial: str | None = None) -> SecResult:
    """
    等待界面静止（动画结束）：连续 stable_rounds 次 dump 内容完全一致视为静止。

    dump 失败（动画期常见）会作废已累计的稳定轮次并继续重试；
    超时（内容一直变化 / 始终 dump 不出来）返回 fail。
    成功 data: 含 waited_ms/polls/stable_rounds/xml_length。
    """
    return wrap_call(_wait_for_idle, timeout, interval, stable_rounds, serial)


def _wait_for_idle(timeout, interval, stable_rounds, serial=None) -> SecResult:
    try:
        need = int(stable_rounds)
    except (TypeError, ValueError):
        return fail(f"stable_rounds 须为整数，收到: {stable_rounds!r}")
    if need < 1:
        return fail(f"stable_rounds 至少为 1，收到: {need}")
    state: dict[str, str | int | None] = {"prev": None, "streak": 0}

    def pred(xml):
        if state["prev"] is not None and xml == state["prev"]:
            state["streak"] += 1
        else:
            state["streak"] = 1
        state["prev"] = xml
        return state["streak"] >= need

    def on_dump_error(_err):
        state["streak"] = 0   # dump 失败 = 无法确认静止，作废累计轮次
        state["prev"] = None

    done, data = _poll_ui(pred, timeout, interval,
                          f"UI 连续 {need} 次 dump 内容稳定",
                          serial=serial, on_dump_error=on_dump_error)
    data["stable_rounds"] = need
    if not done:
        return fail(_timeout_msg(data), data=data)
    data["xml_length"] = len(str(state["prev"] or ""))
    return ok(data)
