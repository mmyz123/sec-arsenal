# -*- coding: utf-8 -*-
"""ui.input — 点击/输入/系统键/滑动/tap_text（确定性清空 + ADBKeyboard 中文通道）。

（S6 拆分自 modules/device/ui.py；函数体原样迁移。）
"""
import xml.etree.ElementTree as ET

from secdroid import config
from secdroid.core import adb
from secdroid.core.result import SecResult, fail, ok, wrap_call

from .nodes import _find_nodes
from .tree import _get_ui_tree_raw
from .util import _center_of, _parse_bounds


def click(bounds, serial: str | None = None) -> SecResult:
    """
    按 bounds [x1,y1,x2,y2] 计算中心点并 `input tap cx cy`。
    本层只负责"点这个矩形"，不判断点完会发生什么。
    """
    return wrap_call(_click, bounds, serial)


def _click(bounds, serial=None) -> SecResult:
    x1, y1, x2, y2 = _parse_bounds(bounds)
    cx, cy = _center_of(x1, y1, x2, y2)
    cmd = f"input tap {cx} {cy}"
    code, out, err = adb.shell(cmd, serial=serial)
    output = (out + ("\n" + err if err.strip() else "")).strip()
    if code != 0:
        return fail(f"input tap 失败(code={code}): {output}")
    return ok({"bounds": [x1, y1, x2, y2], "center": [cx, cy], "command": cmd, "output": output})


def _find_text_at_center(ui_xml: str, cx: int, cy: int) -> str:
    """
    在 uiautomator XML 中机械查找"中心点(cx,cy)落在其 bounds 内"且 text 非空的
    面积最小节点（面积最小 = 最深层 = 最贴近被点击的输入框），返回其 text。
    找不到返回 ""。纯几何匹配，无任何语义判断。
    """
    try:
        root = ET.fromstring(ui_xml)
    except ET.ParseError:
        return ""
    best_text, best_area = "", None
    for node in root.iter("node"):
        text = node.get("text", "")
        b = node.get("bounds", "")
        if not text or not b:
            continue
        try:
            x1, y1, x2, y2 = _parse_bounds(b)
        except (ValueError, IndexError):
            # bounds 形如 "[x1,y1][x2,y2]"；个别系统版本会输出异常节点，跳过即可
            continue
        if x1 <= cx <= x2 and y1 <= cy <= y2:
            area = max(1, (x2 - x1) * (y2 - y1))
            if best_area is None or area < best_area:
                best_area, best_text = area, text
    return best_text


def _escape_input_text(content: str) -> str:
    """`input text` 的机械转义：空格 -> %s（Android input 命令的官方转义）。"""
    return str(content).replace(" ", "%s")


def input_text(bounds, content, clear: bool = True, use_adbkeyboard: bool | None = None,
               serial: str | None = None) -> SecResult:
    """
    点击输入框 -> 清空旧文本 -> 输入指定内容。

    :param bounds:          [x1,y1,x2,y2]
    :param content:         要输入的内容（原样输入，本层不解读内容）
    :param clear:           True=先清空旧文本（默认）
    :param use_adbkeyboard: None=按 config（暂不支持 ADBKeyboard 时为 False）；
                            True=用 ADBKeyboard 广播输入（支持中文，需已安装
                            com.android.adbkeyboard 并设为当前输入法）
    :return data: {"center","cleared_chars","clear_output","input_method","output",...}
    """
    return wrap_call(_input_text, bounds, content, clear, use_adbkeyboard, serial)


def _input_text(bounds, content, clear, use_adbkeyboard, serial=None) -> SecResult:
    content = "" if content is None else str(content)
    x1, y1, x2, y2 = _parse_bounds(bounds)
    cx, cy = _center_of(x1, y1, x2, y2)

    # --- 步骤1：点击输入框 ---
    cmd_tap = f"input tap {cx} {cy}"
    code, out, err = adb.shell(cmd_tap, serial=serial)
    if code != 0:
        return fail(f"input tap 定位输入框失败(code={code}): {(out + err).strip()}")

    result = {
        "bounds": [x1, y1, x2, y2],
        "center": [cx, cy],
        "cleared_chars": 0,
        "clear_output": "",
        "input_method": "",
        "output": "",
    }

    # --- 步骤2：清空旧文本（确定性：先查旧文本字符数，再精确删 N 个） ---
    if clear:
        dcode, dxml, _ = adb.exec_out(f"cat {config.UI_DUMP_DEVICE_PATH}", serial=serial)
        old_text = ""
        if dcode != 0 or not dxml.strip():
            # dump 文件不存在/过期 -> 重新 dump 一次（这是采集步骤，不是重试业务失败）
            dcode, dxml, _ = _get_ui_tree_raw(serial=serial)
        if dcode == 0 and dxml.strip():
            old_text = _find_text_at_center(dxml, cx, cy)
        if old_text:
            n = min(len(old_text), config.MAX_CLEAR_KEYS)
            cmds = ["input keyevent 123"]  # KEYCODE_MOVE_END：光标移到末尾
            cmds.extend(["input keyevent 67"] * n)  # KEYCODE_DEL：逐个删除
            cmd_clear = "; ".join(cmds)
            ccode, cout, cerr = adb.shell(cmd_clear, timeout=config.ADB_SLOW_TIMEOUT, serial=serial)
            result["clear_output"] = (cout + ("\n" + cerr if cerr.strip() else "")).strip()
            if ccode != 0:
                return fail("清空输入框失败(code={}): {}".format(ccode, result["clear_output"]), data=result)
            result["cleared_chars"] = n
        else:
            result["clear_output"] = "未在 UI 树中找到含文本的命中节点，未执行清空按键"

    # --- 步骤3：输入内容 ---
    if use_adbkeyboard is None:
        use_adbkeyboard = False  # 默认走原生 input text；上层 Agent 可显式开启 ADBKeyboard
    if use_adbkeyboard:
        cmd_in = f"am broadcast -a ADB_INPUT_TEXT --es msg {adb.shquote(content)}"
        result["input_method"] = "adbkeyboard_broadcast"
    else:
        cmd_in = f"input text {adb.shquote(_escape_input_text(content))}"
        result["input_method"] = "input_text"
    icode, iout, ierr = adb.shell(cmd_in, serial=serial)
    result["output"] = (iout + ("\n" + ierr if ierr.strip() else "")).strip()
    if icode != 0:
        return fail("输入命令失败(code={}): {}".format(icode, result["output"]), data=result)
    if not use_adbkeyboard and any(ord(ch) > 127 for ch in content):
        result["note"] = ("内容包含非 ASCII 字符，原生 `input text` 无法输入中文；"
                          "如输入无效请安装 ADBKeyboard 后以 use_adbkeyboard=True 重试。")
    return ok(result)


def press_back(serial: str | None = None) -> SecResult:
    """发送系统返回键 `input keyevent 4`（KEYCODE_BACK）。"""
    return wrap_call(_press_key, 4, "KEYCODE_BACK", serial)


def press_home(serial: str | None = None) -> SecResult:
    """发送系统 Home 键 `input keyevent 3`（KEYCODE_HOME）。"""
    return wrap_call(_press_key, 3, "KEYCODE_HOME", serial)


def _press_key(keycode: int, name: str, serial: str | None = None) -> SecResult:
    cmd = f"input keyevent {keycode}"
    code, out, err = adb.shell(cmd, serial=serial)
    output = (out + ("\n" + err if err.strip() else "")).strip()
    if code != 0:
        return fail(f"input keyevent {name} 失败(code={code}): {output}")
    return ok({"keycode": keycode, "key_name": name, "command": cmd, "output": output})


def swipe(x1, y1, x2, y2, duration: int = 300, serial: str | None = None) -> SecResult:
    """
    机械滑动：`input swipe x1 y1 x2 y2 duration_ms`。
    :param duration: 按压时长毫秒（默认 300）
    """
    return wrap_call(_swipe, x1, y1, x2, y2, duration, serial)


def _swipe(x1, y1, x2, y2, duration, serial=None) -> SecResult:
    cmd = f"input swipe {int(x1)} {int(y1)} {int(x2)} {int(y2)} {int(duration)}"
    code, out, err = adb.shell(cmd, serial=serial)
    output = (out + ("\n" + err if err.strip() else "")).strip()
    if code != 0:
        return fail(f"input swipe 失败(code={code}): {output}")
    return ok({"from": [int(x1), int(y1)], "to": [int(x2), int(y2)],
               "duration_ms": int(duration), "command": cmd, "output": output})


def tap_text(text, exact: bool = False, index: int = 0,
             serial: str | None = None) -> SecResult:
    """
    按可见文字直接点击（替代「看截图 → 估坐标 → 点 → 再截图」的试错循环）。

    路径：查当前 UI 树（label = text 或 content-desc 兜底）→ 取第 index 个
    命中节点 → `input tap` 其 bounds 中心。与 assert_ui 的 {"tap_text": ...}
    action 同一条底层路径（_find_nodes + _click）。

    :param text:   目标可见文字（非空）
    :param exact:  True=label 全等；默认 False=整串包含
    :param index:  命中多个时取第几个（0 起，按文档序）
    :return data:  {"bounds","center","matched_text","index","count",
                    "via":"uia","node"}
    未命中 / 节点无 bounds / index 越界 -> 如实 fail（data 带 count 与 query），
    错误文本指路：先 wait_for_text 等它出现；Flutter 页面拿不到原生树时改走
    视觉路径（take_screenshot 判读）。本函数**无 OCR 降级**（项目无 OCR 实现），
    不假装能看见看不见的文字。
    """
    return wrap_call(_tap_text, text, exact, index, serial)


def _tap_text(text, exact, index, serial=None) -> SecResult:
    if text is None or str(text) == "":
        return fail("text 不能为空")
    target = str(text)
    try:
        idx = int(index)
    except (TypeError, ValueError):
        return fail(f"index 须为整数，收到: {index!r}")
    if idx < 0:
        return fail(f"index 不能为负数: {idx}")
    r = _find_nodes(target, "exact" if exact else "contains", None, None, None, serial)
    if not r.get("success"):
        return fail(r.get("error") or "查找文本失败", data=r.get("data"))
    data = r.get("data") or {}
    nodes = data.get("nodes") or []
    if not nodes:
        return fail(f"未找到文本 {target!r} 对应的节点（当前 UI 树 count=0）。"
                    "提示：页面可能还没渲染出来——先 wait_for_text 等它出现；"
                    "若该页 uiautomator dump 挂起/为空（Flutter 自绘界面常见），"
                    "改走视觉路径 take_screenshot 判读，本函数不 OCR",
                    data=dict(data, via="uia"))
    if idx >= len(nodes):
        return fail(f"文本 {target!r} 只命中 {len(nodes)} 个节点，取不到第 {idx} 个",
            data=dict(data, via="uia", requested_index=idx))
    node = nodes[idx]
    b = node.get("bounds")
    if not b:
        return fail(f"命中节点无 bounds，无法点击: {node}",
                    data=dict(data, via="uia", node=node))
    res = _click(b, serial)
    if not res.get("success"):
        return res
    res.setdefault("data", {}).update({
        "matched_text": node.get("text") or node.get("content_desc") or "",
        "searched": target, "index": idx, "count": len(nodes),
        "via": "uia", "node": node})
    return res
