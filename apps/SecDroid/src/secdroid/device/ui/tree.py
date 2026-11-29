# -*- coding: utf-8 -*-
"""ui.tree — UI hierarchy 原始 XML 获取与压缩（uiautomator dump + cat，字节不改）。

（S6 拆分自 modules/device/ui.py；函数体原样迁移。）
"""
import xml.etree.ElementTree as ET

from secdroid import config
from secdroid.core import adb
from secdroid.core.result import SecResult, fail, ok, wrap_call


def get_ui_tree(max_chars: int = 20000, max_nodes: int = 0, compact: bool = False,
                serial: str | None = None, fast_fail: bool = True, probe_timeout: int = 8) -> SecResult:
    """
    返回当前窗口 UI hierarchy XML。

    :param max_chars: xml 字符数上限（默认 20000），超出截断并标 xml_truncated=true
                      （截断处对齐最近的 </node> 闭合并补 </hierarchy>，尾部节点丢失）。
    :param max_nodes: 节点数上限（0=不限），超限时同样截断。
    :param compact:   True=移除无 bounds、clickable!=true 且无 text 的纯布局叶子节点，缩小体积。
    :param fast_fail: True=先用极短超时探测 dump 是否会挂住；挂住立即返回 retryable=False
                      的明确错误，不再等满 ADB_SLOW_TIMEOUT（2026-10-05 新增，默认开启）。
    :param probe_timeout: fast_fail 探测阶段的超时秒数（默认 8）。
    成功返回不再包含 dump_output（adb stderr 噪声）；失败时错误详情在 error 文本中。

    执行序列（确定性）：
      1. adb shell uiautomator dump /sdcard/window_dump.xml
      2. adb exec-out cat /sdcard/window_dump.xml  -> 原始 XML 文本
    :return data: {"xml": 原始XML, "device_path": 设备上的路径, "xml_length": 字符数}
    """
    return wrap_call(_get_ui_tree, max_chars, max_nodes, compact, serial, fast_fail, probe_timeout)


def _get_ui_tree(max_chars=20000, max_nodes=0, compact=False, serial=None,
                 fast_fail=True, probe_timeout=8) -> SecResult:
    config.ensure_dirs()

    # 2026-10-05 新增：挂起快速探测。
    # 实测：Flutter / 自绘界面上 `uiautomator dump` 不是「快速返回空」，而是**挂住到超时**
    # （MuMu 12 上直接被 SIGTERM）。原实现会白等满 ADB_SLOW_TIMEOUT，让 Agent 误判成
    # "App 没渲染"。这里先用极短超时探一次，挂住就立刻返回 retryable=False 明确报错。
    if fast_fail:
        probe_path = "/sdcard/_a2_probe.xml"
        try:
            pcode, pout, _perr = adb.shell(
                f"timeout {max(2, int(probe_timeout))} uiautomator dump --compressed {probe_path}",
                timeout=max(4, int(probe_timeout) + 4), serial=serial)
        except Exception as e:  # 探测本身异常不阻塞主流程
            # _perr 必须与 pcode/pout 一起补上：只补前两个会让下面的
            # `_perr or ""` 抛 UnboundLocalError（异常处理反而自己崩）。
            # 实测触发条件：无 state=device 设备时 adb.shell 直接抛 RuntimeError。
            pcode, pout, _perr = -1, str(e), ""
        blob = (pout or "") + (_perr or "")
        hung = (pcode in (124, 137, -9, -6)) or ("timeout" in blob.lower() and "dump" in blob.lower())
        if hung:
            return fail(
                "uiautomator dump 在本机挂起（大概率是 Flutter/自绘界面无原生无障碍树）。"
                "请改用视觉路径（take_screenshot + 像素/OCR 判定），不要重试本函数。"
                "如需 Flutter 渲染证据，可用 dumpsys gfxinfo <pkg> 看 Total frames rendered。",
                data={"hint": "uia_dump_hung", "retryable": False,
                      "probe_code": pcode, "probe_out": (pout or "")[:200]})

    code1, out1, err1 = adb.shell(f"uiautomator dump {config.UI_DUMP_DEVICE_PATH}",
                                  timeout=config.ADB_SLOW_TIMEOUT, serial=serial)
    dump_output = (out1 + ("\n" + err1 if err1.strip() else "")).strip()
    code2, xml_text, err2 = adb.exec_out(f"cat {config.UI_DUMP_DEVICE_PATH}",
                                         timeout=config.ADB_SLOW_TIMEOUT, serial=serial)
    if code2 != 0 or not xml_text.strip():
        # 产物也拿不到才算真失败（uiautomator 崩溃但已写出文件的情况按产物返回）
        return fail("uiautomator dump 失败(code={}) 且 dump 文件不可读: {} {}"
                    "（常见原因：界面动画未静止/WebView 无障碍树未加载）"
                    .format(code1, dump_output[:200], (err2 or "").strip()[:120]),
                    data={"dump_error": dump_output})
    # Android 14/15 已知怪癖：uiautomator dump 写完文件后进程段错误退出(rc=139)，
    # 产物有效 -> 如实标注后按产物返回（不静默：note 里带原始退出码）
    note = ""
    if code1 != 0:
        if xml_text.lstrip().startswith(("<?xml", "<hierarchy")):
            note = (f"uiautomator 退出码 {code1}（Segmentation fault，Android 14/15 已知问题）"
                    "但 dump 产物有效，已按产物返回")
        else:
            return fail(f"uiautomator dump 失败(code={code1}) 且产物非 UI hierarchy: {dump_output[:200]}"
                        ,
                        data={"dump_output": dump_output})
    # Token 优化（B2）：compact 压缩 -> 节点数上限 -> 字符数上限；成功路径无 dump_output
    node_count = xml_text.count("<node ")
    if compact:
        xml_text, compact_note = _compact_ui_xml(xml_text)
        if compact_note:
            note = (note + "；" if note else "") + compact_note
    try:
        max_nodes_n = max(0, int(max_nodes))
    except (TypeError, ValueError):
        max_nodes_n = 0
    if max_nodes_n and node_count > max_nodes_n:
        idx = _find_node_boundary(xml_text, max_nodes_n)
        xml_text = xml_text[:idx] + "</hierarchy>"
        note = (note + "；" if note else "") + f"节点数 {node_count} 超上限 {max_nodes_n}，已截断"
    try:
        max_chars_n = max(1, int(max_chars))
    except (TypeError, ValueError):
        max_chars_n = 20000
    xml_truncated = False
    if max_chars_n and len(xml_text) > max_chars_n:
        xml_text = _truncate_xml(xml_text, max_chars_n)
        xml_truncated = True
        note = (note + "；" if note else "") + f"xml 超过 {max_chars_n} 字符，已截断"
    return ok({"xml": xml_text, "device_path": config.UI_DUMP_DEVICE_PATH,
               "xml_length": len(xml_text), "node_count": node_count,
               "xml_truncated": xml_truncated, "note": note})


def _compact_ui_xml(xml_text: str):
    """移除无 bounds、clickable!=true 且无 text 的纯布局叶子节点；解析失败原样返回。"""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return xml_text, ""
    parents = {c: p for p in root.iter() for c in p}
    removed = 0
    for el in list(root.iter()):
        if el is root or len(el):  # 只删叶子
            continue
        if el.get("text") or el.get("content-desc"):
            continue
        if el.get("clickable") == "true":
            continue
        cls = el.get("class", "")
        if "EditText" in cls or "WebView" in cls:
            continue
        p = parents.get(el)
        if p is not None:
            p.remove(el)
            removed += 1
    if not removed:
        return xml_text, ""
    return ET.tostring(root, encoding="unicode"), f"compact 移除 {removed} 个纯布局叶子节点"


def _find_node_boundary(xml_text: str, n: int) -> int:
    """返回第 n 个 </node> 闭合之后的位置（找不到则原样返回长度）。"""
    tag = "</node>"
    pos, count = -1, 0
    idx = xml_text.find(tag)
    while idx != -1:
        count += 1
        pos = idx + len(tag)
        if count >= n:
            return pos
        idx = xml_text.find(tag, pos)
    return len(xml_text)


def _truncate_xml(xml_text: str, limit: int) -> str:
    cut = xml_text[:limit]
    idx = cut.rfind("</node>")
    if idx != -1:
        cut = cut[:idx + len("</node>")]
    if cut.count("<hierarchy") and not cut.rstrip().endswith("</hierarchy>"):
        cut += "</hierarchy>"
    return cut


def _get_ui_tree_raw(serial: str | None = None) -> tuple:
    """内部：重新执行 uiautomator dump + cat，返回 (code, xml_text, err)。"""
    c1, o1, e1 = adb.shell(f"uiautomator dump {config.UI_DUMP_DEVICE_PATH}",
                           timeout=config.ADB_SLOW_TIMEOUT, serial=serial)
    if c1 != 0:
        return c1, "", (o1 + e1)
    c2, o2, e2 = adb.exec_out(f"cat {config.UI_DUMP_DEVICE_PATH}",
                              timeout=config.ADB_SLOW_TIMEOUT, serial=serial)
    return c2, o2, e2
