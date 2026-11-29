#!/usr/bin/env python3
"""android_offset.py - Android 窗口偏移标定工具
用法: python android_offset.py <window_title> [--probe-xml uiautomator_dump.xml]

用 GetWindowRect 获取窗口位置 + 已知控件 uiautomator 位置反推 OFF_X / OFF_Y。
输出 JSON 供标注偏移使用。

工作流程:
1. 用 win32gui 找到模拟器窗口，获取窗口边框+客户区偏移
2. 如果提供 uiautomator dump XML，解析指定控件的 bounds 坐标
3. 计算 OFF_X / OFF_Y = 窗口客户区起始位置 - 0 (屏幕坐标)

典型偏移:
  Mumu:     OFF_X ~ 8-10, OFF_Y ~ ~88-92 (含标题栏)
  雷电:     OFF_X ~ 0,    OFF_Y ~ ~40-60
  夜神:     OFF_X ~ 8,    OFF_Y ~ ~90-100
"""
import argparse
import json
import os
import sys
import xml.etree.ElementTree as ET

from vulnshot.infra.log import get_logger as _get_logger

_log = _get_logger(__name__)

try:
    import win32gui
    HAS_WIN32 = True
except ImportError:
    HAS_WIN32 = False


def get_window_rect_by_title(title_keyword):
    """通过窗口标题关键词查找窗口并获取位置。

    Args:
        title_keyword: 窗口标题包含的关键词 (如 "Mumu", "雷电", "Nox")

    Returns:
        dict: {
            "hwnd": int,
            "title": str,
            "window_rect": [x, y, w, h],  # 整个窗口(含边框)
            "client_rect": [x, y, w, h],  # 客户区
            "border": {"left": int, "top": int, "right": int, "bottom": int}
        }
    """
    if not HAS_WIN32:
        return {"error": "需要 pywin32 (pip install pywin32)"}

    result = {"hwnd": None, "title": None, "window_rect": None, "client_rect": None, "border": None}
    matches = []

    def enum_callback(hwnd, _):
        try:
            if win32gui.IsWindowVisible(hwnd):
                win_title = win32gui.GetWindowText(hwnd)
                if title_keyword.lower() in win_title.lower():
                    rect = win32gui.GetWindowRect(hwnd)
                    client_rect = win32gui.GetClientRect(hwnd)
                    point_lt = win32gui.ClientToScreen(hwnd, (0, 0))
                    client_screen = (point_lt[0], point_lt[1], client_rect[2], client_rect[3])
                    border = {
                        "left": rect[0],
                        "top": rect[1],
                        "right": rect[2] - rect[0] - client_rect[2],
                        "bottom": rect[3] - rect[1] - client_rect[3]
                    }
                    matches.append({
                        "hwnd": hwnd,
                        "title": win_title,
                        "window_rect": [rect[0], rect[1], rect[2] - rect[0], rect[3] - rect[1]],
                        "client_rect": [client_screen[0], client_screen[1], client_screen[2], client_screen[3]],
                        "border": border,
                        "off_x": point_lt[0] - rect[0],
                        "off_y": point_lt[1] - rect[1],
                    })
        except Exception as _e:
            _log.info('窗口偏标注定数据解析失败' + ": %r", _e)
        return True

    win32gui.EnumWindows(enum_callback, None)

    if not matches:
        return {"error": f"未找到包含 '{title_keyword}' 的可见窗口"}

    result.update(matches[0])
    return result


def parse_uiautomator_bounds(xml_path):
    """解析 uiautomator dump XML，提取所有控件的 bounds 坐标。

    Args:
        xml_path: uiautomator dump 的 XML 文件路径

    Returns:
        list: [{"resource-id": str, "text": str, "class": str, "bounds": [x0,y0,x1,y1]}]
    """
    controls = []
    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
        for node in root.iter("node"):
            bounds_str = node.get("bounds", "")
            if not bounds_str:
                continue
            # 解析 "[x0,y0][x1,y1]" 格式
            try:
                parts = bounds_str.replace("][", ",").strip("[]").split(",")
                x0, y0, x1, y1 = int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3])
            except (ValueError, IndexError):
                _log.debug("跳过无法解析的 bounds: %r", bounds_str)
                continue

            controls.append({
                "resource-id": node.get("resource-id", ""),
                "text": node.get("text", ""),
                "content-desc": node.get("content-desc", ""),
                "class": node.get("class", ""),
                "bounds": [x0, y0, x1, y1]
            })
    except ET.ParseError as e:
        return {"error": f"XML 解析失败: {e}"}

    return controls


def find_control_bounds(controls, resource_id=None, text=None, class_name=None):
    """在控件列表中查找匹配条件的控件。

    Args:
        controls: parse_uiautomator_bounds 的返回值
        resource-id: 按 resource-id 匹配
        text: 按 text 匹配
        class: 按 class 匹配

    Returns:
        dict: {"found": bool, "bounds": [x0,y0,x1,y1] | null}
    """
    for ctrl in controls:
        if resource_id and resource_id in ctrl.get("resource-id", ""):
            return {"found": True, "bounds": ctrl["bounds"]}
        if text and text in ctrl.get("text", ""):
            return {"found": True, "bounds": ctrl["bounds"]}
        if class_name and class_name in ctrl.get("class", ""):
            return {"found": True, "bounds": ctrl["bounds"]}
    return {"found": False, "bounds": None}


def calculate_offset(window_info, device_bounds, screen_bounds):
    """计算最终的标注偏移量。

    Args:
        window_info: get_window_rect_by_title 的返回值
        device_bounds: uiautomator 中控件的设备坐标 [x0,y0,x1,y1]
        screen_bounds: 该控件在屏幕上的实际位置 [x0,y0,x1,y1] (来自截图标注)

    Returns:
        dict: {"off_x": int, "off_y": int, "formula": str}
    """
    off_x = window_info.get("off_x", 0)
    off_y = window_info.get("off_y", 0)

    return {
        "off_x": off_x,
        "off_y": off_y,
        "formula": f"标注坐标 = uiautomator坐标 + ({off_x}, {off_y})",
        "window_border": window_info.get("border", {}),
        "note": "使用方法: bbox=[x0+off_x, y0+off_y, x1+off_x, y1+off_y]"
    }


def main():
    parser = argparse.ArgumentParser(description="Android 模拟器窗口偏移标定")
    parser.add_argument("window_title", help="模拟器窗口标题关键词 (如 'Mumu', '雷电', 'Nox')")
    parser.add_argument("--probe-xml", default=None, help="uiautomator dump XML 路径")
    parser.add_argument("--control-id", default=None, help="查找指定 resource-id 的控件")
    parser.add_argument("--control-text", default=None, help="查找指定 text 的控件")
    parser.add_argument("--control-class", default=None, help="查找指定 class 的控件")
    args = parser.parse_args()

    # 获取窗口信息
    window_info = get_window_rect_by_title(args.window_title)
    if "error" in window_info:
        print(json.dumps({"error": window_info["error"]}, ensure_ascii=False))
        sys.exit(1)

    result = {
        "window": window_info,
        "offset": {
            "off_x": window_info.get("off_x", 0),
            "off_y": window_info.get("off_y", 0),
            "formula": f"标注坐标 = uiautomator坐标 + ({window_info.get('off_x', 0)}, {window_info.get('off_y', 0)})"
        }
    }

    # 如果提供了 uiautomator XML，解析控件信息
    if args.probe_xml and os.path.isfile(args.probe_xml):
        controls = parse_uiautomator_bounds(args.probe_xml)
        if isinstance(controls, dict) and "error" in controls:
            result["controls_error"] = controls["error"]
        else:
            result["controls_count"] = len(controls)
            # 查找指定控件
            if args.control_id or args.control_text or args.control_class:
                found = find_control_bounds(controls, args.control_id, args.control_text, args.control_class)
                result["target_control"] = found
                if found["found"]:
                    # 计算最终偏移
                    offset_calc = calculate_offset(window_info, found["bounds"], None)
                    result["offset_calculation"] = offset_calc

    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
