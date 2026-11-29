# -*- coding: utf-8 -*-
"""UI 交互与视觉采集路由（S5 拆分自 app.py，路径/行为 1:1 不变）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.core.result import fail
from secdroid.device import ui as m2
from secdroid.server.deps import _call

router = APIRouter()


@router.post("/ui/get_ui_tree", summary="完整原始UI hierarchy XML")
def get_ui_tree(body: dict[str, Any] = Body(default={})):
    """body: {max_chars?, max_nodes?, compact?, serial?, fast_fail?, probe_timeout?}
    （T3 多设备定向，缺省走默认设备；fast_fail 为 uia_dump 挂起探测）"""
    return _call(m2.get_ui_tree, body)


@router.post("/ui/take_screenshot", summary="截图并返回绝对路径")
def take_screenshot(body: dict[str, Any] = Body(default={})):
    """body: {serial?}（T3 多设备定向，缺省走默认设备）"""
    return _call(m2.take_screenshot, body)


@router.post("/ui/click", summary="按bounds中心点点击")
def click(body: dict[str, Any] = Body(default={})):
    """body: {bounds:[x1,y1,x2,y2], serial?}"""
    return _call(m2.click, body)


@router.post("/ui/input_text", summary="点击输入框+清空+输入内容")
def input_text(body: dict[str, Any] = Body(default={})):
    """body: {bounds, content, clear?, use_adbkeyboard?, serial?}"""
    return _call(m2.input_text, body)


@router.post("/ui/press_back", summary="系统返回键")
def press_back(body: dict[str, Any] = Body(default={})):
    """body: {serial?}（T3 多设备定向，缺省走默认设备）"""
    return _call(lambda **_: m2.press_back(), body)


@router.post("/ui/press_home", summary="系统Home键")
def press_home(body: dict[str, Any] = Body(default={})):
    """body: {serial?}（T3 多设备定向，缺省走默认设备）"""
    return _call(lambda **_: m2.press_home(), body)


@router.post("/ui/swipe", summary="滑动")
def swipe(body: dict[str, Any] = Body(default={})):
    """body: {x1,y1,x2,y2,duration?, serial?}"""
    return _call(m2.swipe, body)


@router.post("/ui/gesture_start", summary="分段手势：按下(DOWN)")
def gesture_start(body: dict[str, Any] = Body(default={})):
    """body: {x, y, serial?}；走 input motionevent，设备拒绝时如实 fail（不降级 swipe）"""
    return _call(m2.gesture_start, body)


@router.post("/ui/gesture_move", summary="分段手势：移动并真实停留")
def gesture_move(body: dict[str, Any] = Body(default={})):
    """body: {x, y, hold_ms?, serial?}；hold_ms 为到达后的真实等待（截图/dump 观测窗）"""
    return _call(m2.gesture_move, body)


@router.post("/ui/gesture_end", summary="分段手势：抬起(UP)")
def gesture_end(body: dict[str, Any] = Body(default={})):
    """body: {x?, y?, serial?}；省略 x/y 时在最近一次 start/move 记录的位置 UP"""
    return _call(m2.gesture_end, body)


@router.post("/ui/long_press_drag", summary="长按拖拽（DOWN->逐点MOVE->UP）")
def long_press_drag(body: dict[str, Any] = Body(default={})):
    """body: {path:[[x,y],...], hold_ms?, serial?}
    data: {steps=移动步数, commands=完整命令序列}；任一子步失败如实 fail 并补发 UP"""
    return _call(m2.long_press_drag, body)


@router.post("/ui/wait_for_text", summary="等待文本出现（超时返回fail）")
def wait_for_text(body: dict[str, Any] = Body(default={})):
    """body: {text, exact?, timeout?, interval?, serial?}
    label 兜底约定：text 或 content-desc（Flutter 兼容）；超时不包装成功"""
    return _call(m2.wait_for_text, body)


@router.post("/ui/wait_for_idle", summary="等待界面静止（超时返回fail）")
def wait_for_idle(body: dict[str, Any] = Body(default={})):
    """body: {timeout?, interval?, stable_rounds?, serial?}
    连续 stable_rounds 次 dump 内容一致视为静止；单次 dump 失败会继续重试"""
    return _call(m2.wait_for_idle, body)


@router.post("/ui/find_nodes", summary="按谓词查询当前UI树节点")
def find_nodes(body: dict[str, Any] = Body(default={})):
    """body: {text?, text_match?('contains'|'exact'|'regex'), cls?, clickable?, serial?}
    注：bounds_filter 为 Python 可调用，HTTP 无法传输，仅 SDK 侧可用；
    text_match 传非法值时如实返回参数 error。"""
    return _call(m2.find_nodes, body)


@router.post("/ui/get_node_text", summary="取首个命中节点的完整label")
def get_node_text(body: dict[str, Any] = Body(default={})):
    """body: {text, text_match?, cls?, clickable?, serial?}；未命中/label为空返回 fail"""
    return _call(m2.get_node_text, body)


@router.post("/ui/assert_no_text", summary="断言某文本当前不存在")
def assert_no_text(body: dict[str, Any] = Body(default={})):
    """body: {text, serial?}；存在命中、或拿不到UI树，均返回 fail（绝不拿不到当通过）"""
    return _call(m2.assert_no_text, body)


@router.post("/ui/wait_for", summary="条件等待（仅SDK侧，HTTP无法传谓词）")
def wait_for(body: dict[str, Any] = Body(default={})):
    """HTTP 不传输 Python 谓词对象，本路由恒返回参数 error 并指路：
    等文本用 /ui/wait_for_text，等静止用 /ui/wait_for_idle，自定义谓词请走 SDK：
    secdroid.wait_for(predicate, timeout, interval, description)"""
    return fail("HTTP 无法传输可调用谓词(predicate)；"
                "请改用 /ui/wait_for_text（按文本）或 /ui/wait_for_idle（等静止），"
                "自定义谓词请走 SDK secdroid.wait_for")


@router.post("/ui/tap_text", summary="按可见文字点击（UI树命中节点中心）")
def tap_text(body: dict[str, Any] = Body(default={})):
    """body: {text, exact?, index?, serial?}
    label 兜底（text/content-desc）；未命中/节点无 bounds/越界返回 fail 并指路
    wait_for_text 或视觉路径——本接口无 OCR 降级，不假装看见看不见的文字"""
    return _call(m2.tap_text, body)


@router.post("/ui/dump_flutter_semantics", summary="Flutter渲染层取证（gfxinfo）")
def dump_flutter_semantics(body: dict[str, Any] = Body(default={})):
    """body: {pkg, serial?}
    返回 Total frames rendered 等原始解析值 + 完整 raw + hint，
    用于区分「UI 树为空/挂起」与「App 没画出来」"""
    return _call(m2.dump_flutter_semantics, body)
