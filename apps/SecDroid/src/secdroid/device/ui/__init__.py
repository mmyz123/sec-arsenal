# -*- coding: utf-8 -*-
"""
UI 交互与视觉采集（A2 核心观测面）—— S6 由单文件 ui.py 拆分为子包。

对外接口（全部返回统一标准结构 {"success","data","error"}）：
    get_ui_tree() / take_screenshot() / click() / input_text() /
    press_back() / press_home() / swipe() /
    gesture_start/move/end() / long_press_drag() / multi_touch() / pinch() /
    wait_for() / wait_for_text() / wait_for_idle() /
    find_nodes() / get_node_text() / assert_no_text() / tap_text() /
    snapshot_delta() / assert_ui() / dump_flutter_semantics()

设计要点与拆分前一致（详见各子模块 docstring）：
  - get_ui_tree 字节不改；take_screenshot 走二进制通道；
  - input_text 确定性清空；中文走 ADBKeyboard；
  - 分段手势 motionevent 绝不降级 swipe；超时一律 fail；
  - label = (text or "") or (content-desc "")，整串 contains。

兼容性（测试与调用方依赖的同对象直出）：
  - `adb` / `time` 模块对象原样暴露：mock.patch.object(ui.adb, "shell")、
    mock.patch.object(ui.time, "sleep") 仍然生效；
  - `_gesture_pos` 与 gesture 模块共享同一 dict 对象（.clear() 语义保留）；
  - tests 在包级 patch `ui.get_ui_tree`：waits/nodes 内部经 `_ui.get_ui_tree()`
    包级转调，patch 对所有等待/查询路径可见。
"""

import time  # noqa: F401  # 测试 mock.patch.object(ui.time, "sleep") 依赖

from secdroid.core import adb  # noqa: F401  # 测试 mock.patch.object(ui.adb, "shell") 依赖

from .assertion import assert_ui
from .flutter import dump_flutter_semantics
from .gesture import (  # noqa: F401
    _gesture_pos,
    gesture_end,
    gesture_move,
    gesture_start,
    long_press_drag,
    multi_touch,
    pinch,
)
from .input import (
    click,
    input_text,
    press_back,
    press_home,
    swipe,
    tap_text,
)
from .nodes import assert_no_text, find_nodes, get_node_text
from .screenshot import snapshot_delta, take_screenshot
from .tree import get_ui_tree
from .waits import wait_for, wait_for_idle, wait_for_text

__all__ = [
    "assert_no_text",
    "assert_ui",
    "click",
    "dump_flutter_semantics",
    "find_nodes",
    "gesture_end",
    "gesture_move",
    "gesture_start",
    "get_node_text",
    "get_ui_tree",
    "input_text",
    "long_press_drag",
    "multi_touch",
    "pinch",
    "press_back",
    "press_home",
    "snapshot_delta",
    "swipe",
    "take_screenshot",
    "tap_text",
    "wait_for",
    "wait_for_idle",
    "wait_for_text",
]
