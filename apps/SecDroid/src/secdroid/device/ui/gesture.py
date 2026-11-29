# -*- coding: utf-8 -*-
"""ui.gesture — 分段手势（input motionevent DOWN/MOVE/UP，绝不降级 swipe）与多指。

（S6 拆分自 modules/device/ui.py；函数体原样迁移。）
"""
import threading
import time

from secdroid import config
from secdroid.core import adb
from secdroid.core.result import SecResult, fail, ok, wrap_call

_ME_ERROR_MARKS = ("unknown command", "error", "usage", "exception", "failed to")


_gesture_lock = threading.Lock()


_gesture_pos: dict[str, tuple] = {}   # key(str) -> (x, y)


def _gesture_key(serial=None) -> str:
    """手势状态槽 key：显式 serial 优先，其次 config.ADB_SERIAL，都空为默认槽
    （与 frida._slot 同一约定，多设备手势互不串台）。"""
    key = str(serial).strip() if serial and str(serial).strip() else (config.ADB_SERIAL or "")
    return key


def _motionevent(action, x, y, serial=None) -> tuple:
    """执行 `input motionevent <action> <x> <y>` -> (code, output, cmd)。
    output 中出现错误特征即视为设备不支持/命令被拒（由调用方如实 fail）。"""
    cmd = f"input motionevent {action} {int(x)} {int(y)}"
    code, out, err = adb.shell(cmd, serial=serial)
    output = (out + ("\n" + err if err.strip() else "")).strip()
    return code, output, cmd


def _me_rejected(code, output) -> bool:
    """命令被拒判定：退出码非 0，或输出含错误特征（老 input 不认识 motionevent
    时仍退出码 0，只打印 usage——必须看输出）。"""
    if code != 0:
        return True
    low = output.lower()
    return any(m in low for m in _ME_ERROR_MARKS)


def _me_fail(action, code, output, cmd) -> SecResult:
    return fail(
        "input motionevent {} 被拒绝/失败(code={}): {} "
        "（本底座要求设备支持 input motionevent，Android 11+/API 30+；"
        "不支持时如实失败，不降级为 input swipe——swipe 会越过 touch slop，"
        "长按/拖拽不会被框架识别）".format(action, code, output or "无输出"),
        data={"command": cmd, "output": output})


def gesture_start(x, y, serial: str | None = None) -> SecResult:
    """
    分段手势第一段：按下（finger down）。

    :param x, y: 按下坐标（像素，机械取整）
    :return data: {"action":"DOWN","position":[x,y],"command","output"}
    失败（设备不支持 motionevent 等）返回 fail，绝不降级 swipe。
    """
    return wrap_call(_gesture_start, x, y, serial)


def _gesture_start(x, y, serial=None) -> SecResult:
    x, y = int(x), int(y)
    code, output, cmd = _motionevent("DOWN", x, y, serial)
    if _me_rejected(code, output):
        return _me_fail("DOWN", code, output, cmd)
    with _gesture_lock:
        _gesture_pos[_gesture_key(serial)] = (x, y)
    return ok({"action": "DOWN", "position": [x, y], "command": cmd, "output": output})


def gesture_move(x, y, hold_ms: int = 250, serial: str | None = None) -> SecResult:
    """
    分段手势第二段：移动到 (x, y) 并**真实停留** hold_ms 毫秒。

    停留是必需的：它给调用方留出截图 / uiautomator dump 的观测窗（拖动过程中的
    视觉状态往往正是缺陷所在）。停留为真实 time.sleep，不是发完命令立刻返回。

    :param hold_ms: 到达 (x,y) 后的停留毫秒（默认 250）；0 = 不停留
    :return data: {"action":"MOVE","position","hold_ms","command","output"}
    """
    return wrap_call(_gesture_move, x, y, hold_ms, serial)


def _gesture_move(x, y, hold_ms, serial=None) -> SecResult:
    x, y = int(x), int(y)
    hold_ms = int(hold_ms)
    if hold_ms < 0:
        return fail(f"hold_ms 不能为负数: {hold_ms}")
    code, output, cmd = _motionevent("MOVE", x, y, serial)
    if _me_rejected(code, output):
        return _me_fail("MOVE", code, output, cmd)
    with _gesture_lock:
        _gesture_pos[_gesture_key(serial)] = (x, y)
    if hold_ms:
        time.sleep(hold_ms / 1000.0)   # 真实等待：停留窗供截图/dump
    return ok({"action": "MOVE", "position": [x, y], "hold_ms": hold_ms,
               "command": cmd, "output": output})


def gesture_end(x=None, y=None, serial: str | None = None) -> SecResult:
    """
    分段手势第三段：抬起（finger up）。

    :param x, y: 给出坐标 -> 先 MOVE 到该点再 UP（两步都如实上报）；
                 省略 -> 直接在最近一次 gesture_start/gesture_move 记录的位置 UP。
    :return data: {"action":"UP","position":[x,y],"moved":bool,"commands":[...],"outputs":[...]}
    """
    return wrap_call(_gesture_end, x, y, serial)


def _gesture_end(x=None, y=None, serial=None) -> SecResult:
    commands, outputs = [], []
    moved = x is not None or y is not None
    if moved:
        if x is None or y is None:
            return fail(f"x/y 须同时提供（只给了一个坐标）: x={x!r}, y={y!r}")
        xi, yi = int(x), int(y)
    else:
        with _gesture_lock:
            pos = _gesture_pos.get(_gesture_key(serial))
        if pos is None:
            return fail("未提供坐标，且该设备无进行中的手势位置记录"
                        "（请先 gesture_start/gesture_move，或显式传 x,y）")
        xi, yi = pos
    # 即使 MOVE 失败也必须补发 UP，避免设备停留在"按下"状态
    move_code, move_out, move_cmd = 0, "", ""
    if moved:
        move_code, move_out, move_cmd = _motionevent("MOVE", xi, yi, serial)
        commands.append(move_cmd)
        outputs.append(move_out)
    up_code, up_out, up_cmd = _motionevent("UP", xi, yi, serial)
    commands.append(up_cmd)
    outputs.append(up_out)
    up_rejected = _me_rejected(up_code, up_out)
    move_rejected = moved and _me_rejected(move_code, move_out)
    if not (up_rejected or move_rejected):
        with _gesture_lock:
            _gesture_pos.pop(_gesture_key(serial), None)   # 手势已结束，清位置记录
    if up_rejected:
        r = _me_fail("UP", up_code, up_out, up_cmd)
        r["data"] = dict(r.get("data") or {}, position=[xi, yi], moved=moved,
                         commands=commands, outputs=outputs)
        return r
    if move_rejected:
        return fail(f"gesture_end 先置 MOVE 被拒(code={move_code}): {move_out}（UP 已补发）"
                    ,
                    data={"position": [xi, yi], "moved": moved,
                          "commands": commands, "outputs": outputs})
    return ok({"action": "UP", "position": [xi, yi], "moved": moved,
               "commands": commands, "outputs": outputs})


def long_press_drag(path, hold_ms: int = 250, serial: str | None = None) -> SecResult:
    """
    组合糖：长按拖拽全生命周期（按下 -> 逐点移动并停留 -> 抬起）。

    :param path:    [(x1,y1), (x2,y2), ...]；path[0] 为按下点，之后每点一次 MOVE
    :param hold_ms: 每步 MOVE 到达后的停留毫秒（透传 gesture_move）
    :return data: {"steps": 移动步数, "hold_ms", "path",
                   "commands": 完整命令序列, "outputs"}
    steps = len(path) - 1（每对相邻点一步）；commands 便于失败时逐条复现。
    任一子步失败立即返回 fail，并在 data.commands 中带出已执行的命令序列；
    按下后移动失败时会补发 UP 释放指针（released_after_failure 字段如实标注）。
    """
    return wrap_call(_long_press_drag, path, hold_ms, serial)


def _long_press_drag(path, hold_ms, serial=None) -> SecResult:
    if not path or not isinstance(path, (list, tuple)):
        return fail(f"path 须为非空的 [(x,y), ...] 坐标序列，收到: {path!r}")
    hold_ms = int(hold_ms)
    if hold_ms < 0:
        return fail(f"hold_ms 不能为负数: {hold_ms}")
    pts = []
    for i, p in enumerate(path):
        try:
            pts.append((int(p[0]), int(p[1])))
        except (TypeError, ValueError, IndexError, KeyError):
            return fail(f"path[{i}] 不是合法的 (x,y) 坐标: {p!r}")
    commands: list[str] = []
    outputs: list[object] = []
    start = _gesture_start(pts[0][0], pts[0][1], serial)
    commands.append((start.get("data") or {}).get("command", ""))
    if not start["success"]:
        return fail(start["error"], data={"steps": 0, "hold_ms": hold_ms,
                                          "commands": commands, "outputs": outputs,
                                          "failed_at": "gesture_start"})
    steps = 0
    for pt in pts[1:]:
        mv = _gesture_move(pt[0], pt[1], hold_ms, serial)
        commands.append((mv.get("data") or {}).get("command", ""))
        if not mv["success"]:
            # 按下已发生 -> 必须补发 UP，绝不让设备停在"按下"态
            end = _gesture_end(serial=serial)
            commands.extend((end.get("data") or {}).get("commands", []))
            return fail(mv["error"], data={
                "steps": steps, "hold_ms": hold_ms, "path": [list(p) for p in pts],
                "commands": commands, "failed_at": "gesture_move",
                "released_after_failure": bool(end["success"])})
        steps += 1
    end = _gesture_end(serial=serial)
    commands.extend((end.get("data") or {}).get("commands", []))
    if not end["success"]:
        return fail(end["error"], data={
            "steps": steps, "hold_ms": hold_ms, "path": [list(p) for p in pts],
            "commands": commands, "failed_at": "gesture_end"})
    return ok({"steps": steps, "hold_ms": hold_ms, "path": [list(p) for p in pts],
               "commands": commands,
               "outputs": (start.get("data") or {}).get("output", "")})


_MT_SLOT = 47        # ABS_MT_SLOT


_MT_TID = 57         # ABS_MT_TRACKING_ID


_MT_X = 53           # ABS_MT_POSITION_X


_MT_Y = 54           # ABS_MT_POSITION_Y


_MT_CHANNEL_HINT = (
    "当前环境不接收 evdev 多点事件（MuMu 输入走内部通道绕过 evdev）。"
    "双指类交互无法用 adb 自动化验证，请改用：① 真机手指验证；"
    "② 代码走查 + 逻辑推演；③ 若目标模拟器提供官方多指接口/ADB 扩展，"
    "可在此函数内补该通道。**不要重试本函数**。"
)


def _find_touch_device() -> str:
    """找支持 ABS_MT_POSITION_X 的触摸设备节点（多点触控用）。"""
    code, out, _err = adb.shell("getevent -pl", timeout=20)
    if code != 0:
        return ""
    _cur_name, is_touch = "", False
    for line in (out or "").splitlines():
        s = line.strip()
        if s.startswith("name:"):
            _cur_name = s.split(":", 1)[1].strip().strip('"')
        if "ABS_MT_POSITION_X" in s:
            is_touch = True
        if s.startswith("add device") and is_touch:
            return s.split(":")[-1].strip()
        if s.startswith("add device"):
            is_touch = False
    return ""


def _mt_event(dev: str, etype: int, code: int, value: int) -> SecResult:
    r = adb.shell(f"sendevent {dev} {etype} {code} {value}", timeout=10)
    if r[0] != 0:
        return fail("sendevent 失败: {}".format((r[2] or r[1] or "")[:120]))
    return ok({"sent": [etype, code, value]})


def multi_touch(points: list, to: list | None = None, steps: int = 20, hold_ms: int = 0,
                serial: str | None = None, channel: str = "auto") -> SecResult:
    """
    多点触控注入：多个触点同步移动。

    :param points: 触点**起始**位置列表 [[x1,y1],[x2,y2],...]，至少 2 个。
    :param to:     触点**结束**位置列表（与 points 等长）。
                   省略 = 原地不动（仅按下/抬起，用于验证是否识别到多指）。
                   提供时按 steps 线性插值逐步移动——这才是 pinch 的实际语义。
    :param steps:  插值步数（每步发一次 MOVE + SYN，步间 sleep 让被测端采到中间态）
    :param hold_ms: 末态保持毫秒（便于在手指未抬起时截图观测）
    :param channel: "auto"(默认) | "evdev" | "motionevent"
    :return 成功 data: {"channel", "device", "points", "steps", "moved": bool}
            通道不可用 -> fail 且 data.retryable=False（提示改真机/代码走查）

    ⚠️ 见上方「实测环境限制」：MuMu 上大概率返回 retryable=False，这是预期行为。
    """
    if not points or len(points) < 2:
        return fail(f"points 至少需要 2 个触点（多点触控），当前 {len(points or [])} 个")
    if to is not None and len(to) != len(points):
        return fail(f"to 与 points 触点数量必须一致（{len(to)} vs {len(points)}）")
    steps = max(1, int(steps))
    n = len(points)

    if channel in ("auto", "evdev"):
        dev = _find_touch_device()
        if not dev:
            if channel == "evdev":
                return fail("未找到支持 ABS_MT 的触摸设备节点。\n" + _MT_CHANNEL_HINT,
                            data={"retryable": False, "reason": "no_mt_device"})
        else:
            # 按下：逐 slot 发 TRACKING_ID + 初始坐标
            for i, (x, y) in enumerate(points):
                _mt_event(dev, 3, _MT_TID, 500 + i)
                _mt_event(dev, 3, _MT_SLOT, i)
                _mt_event(dev, 3, _MT_X, int(x))
                _mt_event(dev, 3, _MT_Y, int(y))
            _mt_event(dev, 0, 0, 0)
            time.sleep(0.05)
            # 插值移动：points -> to
            if to is not None:
                for s in range(1, steps + 1):
                    t = float(s) / steps
                    for i in range(n):
                        x0, y0 = points[i]
                        x1, y1 = to[i]
                        _mt_event(dev, 3, _MT_SLOT, i)
                        _mt_event(dev, 3, _MT_X, int(round(x0 + (x1 - x0) * t)))
                        _mt_event(dev, 3, _MT_Y, int(round(y0 + (y1 - y0) * t)))
                    _mt_event(dev, 0, 0, 0)
                    time.sleep(0.02)
            if hold_ms:
                time.sleep(hold_ms / 1000.0)
            # 抬起：必须按 slot 递增顺序逐个清 TRACKING_ID（protocol B）
            for i in range(n):
                _mt_event(dev, 3, _MT_SLOT, i)
                _mt_event(dev, 3, _MT_TID, -1)
            _mt_event(dev, 0, 0, 0)
            return ok({"channel": "evdev", "device": dev, "points": n,
                       "steps": steps if to is not None else 0,
                       "moved": to is not None,
                       "note": "已发事件流；若被测端无响应，多为该模拟器绕过 evdev（见 _MT_CHANNEL_HINT）"})
    # channel == motionevent：input 不支持多指，直接如实 fail（不静默降级）
    return fail("input motionevent 不支持多点触控（仅单指）。\n" + _MT_CHANNEL_HINT,
                data={"retryable": False, "reason": "motionevent_single_pointer"})


def pinch(cx: int, cy: int, start_dist: int, end_dist: int, steps: int = 20,
          horizontal: bool = True, hold_ms: int = 0,
          serial: str | None = None, channel: str = "auto") -> SecResult:
    """
    双指捏合缩放糖：把「两指同步内收/外扩」表达成一次 multi_touch。

    :param cx, cy: 捏合中心（设备坐标）
    :param start_dist: 起始两指间距（像素）
    :param end_dist:   结束两指间距；**小于 start_dist = 捏合缩小（zoom out）**，
                      大于 = 张开放大（zoom in）
    :param horizontal: True=两指水平分布（最常见的 pinch 姿态）
    :param steps / hold_ms / channel: 同 multi_touch
    :return 同 multi_touch

    用法：
        pinch(450, 380, 200, 640)  # 从 fit 状态直接双指外扩 → 放大
        pinch(450, 380, 640, 200)  # 从 fit 状态直接双指内捏 → **缩小**（原 bug 场景）
    """
    if end_dist == start_dist:
        return fail("start_dist == end_dist，没有位移")
    # 起始：两指相距 start_dist；结束：相距 end_dist（方向由两者大小决定）
    def _pts(d):
        half = d / 2.0
        if horizontal:
            return [int(cx - half), int(cy)], [int(cx + half), int(cy)]
        return [int(cx), int(cy - half)], [int(cx), int(cy + half)]

    a0, b0 = _pts(start_dist)
    a1, b1 = _pts(end_dist)
    r = multi_touch([a0, b0], to=[a1, b1], steps=steps,
                    hold_ms=hold_ms, serial=serial, channel=channel)
    if r.get("success"):
        r.setdefault("data", {})["pinch"] = {
            "center": [cx, cy], "start_dist": start_dist, "end_dist": end_dist,
            "direction": "zoom_in" if end_dist > start_dist else "zoom_out",
            "path": [[a0, a1], [b0, b1]]}
    return r
