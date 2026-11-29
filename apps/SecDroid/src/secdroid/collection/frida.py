# -*- coding: utf-8 -*-
"""
Frida 动态运行时接口（完全由上层 Agent 控制）
====================================================

对外接口：
    frida_exec_script(package_name, js_script, ...) 附加/孵化进程并执行 Agent 下发的 JS
    frida_stop()                                    关闭 Frida 会话
    frida_get_logs(clear=False)                     拉取脚本运行期间新产生的日志
    frida_status()                                  查看当前会话状态

强制定位（与需求书逐字对应）：
  - 底层不内置任何 hook 脚本。js_script 一字不改地交给 Frida 引擎执行；
  - 本层不生成任何测试思路、不判断 hook 结果；只负责：附加/孵化 -> 加载脚本 ->
    收集 console.log / send() 消息 -> 原样返回；
  - 附加失败（进程未运行）时不自动改用 spawn —— 该决策属于上层 Agent。

会话模型（简单确定，方便 Agent 编排）：
  - 同一时刻只保留一个 session + 一个 script；
  - 再次调用 frida_exec_script 时：卸载旧脚本 -> 在同一会话上加载新脚本；
    若目标包名与会话不符则报错，要求先 frida_stop()；
  - spawn=True 时孵化进程并 resume，pid 记录在返回值中；frida_stop 只断会话，
    不杀进程（是否杀进程由上层决定）。
"""

import threading
import time

from secdroid import config
from secdroid.core import adb
from secdroid.core.logger import get_logger
from secdroid.core.result import SecResult, fail, ok, wrap_call

_log = get_logger("collection.frida")

# ---------------------------------------------------------------------------
# 模块级会话状态（T4 · 按 serial 分槽隔离，多设备并发不串台）
# ---------------------------------------------------------------------------
# 槽位 key = 显式 serial 或 config.ADB_SERIAL；两者皆空时落到默认槽 ""（原单设备语义）。
# 每个槽有自己的锁与日志缓冲：
#   st["_lock"]     保护该槽的会话状态（session/package/pid 等）；
#   st["_log_lock"] 仅保护该槽的日志缓冲列表。
# 关键：frida 在 attach/load 期间会触发 message/log 回调，回调只碰 _log_lock；
# 若回调去抢 _lock 会与 _exec_script 持有的 _lock 死锁（曾导致 load 卡死）。
_slots_lock = threading.RLock()


def _new_slot(key: str) -> dict:
    return {
        "_key": key,           # 槽位对应的 serial（"" = 默认槽）
        "_lock": threading.RLock(),
        "_log_lock": threading.RLock(),
        "device": None,        # frida.core.Device
        "session": None,       # frida.core.Session
        "script": None,        # frida.core.Script
        "package": "",         # 当前附加的包名
        "pid": 0,              # 当前进程 pid
        "spawned": False,      # 当前进程是否由本层孵化
        "logs": [],            # 收集的日志 [{"ts","kind","payload"}]
        "loaded": False,       # 当前 script 是否已加载
    }


_state = _new_slot("")   # 默认槽（serial=None 且 A2_SERIAL 未配置时的旧路径）
_slots = {"": _state}


def _slot(serial=None) -> dict:
    """取 serial 对应的会话槽（不存在则创建）。serial 优先，其次 config.ADB_SERIAL，
    都为空返回默认槽——与旧单设备语义一一对应。"""
    key = str(serial).strip() if serial and str(serial).strip() else (config.ADB_SERIAL or "")
    if not key:
        return _state
    with _slots_lock:
        st = _slots.get(key)
        if st is None:
            st = _new_slot(key)
            _slots[key] = st
        return st


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------
def _get_frida():
    """延迟 import frida（未安装时给出明确 error，而不是让 import 崩掉整个服务）。"""
    try:
        import frida  # noqa: PLC0415
        return frida, ""
    except ImportError as e:
        return None, f"frida 模块未安装（pip install frida），原始错误: {e}"


def _ensure_adb_forward(serial=None):
    """幂等兜底：确保宿主 tcp:27042 -> 设备 tcp:27042 的转发存在（T4：按 serial 定向）。

    说明：frida-server 以 -D 在设备端监听 27042，frida 客户端经 TCP 通道 attach 注入
    必须依赖这条转发。该转发会在 `adb kill-server`/重连后丢失，本函数在每次取设备时
    机械重试一次（best-effort，失败不报错——纯管线动作，不属于"自主智能行为"）。
    """
    try:
        adb.host_cmd(["forward", "tcp:27042", "tcp:27042"], timeout=15,
                     serial=serial if serial else None)
    except Exception as e:
        # best-effort 转发：失败不抛错，但记录日志便于排查 attach 失败
        _log.warning("adb forward tcp:27042 失败（Frida attach 可能受影响）: %s", e)


def _get_device(frida, serial=None):
    """机械选择 Frida 设备（T4：serial 透传；emulator 走 adb 传输 get_usb_device）。"""
    _ensure_adb_forward(serial)
    s = str(serial or "").strip() or config.ADB_SERIAL
    if s:
        dev = frida.get_device(s, timeout=config.FRIDA_DEVICE_TIMEOUT)
    else:
        dev = frida.get_usb_device(timeout=config.FRIDA_DEVICE_TIMEOUT)
    return dev


def _adb_pidof(pkg: str, serial=None) -> int:
    """经 adb 取目标包的主 pid（MuMu 等 frida 按包名枚举不到进程时的回退手段）。

    返回首个有效 pid，找不到返回 0。失败静默返回 0（调用方据此判定回退失败）。
    """
    try:
        code, out, _ = adb.shell(f"pidof -s {adb.shquote(pkg)}", timeout=10,
                                serial=serial if serial else None)
        if code != 0:
            return 0
        for tok in (out or "").split():
            try:
                return int(tok)
            except ValueError:
                continue
    except Exception:
        return 0
    return 0


def _on_message(state, kind, payload):
    """统一日志收集：console.log -> kind='log'；send() -> kind='send'；异常 -> kind='error'。"""
    with state["_log_lock"]:
        if len(state["logs"]) < config.FRIDA_MAX_LOGS * 4:  # 内存保护上限（4 倍返回截断线）
            state["logs"].append({"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "kind": kind,
                                  "payload": payload})


def _make_script_callbacks(state):
    frida = _get_frida()[0]

    def on_message(message, data):
        # message 形如 {"type":"send","payload":...} / {"type":"error","description":...,"stack":...}
        mtype = message.get("type", "unknown") if isinstance(message, dict) else "unknown"
        if mtype == "send":
            _on_message(state, "send", message.get("payload"))
        elif mtype == "error":
            _on_message(state, "error", {"description": message.get("description"),
                                         "stack": message.get("stack")})
        else:
            _on_message(state, mtype, message)

    def on_log(level, text):
        _on_message(state, "log", f"[{level}] {text}")

    return frida, on_message, on_log


def _drain_logs(state):
    """取出并清空指定槽的日志缓冲（返回副本）。"""
    with state["_log_lock"]:
        logs = state["logs"]
        state["logs"] = []
        return logs


# ---------------------------------------------------------------------------
# 1. frida_exec_script
# ---------------------------------------------------------------------------
def frida_exec_script(package_name: str, js_script: str, spawn: bool = False,
                      wait_seconds: float | None = None, serial: str | None = None) -> SecResult:
    """
    附加（或孵化）目标进程，加载并执行上层 Agent 下发的 JS 脚本。

    :param package_name:  目标应用包名
    :param js_script:     Agent 编写的 Frida JS 源码（本层一字不改地交给引擎）
    :param spawn:         False（默认）= attach 已运行进程；True = spawn 孵化并 resume
    :param wait_seconds:  加载后等待/收集日志的秒数（默认 config.FRIDA_WAIT_SECS=8）。
                          等待结束后脚本继续在后台运行，后续日志用 frida_get_logs() 拉。
    :param serial:        目标设备 serial（None 走默认解析；多设备并发时必传）。
    :return data: {"pid","spawned","wait_seconds","logs","truncated","script_loaded","package","serial"}
    """
    return wrap_call(_exec_script, package_name, js_script, spawn, wait_seconds, serial)


def _exec_script(package_name, js_script, spawn, wait_seconds, serial=None) -> SecResult:
    frida, err = _get_frida()
    if frida is None:
        return fail(err)
    if not js_script or not str(js_script).strip():
        return fail("js_script 不能为空（本层不内置任何 hook 脚本，必须由上层 Agent 下发）")
    if not package_name or not str(package_name).strip():
        return fail("package_name 不能为空")

    wait_seconds = config.FRIDA_WAIT_SECS if wait_seconds is None else float(wait_seconds)
    state = _slot(serial)
    state_lock = state["_lock"]

    with state_lock:
        # --- 设备 ---
        try:
            if state["device"] is None:
                state["device"] = _get_device(frida, state["_key"] or serial)
            device = state["device"]
        except Exception as e:
            return fail(f"连接 Frida 设备失败: {e}（请确认模拟器内已运行 frida-server，"
                        "默认端口 27042；多设备时请显式传 serial）")

        # --- 会话冲突检查（状态错配直接报错，不自动清理） ---
        if state["session"] is not None and state["package"] != package_name.strip():
            return fail("当前 Frida 会话附加的是 {}，与目标 {} 不一致。请先调用 frida_stop()。"
                        .format(state["package"], package_name))

        # --- 卸载旧脚本（同一包名下的脚本替换） ---
        _unload_previous_script(state)

        # --- attach 或 spawn（按参数机械分支，不做自动回退） ---
        attach_err = _attach_or_spawn(state, device, package_name, spawn)
        if attach_err:
            return attach_err

        # --- 加载脚本 ---
        load_err = _load_script(state, js_script)
        if load_err:
            return load_err
        # 脚本已加载、状态已落盘；释放锁，避免下面等待期间阻塞 frida_status/frida_get_logs
    # === with state_lock 结束 ===

    # --- 日志窗口收集（锁外等待，不阻塞其它读锁接口）---
    time.sleep(max(0.0, wait_seconds))
    with state_lock:
        return ok(_collect_run_report(state, wait_seconds))


def _unload_previous_script(state):
    """卸载同包名下旧脚本；失败只记录不阻断（否则旧 hook 可能残留）。"""
    if state["script"] is None:
        return
    try:
        state["script"].unload()
    except Exception as e:
        _log.warning("Frida 旧脚本卸载失败: %s", e)
    state["script"] = None
    state["loaded"] = False


def _attach_or_spawn(state, device, package_name, spawn):
    """按 spawn 参数机械 attach/spawn 并落盘会话状态；失败返回 fail(...) 结果。"""
    pkg = package_name.strip()
    try:
        if spawn:
            if state["session"] is None:
                pid = device.spawn([pkg])
                session = device.attach(pid)
                device.resume(pid)
                state["session"] = session
                state["package"] = pkg
                state["pid"] = pid
                state["spawned"] = True
        elif state["session"] is None:
            # 优先按包名 attach（原生 AOSP / 大多数设备路径）；
            # 若 frida 按包名枚举不到进程（MuMu 等模拟器上 enumerate_processes
            # 只给 pid、不给包名），则回退到「adb pidof 取 pid 再 attach」，
            # 否则 attach 模式在 MuMu 上必然全军覆没。
            session = None
            pid = 0
            try:
                session = device.attach(pkg)
            except Exception:
                pid = _adb_pidof(pkg, state["_key"])
                if pid:
                    session = device.attach(pid)
            if session is None:
                raise RuntimeError("frida 按包名与按 pid 均无法 attach（进程未运行？）")
            state["session"] = session
            state["package"] = pkg
            state["pid"] = pid
            state["spawned"] = False
    except Exception as e:
        _reset_state(state)
        return fail("{} 失败: {}（spawn=False 且进程未运行时会报错，如需孵化请传 spawn=True；"
                    "另请确认 frida-server 版本与 pip frida 版本一致）"
                    .format("spawn" if spawn else "attach", e))
    return None


def _load_script(state, js_script):
    """创建并加载脚本，回调绑定消息/日志；失败返回 fail(...) 结果并附已收集日志。"""
    try:
        _, on_message_cb, on_log_cb = _make_script_callbacks(state)
        script = state["session"].create_script(str(js_script))
        script.on("message", on_message_cb)
        if hasattr(script, "set_log_handler"):
            script.set_log_handler(on_log_cb)
        script.load()
        state["script"] = script
        state["loaded"] = True
    except Exception as e:
        return fail(f"脚本加载失败（JS 语法错误或运行时异常）: {e}",
                    data={"logs": _drain_logs(state)})
    return None


def _collect_run_report(state, wait_seconds):
    """汇总一次执行结果（需在 state_lock 内调用，保证日志与状态一致）。"""
    logs = _drain_logs(state)
    truncated = len(logs) > config.FRIDA_MAX_LOGS
    return {
        "package": state["package"],
        "pid": state["pid"],
        "spawned": state["spawned"],
        "script_loaded": True,
        "wait_seconds": wait_seconds,
        "logs": logs[: config.FRIDA_MAX_LOGS],
        "truncated": truncated,
        "log_count": len(logs),
        "serial": state["_key"],
    }


# ---------------------------------------------------------------------------
# 2. frida_stop
# ---------------------------------------------------------------------------
def frida_stop(serial: str | None = None) -> SecResult:
    """关闭 Frida 会话：卸载脚本 + detach。不杀进程（spawn 出的进程是否保留由上层决定）。"""
    return wrap_call(_frida_stop, serial)


def _frida_stop(serial=None) -> SecResult:
    state = _slot(serial)
    with state["_lock"]:
        if state["session"] is None and state["script"] is None:
            return ok({"detached": False, "note": "当前无 Frida 会话", "serial": state["_key"]})
        had_script = state["script"] is not None
        errors = []
        if state["script"] is not None:
            try:
                state["script"].unload()
            except Exception as e:
                errors.append(f"unload: {e}")
        if state["session"] is not None:
            try:
                state["session"].detach()
            except Exception as e:
                errors.append(f"detach: {e}")
        result = {"detached": True, "had_script": had_script,
                  "package": state["package"], "pid": state["pid"],
                  "spawned_process_left_running": state["spawned"], "errors": errors,
                  "serial": state["_key"]}
        _reset_state(state)
        return ok(result)


def _reset_state(state):
    state.update({"device": None, "session": None, "script": None, "package": "",
                  "pid": 0, "spawned": False, "logs": [], "loaded": False})


# ---------------------------------------------------------------------------
# 3. frida_get_logs / frida_status（辅助采集接口）
# ---------------------------------------------------------------------------
def frida_get_logs(clear: bool = False, serial: str | None = None) -> SecResult:
    """
    拉取脚本运行期间累积的日志（console.log / send / error 原样返回）。
    :param clear: True=读取后清空缓冲（增量语义）；False=只读不清。
    :param serial: 目标设备 serial（None 走默认槽）。
    """
    return wrap_call(_frida_get_logs, clear, serial)


def _frida_get_logs(clear, serial=None) -> SecResult:
    state = _slot(serial)
    with state["_lock"]:
        logs = list(state["logs"])
        if clear:
            state["logs"] = []
        session_alive = state["session"] is not None
    truncated = len(logs) > config.FRIDA_MAX_LOGS
    return ok({"logs": logs[: config.FRIDA_MAX_LOGS], "truncated": truncated,
               "log_count": len(logs), "cleared": bool(clear),
               "session_alive": session_alive, "serial": state["_key"]})


def frida_status(serial: str | None = None) -> SecResult:
    """机械查看会话状态（不接触设备，仅进程内状态；按 serial 槽位读取）。"""
    state = _slot(serial)
    with state["_lock"]:
        return ok({"session_alive": state["session"] is not None,
                   "script_loaded": state["loaded"],
                   "package": state["package"], "pid": state["pid"],
                   "spawned": state["spawned"], "buffered_logs": len(state["logs"]),
                   "serial": state["_key"]})
