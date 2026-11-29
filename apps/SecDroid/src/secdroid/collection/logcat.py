# -*- coding: utf-8 -*-
"""
日志采集接口
====================

对外接口：
    get_logcat(incremental, clear=False, serial=None)  增量/全量返回 logcat 原始行
    clear_logcat(serial=None)            清空设备 logcat 缓冲 + 本地缓冲

实现模型（确定性流式采集，T4 · 按 serial 分槽）：
  - 首次调用 get_logcat 时机械启动一条常驻 `adb -s <serial> logcat -v time`
    子进程，后台线程把每一行原始字节解码后追加进该 serial 槽的内存环形缓冲；
  - incremental=True  -> 返回"上次调用之后"新到的行（游标按槽推进）；
    incremental=False -> 返回当前缓冲中的全部行（上限 config.LOGCAT_BUFFER_MAX_LINES）；
  - 设备重连导致流进程死亡时，下一次 get_logcat 会机械重启流进程（懒初始化，
    不是对失败业务的重试）；
  - 所有行原样返回：不解析级别/标签、不匹配关键字、不脱敏。
"""

import subprocess
import threading
import time

from secdroid import config
from secdroid.collection.logcat_buffer import BoundedLogcatBuffer
from secdroid.core import adb, runner
from secdroid.core.logger import get_logger
from secdroid.core.result import SecResult, fail, ok, wrap_call

_log = get_logger("collection.logcat")

# ---------------------------------------------------------------------------
# 模块级状态（T4：{serial: 槽} 字典；多设备各持独立流/缓冲/游标，互不串台）
# ---------------------------------------------------------------------------
_lock = threading.RLock()
_slots: dict[str, dict] = {}   # serial -> 槽状态


def _new_slot(serial: str) -> dict:
    return {
        "process": None,       # logcat 子进程
        "thread": None,        # 读线程
        "buffer": BoundedLogcatBuffer(config.LOGCAT_BUFFER_MAX_LINES),
        "serial_used": serial, # 流进程绑定的设备 serial
        "stream_alive": False,
        "read_error": "",      # 读线程异常（非空表示日志流可能不完整）
    }


def _slot(serial: str) -> dict:
    with _lock:
        st = _slots.get(serial)
        if st is None:
            st = _new_slot(serial)
            _slots[serial] = st
        return st


def _resolve(serial) -> str:
    """解析本次调用的 serial（显式优先；否则走默认解析）。失败抛原异常。"""
    return adb.get_serial(serial)


def _append_line(state, raw_line: bytes) -> None:
    """读线程回调：解码一行并追加进对应槽的有界缓冲（解码阶梯与全局一致）。"""
    text = runner.decode(raw_line)
    state["buffer"].append_line(text)


def _start_stream(state) -> str:
    """
    机械启动 logcat 流进程（绑定 state["serial_used"]）。返回 "" 表示成功；
    否则返回错误描述文本。这不是"业务失败重试"，而是懒初始化。
    """
    adb_path = config.resolve_adb_path()
    if not adb_path:
        return "未找到 adb.exe。请设置环境变量 A2_ADB_PATH。"
    serial = state["serial_used"]

    args = [adb_path, "-s", serial, "logcat", "-v", "time"]
    try:
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                creationflags=runner.creation_flags())
    except Exception as e:
        return f"启动 logcat 进程失败: {type(e).__name__}: {e}"

    def _reader(p, st=state):
        try:
            for raw in iter(p.stdout.readline, b""):
                _append_line(st, raw.rstrip(b"\r\n"))
        except Exception as e:
            # 读线程异常会让流"静默停止"：记录到槽状态，get_logcat 回传，避免误判无日志
            with _lock:
                st["read_error"] = f"{type(e).__name__}: {e}"
            _log.warning("logcat 读线程异常", exc_info=True)
        finally:
            with _lock:
                st["stream_alive"] = False

    t = threading.Thread(target=_reader, args=(proc,), daemon=True)
    t.start()
    with _lock:
        state.update({"process": proc, "thread": t, "stream_alive": True})
    return ""


def _ensure_stream(state) -> str:
    """保证指定 serial 槽的流进程存活；serial 变化时重启。返回 "" 或错误文本。"""
    with _lock:
        proc = state["process"]
        alive = proc is not None and proc.poll() is None and state["stream_alive"]
        if alive:
            return ""
        if proc is not None and proc.poll() is None:
            proc.terminate()
    return _start_stream(state)


# ---------------------------------------------------------------------------
# 1. get_logcat
# ---------------------------------------------------------------------------
def get_logcat(incremental: bool = True, clear: bool = False,
               keywords=None, max_lines: int = 2000,
               max_chars_per_line: int = 400, serial: str | None = None) -> SecResult:
    """
    获取 logcat 原始日志行。

    :param incremental: True=增量（上次调用之后的新行）；False=全量（当前缓冲全部）。
    :param clear:       True=返回前先清空设备 logcat 缓冲与本地缓冲（等价先调
                        clear_logcat()；清空失败则如实 fail，不返回旧数据）。
    :param keywords:    可选；命中任一关键词（大小写不敏感）的行才返回。
    :param max_lines:   返回行数软上限（取最新 N 行），超出截断并标 truncated=true。
    :param max_chars_per_line: 单行超过该长度截断。
    :param serial:      目标设备 serial（None 走默认解析；多设备并发时必传）。
    :return data: {"lines": [原始行...], "count", "total_lines", "truncated",
                   "buffered_total", "stream_alive", "serial"}
    """
    return wrap_call(_get_logcat, incremental, clear, keywords, max_lines,
                     max_chars_per_line, serial)


def _get_logcat(incremental, clear=False, keywords=None, max_lines=2000,
                max_chars_per_line=400, serial=None) -> SecResult:
    try:
        rserial = _resolve(serial)
    except Exception as e:
        return fail(f"无法确定设备序列号: {e}")
    state = _slot(rserial)
    if clear:
        cleared = _clear_logcat(serial=rserial)
        if not cleared["success"]:
            return fail("get_logcat(clear=True) 前置清空失败: {}".format(cleared["error"]))
    err = _ensure_stream(state)
    if err:
        return fail(err)

    with _lock:
        buf = state["buffer"]
        lines = buf.consume(incremental)
        serial_used = state["serial_used"]

    # Token 优化（B3）：关键词过滤 + 行数/单行长度收窄（默认 max_lines=2000 生效）
    total_lines = len(lines)
    truncated = False
    if keywords:
        kws = [k.lower() for k in keywords if k]
        lines = [l for l in lines if any(k in l.lower() for k in kws)]
    try:
        max_lines_n = max(1, int(max_lines))
    except (TypeError, ValueError):
        max_lines_n = 2000
    if len(lines) > max_lines_n:
        lines = lines[-max_lines_n:]
        truncated = True
    try:
        max_chars_n = max(1, int(max_chars_per_line))
    except (TypeError, ValueError):
        max_chars_n = 400
    if max_chars_n and any(len(l) > max_chars_n for l in lines):
        lines = [l[:max_chars_n] for l in lines]

    return ok({
        "lines": lines,
        "count": len(lines),
        "total_lines": total_lines,
        "truncated": truncated,
        "buffered_total": buf.size,
        "stream_alive": True,
        "read_error": state.get("read_error", ""),
        "serial": serial_used,
    })


# ---------------------------------------------------------------------------
# 2. clear_logcat
# ---------------------------------------------------------------------------
def clear_logcat(serial: str | None = None) -> SecResult:
    """
    清空设备侧 logcat 环形缓冲（`logcat -c`）并同步清空该 serial 槽的
    本地内存缓冲与增量游标。
    """
    return wrap_call(_clear_logcat, serial)


def _clear_logcat(serial=None) -> SecResult:
    try:
        rserial = _resolve(serial)
    except Exception as e:
        return fail(f"无法确定设备序列号: {e}")
    code, out, err = adb.shell("logcat -c", serial=rserial)
    output = (out + ("\n" + err if err.strip() else "")).strip()
    if code != 0:
        return fail(f"logcat -c 失败(code={code}): {output}")
    state = _slot(rserial)
    with _lock:
        state["buffer"].clear()
    return ok({"command": "logcat -c", "output": output, "serial": rserial})


# ---------------------------------------------------------------------------
# 敏感信息监控流：logcat 增量轮询 + 关键词标注（时间点 + 上下文）
# ---------------------------------------------------------------------------
DEFAULT_SENSITIVE_KEYWORDS = ("password", "passwd", "token", "secret", "apikey",
                              "api_key", "authorization", "session", "imei",
                              "phone", "idcard", "pin")


def watch_sensitive_logcat(duration: float = 10.0, keywords=None,
                           poll: float = 1.0, serial: str | None = None) -> SecResult:
    return wrap_call(_watch_sensitive_logcat, duration, keywords, poll, serial)


def _watch_sensitive_logcat(duration, keywords, poll, serial=None) -> SecResult:
    try:
        rserial = _resolve(serial)
    except Exception as e:
        return fail(f"无法确定设备序列号: {e}")
    state = _slot(rserial)
    err = _ensure_stream(state)
    if err:
        return fail(err)
    kws = [k.lower() for k in (keywords or DEFAULT_SENSITIVE_KEYWORDS)]
    deadline = time.time() + max(1.0, float(duration))
    flagged, scanned = [], 0
    while time.time() < deadline:
        lc = _get_logcat(incremental=True, serial=rserial)
        if not lc.get("success"):
            return fail("logcat 读取失败: {}".format(lc.get("error")))
        for line in lc["data"].get("lines", []):
            scanned += 1
            low = line.lower()
            hits = [k for k in kws if k in low]
            if hits:
                flagged.append({"keywords": hits, "line": line.strip()[:300]})
        time.sleep(max(0.2, float(poll)))
    return ok({"duration": duration, "scanned_lines": scanned,
               "flagged": flagged, "flagged_count": len(flagged),
               "keywords": kws, "serial": rserial,
               "note": "关键词机械标注，敏感与否由上层判定"})
