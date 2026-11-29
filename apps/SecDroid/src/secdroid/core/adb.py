# -*- coding: utf-8 -*-
"""
ADB 命令执行器
==============

在 core.runner 之上封装 ADB 专属的三件事：

  1. 设备选择：根据 config.ADB_SERIAL（或"当前仅有一台设备"自动锁定）生成
     `adb [-s serial] ...` 基础参数。多台设备且未指定序列号时直接报错，
     绝不猜设备——猜错设备就是灾难。
  2. shell 命令构造：把多个 token 机械拼接成一条设备端 shell 命令字符串，
     含空格/特殊字符的 token 自动加单引号（POSIX sh 转义）。
  3. root 权限：按 config.ROOT_MODE 机械拼接
       direct -> 原样执行（模拟器 adb 已是 root）
       su     -> su -c '<整条命令>'

约定：
  - 所有"读数据"（cat/dumpsys/screencap/...）走 exec_out()（adb exec-out，
    二进制安全，无 CRLF 改写）；所有"动作命令"（am/input/pm/...）走 shell()。
  - 本层不解析、不判断命令输出，原样带回。
"""

import time

from secdroid import config
from secdroid.core import runner
from secdroid.core.logger import get_logger

_log = get_logger("adb")


# ---------------------------------------------------------------------------
# 设备序列号管理
# ---------------------------------------------------------------------------
# 按 key 的解析缓存：key="" 为「默认解析」（无显式 serial 时的 get_serial 结果），
# 显式传入 serial 的调用不走缓存（直接使用），避免多设备下互相覆盖。
_serial_cache: dict = {}
_scan_cache = {"expire": 0.0}  # 端口扫描失败后的负缓存（避免每次 get_serial 都慢扫）

# 无在线设备时尝试 adb connect 的常见模拟器端口（C3；MuMu 6.0/12 的可用 adb 口=16384、
# 内部桥=16301(offline)，雷电/夜神/标准模拟器端口见 config.EMULATOR_DEFAULT_PORTS）
_SCAN_PORTS = (16384, 16301, 7555, 5555, 5554, 62001)


def refresh_serial() -> None:
    """清空设备序列号缓存（设备热插拔后可调用）。"""
    _serial_cache.clear()
    _scan_cache["expire"] = 0.0


def device_list() -> list:
    """
    执行 `adb devices -l` 并机械解析，返回原始设备列表：
        [{"serial": "...", "state": "device|offline|...", "model": "...", "raw": "整行"}]
    不做任何过滤，offline 设备也原样返回。
    """
    adb = config.resolve_adb_path()
    if not adb:
        raise RuntimeError("未找到 adb.exe。请设置环境变量 A2_ADB_PATH 指向 adb.exe 绝对路径。")
    code, out, err = runner.run_text([adb, "devices", "-l"])
    if code != 0:
        raise RuntimeError(f"adb devices 执行失败(code={code}): {err.strip() or out.strip()}")

    devices = []
    for line in out.splitlines()[1:]:  # 第一行是 "List of devices attached"
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        item = {"serial": parts[0] if parts else "", "state": parts[1] if len(parts) > 1 else "", "model": "", "raw": line}
        for p in parts:
            if p.startswith("model:"):
                item["model"] = p.split(":", 1)[1]
        devices.append(item)
    return devices


def _probe_connect_ports(host: str = "127.0.0.1") -> str:
    """无在线设备时机械扫描常见模拟器端口：逐个 `adb connect host:port` 后复查
    device_list，命中唯一在线设备即返回其 serial（C3）；全失败返回 ""。
    带 15 秒负缓存：扫描失败后短时间内直接返回 ""，避免每条 adb 命令都被拖慢。"""
    now = time.time()
    if now < _scan_cache["expire"]:
        return ""
    adb = config.resolve_adb_path()
    if not adb:
        return ""
    ports = list(_SCAN_PORTS)
    for p in sorted(set(config.EMULATOR_DEFAULT_PORTS.values())):
        if p not in ports:
            ports.append(p)
    for p in ports:
        target = f"{host}:{p}"
        try:
            runner.run_text([adb, "connect", target], timeout=10)
            online = [d["serial"] for d in device_list() if d["state"] == "device"]
        except RuntimeError:
            online = []
        if len(online) == 1:
            return online[0]
        if len(online) > 1:
            return ""  # 多台在线交给上层报错并列出 serial，不猜测
    _scan_cache["expire"] = time.time() + 15
    return ""


def get_serial(explicit: str | None = None) -> str:
    """
    确定本次使用的设备序列号（T1 · per-call serial 透传）：
      0. explicit 显式给出 -> 直接返回（多设备并发时各调用方自带 serial，
         不读缓存、不猜设备）；
      1. config.ADB_SERIAL 默认值 -> 直接使用；
      2. 否则查询 adb devices：恰好 1 台 state=device 的 -> 使用之
          （state=offline 的设备在过滤时即被忽略，"多台里只有 1 台真在线"的场景自动命中）；
      3. 0 台 -> 机械扫描常见模拟器端口（_probe_connect_ports，C3）补一次 connect；
      4. 仍 0 台或多台真在线 -> 抛错（多台时列出全部 serial，提示上层设置 A2_SERIAL）。
    默认解析结果按 15 秒缓存（key=""），设备重连后自动重新解析。
    """
    if explicit is not None and str(explicit).strip():
        return str(explicit)

    if config.ADB_SERIAL:
        return config.ADB_SERIAL

    now = time.time()
    cached = _serial_cache.get("")
    if cached and cached["value"] and now < cached["expire"]:
        return cached["value"]

    devices = [d for d in device_list() if d["state"] == "device"]
    if len(devices) == 0:
        probed = _probe_connect_ports()
        if probed:
            devices = [d for d in device_list() if d["state"] == "device"]
    if len(devices) == 0:
        raise RuntimeError("当前没有 state=device 的已连接设备。请先启动模拟器（必要时 adb connect 端口）。")
    if len(devices) > 1:
        # 多个 serial 可能是同一台设备的多个端口（如 MuMu 12 同时注册 7555/16384）：
        # 用 ro.serialno 机械判同，确属同一台时直接选用，不算"猜设备"
        distinct = _distinct_device_ids([d["serial"] for d in devices])
        if len(distinct) == 1:
            _serial_cache[""] = {"value": devices[0]["serial"], "expire": now + 15}
            return _serial_cache[""]["value"]
        raise RuntimeError(
            "检测到多台设备，需显式指定。请设置环境变量 A2_SERIAL 或调用 adb_connect() 后重试。"
            " 当前设备: " + ", ".join(d["serial"] for d in devices)
        )
    _serial_cache[""] = {"value": devices[0]["serial"], "expire": now + 15}
    return _serial_cache[""]["value"]


def _distinct_device_ids(serials: list) -> list:
    """用设备身份属性（ro.serialno -> ro.boot.serialno -> ro.build.fingerprint 依次取
    第一个非空值）对 serial 判同；全部取不到时视为独立设备（保持严格不猜）。"""
    adb = config.resolve_adb_path()
    ids = []
    for s in serials:
        identity = ""
        if adb:
            for prop in ("ro.serialno", "ro.boot.serialno", "ro.build.fingerprint"):
                try:
                    _c, out, _e = runner.run_text([adb, "-s", s, "shell", "getprop", prop],
                                                  timeout=15)
                    val = (out or "").strip()
                except RuntimeError:
                    val = ""
                if val:
                    identity = val
                    break
        ids.append(identity or f"unknown:{s}")
    return sorted(set(ids))


def reconnect(hard: bool = False) -> dict:
    """adb 连接级自愈：复用已有在线设备 + （仅在无设备时）重新 connect 常见模拟器端口。
    仅重置【连接】，不重试任何业务命令；返回当前恢复在线的 serial 列表。

    ⚠️ 2026-10-05 修复：原实现先无条件执行裸 `adb disconnect`，该命令会连带
    断开**模拟器内置设备号**（如 MuMu 的 `emulator-5554`）。而后续 `adb connect
    127.0.0.1:<port>` 只对 TCP 网络串口生效，永远接不回 `emulator-XXXX`，
    导致「调一次 reconnect() 就把设备彻底踢下线、需重启模拟器」。
    现改为：先复用已在线设备；确无设备时才逐端口 connect。`hard` 参数保留
    旧的强制重置语义（仅供确实需要清空网络串口时显式使用）。
    """
    adb = config.resolve_adb_path()
    if not adb:
        raise RuntimeError("未找到 adb.exe。请设置环境变量 A2_ADB_PATH。")

    if hard:
        # 显式强制重置：仅清网络串口，不动 emulator-XXXX 内置设备号
        online_now = []
        try:
            online_now = [d["serial"] for d in device_list() if d["state"] == "device"]
        except RuntimeError:
            online_now = []
        for s in online_now:
            if s.startswith("emulator-") or ":" not in s:
                continue  # 内置设备号 / 本地 serial，跳过
            runner.run_text([adb, "disconnect", s], timeout=10)

    # 复用：已有 state=device 的设备（含 emulator-XXXX）直接返回，不做任何 connect
    try:
        online = [d["serial"] for d in device_list() if d["state"] == "device"]
    except RuntimeError:
        online = []
    if online:
        refresh_serial()
        return {"online": online, "reused": True, "disconnect_out": ""}

    refresh_serial()
    ports = list(_SCAN_PORTS)
    for p in sorted(set(config.EMULATOR_DEFAULT_PORTS.values())):
        if p not in ports:
            ports.append(p)
    for p in ports:
        target = f"127.0.0.1:{p}"
        runner.run_text([adb, "connect", target], timeout=10)
        try:
            online = [d["serial"] for d in device_list() if d["state"] == "device"]
        except RuntimeError:
            online = []
        if online:
            break
    return {"online": online, "reused": False, "disconnect_out": ""}


def connect_emulator(port: int | None = None, host: str = "127.0.0.1") -> dict:
    """
    连接模拟器 adb。
      - port 显式给出：机械执行 `adb connect host:port`，并以 device_list 复核是否真可达；
      - port=None（自动，B2）：`adb devices -l` 已有可达设备 -> 直接复用（不重复 connect）；
        否则按 config.EMULATOR_DEFAULT_PORTS 逐个尝试 connect，返回第一个成功者。
    返回 dict 恒含 returncode/stdout/stderr/adb_path/target，另加 connected(bool) 与 serial。
    本层不抛业务失败，自动连接失败时 connected=False 并在 stderr 说明已尝试的端口。
    """
    adb = config.resolve_adb_path()
    if not adb:
        raise RuntimeError("未找到 adb.exe。请设置环境变量 A2_ADB_PATH。")

    def _online_serials() -> list:
        try:
            return [d["serial"] for d in device_list() if d["state"] == "device"]
        except RuntimeError:
            return []

    def _verify(serial: str) -> bool:
        refresh_serial()  # 设备拓扑变化后使 get_serial 缓存失效
        return serial in _online_serials()

    if port is None:
        online = _online_serials()
        if online:
            return {"returncode": 0, "stdout": f"already connected: {online[0]}",
                    "stderr": "", "adb_path": adb, "target": online[0],
                    "serial": online[0], "connected": True, "auto": True}
        tried, seen_ports = [], set()
        for _name, p in sorted(config.EMULATOR_DEFAULT_PORTS.items(), key=lambda kv: kv[1]):
            if p in seen_ports:
                continue
            seen_ports.add(p)
            target = f"{host}:{p}"
            tried.append(target)
            code, out, err = runner.run_text([adb, "connect", target])
            if code == 0 and _verify(target):
                return {"returncode": code, "stdout": out.strip(), "stderr": err.strip(),
                        "adb_path": adb, "target": target, "serial": target,
                        "connected": True, "auto": True}
        return {"returncode": 1, "stdout": "",
                "stderr": "自动连接失败，已尝试: {}".format(", ".join(tried) or "无"),
                "adb_path": adb, "target": "", "serial": "", "connected": False, "auto": True}

    target = f"{host}:{port}"
    code, out, err = runner.run_text([adb, "connect", target])
    connected = code == 0 and _verify(target)
    return {"returncode": code, "stdout": out.strip(), "stderr": err.strip(),
            "adb_path": adb, "target": target, "serial": target if connected else "",
            "connected": connected}


# ---------------------------------------------------------------------------
# 命令执行原语
# ---------------------------------------------------------------------------
def _base_args(serial: str | None = None) -> list:
    """生成 [adb_path, -s serial] 基础参数。serial 显式给出时直接使用，
    否则走 get_serial() 默认解析（config 默认值 -> 单设备自动锁定 -> 端口扫描）。"""
    adb = config.resolve_adb_path()
    if not adb:
        raise RuntimeError("未找到 adb.exe。请设置环境变量 A2_ADB_PATH 指向 adb.exe 绝对路径。")
    return [adb, "-s", get_serial(serial)]


def shquote(token: str) -> str:
    """
    设备端 POSIX shell 引号转义（机械规则）：
      - token 仅由安全字符组成 -> 原样；
      - 否则用单引号包裹，内部单引号转义为 '\''。
    """
    token = str(token)
    safe = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@%+=:,./-")
    if token and all(c in safe for c in token):
        return token
    return "'" + token.replace("'", "'\\''") + "'"


_OFFLINE_MARKS = ("device offline", "device not found", "not connected",
                  "error: closed", "device still connecting", "cannot connect")


def _maybe_heal(out_text: str, err_text: str) -> bool:
    """连接级自愈判定：错误含 offline/未连接标记时 reconnect 一次。
    仅重置连接，不重试任何业务逻辑（业务失败仍如实返回）。"""
    blob = ((out_text or "") + (err_text or "")).lower()
    if any(m in blob for m in _OFFLINE_MARKS):
        try:
            reconnect()
            _log.warning("adb 连接自愈触发(reconnect 完成)，错误片段: %s",
                         (err_text or out_text or "").strip()[:160])
            return True
        except Exception as e:
            _log.warning("adb 连接自愈失败(%s: %s)", type(e).__name__, e)
            return False
    return False


def shell(device_cmd: str, timeout: int | None = None, root: bool = False, serial: str | None = None) -> tuple:
    """
    执行动作命令：adb [-s serial] shell '<device_cmd>'
    :param device_cmd: 设备端完整命令字符串（调用方负责语义，本层只拼接引号）
    :param root:       True 时按 config.ROOT_MODE 拼接提权前缀
    :param serial:     显式设备序列号（None 走默认解析；多设备并发时必传）
    :return:           (returncode, stdout_text, stderr_text)
    """
    if root and config.ROOT_MODE == "su":
        device_cmd = f"{config.SU_CMD} {shquote(device_cmd)}"
    args = _base_args(serial) + ["shell", device_cmd]
    code, out, err = runner.run_text(args, timeout=timeout)
    if code != 0 and _maybe_heal(out, err):
        return runner.run_text(args, timeout=timeout)  # 连接自愈后重试一次
    return code, out, err


def exec_out(device_cmd: str, timeout: int | None = None, root: bool = False, binary: bool = False,
             serial: str | None = None):
    """
    读数据专用：adb [-s serial] exec-out '<device_cmd>'（raw 模式，二进制安全）。
    :param binary: True 返回 stdout 原始 bytes；False 返回解码后文本。
    :param serial: 显式设备序列号（None 走默认解析）
    :return: binary=True  -> (returncode, bytes, stderr_text)
             binary=False -> (returncode, stdout_text, stderr_text)
    """
    if root and config.ROOT_MODE == "su":
        device_cmd = f"{config.SU_CMD} {shquote(device_cmd)}"
    args = _base_args(serial) + ["exec-out", device_cmd]
    if binary:
        code, out, err = runner.run_bytes(args, timeout=timeout)
        if code != 0 and _maybe_heal("", runner.decode(err)):
            return runner.run_bytes(args, timeout=timeout)  # 连接自愈后重试一次
        return code, out, runner.decode(err)
    code, out, err = runner.run_text(args, timeout=timeout)
    if code != 0 and _maybe_heal(out, err):
        return runner.run_text(args, timeout=timeout)
    return code, out, err


def host_cmd(args: list, timeout: int | None = None, serial: str | None = None) -> tuple:
    """执行宿主侧 adb 子命令（install / pull / connect 等不需要 shell 的命令）。"""
    return runner.run_text(_base_args(serial) + list(args), timeout=timeout)


def push(local_path: str, device_path: str, timeout: int | None = None, serial: str | None = None) -> tuple:
    """机械执行 adb push。"""
    return host_cmd(["push", local_path, device_path], timeout=timeout, serial=serial)


def pull(device_path: str, local_path: str, timeout: int | None = None, serial: str | None = None) -> tuple:
    """机械执行 adb pull。"""
    return host_cmd(["pull", device_path, local_path], timeout=timeout, serial=serial)
