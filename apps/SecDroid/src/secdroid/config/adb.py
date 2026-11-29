# -*- coding: utf-8 -*-
"""ADB 相关配置（S4 拆分自 config.py §1/§2/§3/§4/§7）。

超时/并发、设备 serial（进程级默认值 + 显式切换 API）、候选路径、root 模式、
编码阶梯、UI 交互与 logcat 缓冲参数、adb 路径解析（带进程内缓存）。
"""
import os
import shutil

__all__ = [
    "ADB_CANDIDATE_PATHS",
    "ADB_SERIAL",
    "ADB_SLOW_TIMEOUT",
    "ADB_TIMEOUT",
    "EMULATOR_DEFAULT_PORTS",
    "ENCODINGS",
    "JOB_POOL_SIZE",
    "LOGCAT_BUFFER_MAX_LINES",
    "MAX_ADB_CONCURRENCY",
    "MAX_CLEAR_KEYS",
    "ROOT_MODE",
    "SERVER_CONCURRENCY_LIMIT",
    "SU_CMD",
    "UI_DUMP_DEVICE_PATH",
    "get_default_serial",
    "resolve_adb_path",
    "set_default_serial",
]

# 单条 adb 命令默认超时（秒）
ADB_TIMEOUT = int(os.environ.get("A2_ADB_TIMEOUT", "30"))
# 截图/大文件传输等慢命令的超时（秒）
ADB_SLOW_TIMEOUT = int(os.environ.get("A2_ADB_SLOW_TIMEOUT", "120"))
# 长任务线程池规模（server/jobs.py，P0-3/R1）
JOB_POOL_SIZE = int(os.environ.get("A2_JOB_POOL_SIZE", "4"))
# adb 重任务并发上限（信号量；防止 40 个 HTTP 线程同时打爆 adb server）
MAX_ADB_CONCURRENCY = int(os.environ.get("A2_MAX_ADB_CONCURRENCY", "4"))
# uvicorn limit_concurrency（默认与 anyio 默认 40 线程对齐，可调）
SERVER_CONCURRENCY_LIMIT = int(os.environ.get("A2_SERVER_CONCURRENCY_LIMIT", "40"))

# 目标设备序列号。
#   留空        = 自动：若当前只连了 1 台设备则使用它；0 台或多台都直接报错。
#   也可以显式指定，例如 "emulator-5554" 或 MuMu 的 "127.0.0.1:16384"。
ADB_SERIAL = os.environ.get("A2_SERIAL", "").strip()


def get_default_serial() -> str:
    """返回进程级默认设备 serial（env A2_SERIAL 固化的兜底值，或 set_default_serial 设置值）。"""
    from secdroid import (
        config,  # 延迟导入（包初始化完成后调用）：读门面物化值，与外部 config.ADB_SERIAL 一致
    )
    return config.ADB_SERIAL


def set_default_serial(serial: str) -> str:
    """显式设置/清空进程级默认设备 serial（清空传 ""）。

    这是业务代码切换「默认设备」的唯一入口——禁止在审计流程中直接
    写 config.ADB_SERIAL = ...（多设备并发时全局改写会串台，T3 起改为
    per-call serial 参数透传，本 API 仅用于单设备场景的显式切换）。
    修改后需调用 core.adb.refresh_serial() 使解析缓存失效。
    """
    from secdroid import config  # 延迟导入：走门面双写（facade 字典 + 本模块全局同步）
    config.ADB_SERIAL = (serial or "").strip()
    return config.ADB_SERIAL

# 常见 Windows 安卓模拟器自带的 adb.exe 候选路径（按顺序探测，找到第一个即用）。
# 覆盖：C:\Tools 统一工具目录、Google SDK、网易 MuMu（6.0/12）、雷电 LDPlayer、夜神 Nox、蓝叠 BlueStacks。
ADB_CANDIDATE_PATHS = [
    # C:\Tools 统一安装的 platform-tools adb（PATH 中 C:\Tools 已生效，此处为显式兜底）
    r"C:\Tools\adb.exe",
    # Google 官方 SDK platform-tools
    os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk", "platform-tools", "adb.exe"),
    r"C:\platform-tools\adb.exe",
    # 网易 MuMu 模拟器 6.0（最新版，Android 12/15 双引擎；新目录布局 nx_main/）
    r"C:\Program Files\Netease\MuMu\nx_main\adb.exe",
    r"D:\Program Files\Netease\MuMu\nx_main\adb.exe",
    # 网易 MuMu 模拟器 12 / 国际版（旧版布局 shell/，保留兼容）
    r"C:\Program Files\Netease\MuMuPlayer-12.0\shell\adb.exe",
    r"C:\Program Files\Netease\MuMu Player 12\shell\adb.exe",
    r"C:\Program Files\Netease\MuMuPlayerGlobal-12.0\shell\adb.exe",
    r"D:\Program Files\Netease\MuMuPlayer-12.0\shell\adb.exe",
    r"C:\Program Files (x86)\MuMu\emulator\nemu\vmonitor\bin\adb_server.exe",
    # 雷电模拟器 9 / 8 / 4
    r"C:\LDPlayer\LDPlayer9\adb.exe",
    r"D:\LDPlayer\LDPlayer9\adb.exe",
    r"C:\LDPlayer\LDPlayer8\adb.exe",
    r"D:\LDPlayer\LDPlayer8\adb.exe",
    r"C:\LDPlayer\LDPlayer4\adb.exe",
    # 夜神模拟器
    r"C:\Program Files (x86)\Nox\bin\nox_adb.exe",
    r"C:\Program Files\Nox\bin\nox_adb.exe",
    r"D:\Program Files\Nox\bin\nox_adb.exe",
    # BlueStacks 5
    r"C:\Program Files\BlueStacks_nxt\HD-Adb.exe",
    r"C:\Program Files\BlueStacks\HD-Adb.exe",
]

# 常见模拟器默认 ADB 连接端口（仅供上层 Agent 参考 / 供 connect_emulator() 使用）
EMULATOR_DEFAULT_PORTS = {
    "mumu6": 16384,      # MuMu 6.0（Android 12/15 引擎；实测可用 adb 口同 MuMu 12=16384，
    "mumu12": 16384,     #  16301 为内部桥(offline)，另监听 7555/5555 亦可 adb)
    "ldplayer9": 5555,
    "nox": 62001,
    "bluestacks5": 5555,
    "google_emulator": 5554,
}

# ---------------------------------------------------------------------------
# Root 权限获取方式
# ---------------------------------------------------------------------------
# 题设运行环境为"已 root 的 Windows 安卓模拟器"，不同模拟器 root 形态不同：
#   "direct" : adb 本身就是 root（多数 MuMu/雷电默认，`adb shell id` 显示 uid=0）
#   "su"     : 需要 `su -c '<cmd>'` 提权后执行（部分模拟器 / 刷机镜像）
# 本层只按配置机械拼接命令，不做自动探测升级。
ROOT_MODE = os.environ.get("A2_ROOT_MODE", "direct").strip().lower()  # direct | su
SU_CMD = os.environ.get("A2_SU_CMD", "su -c")  # su 模式下的提权前缀

# ---------------------------------------------------------------------------
# 编码策略（Windows 中文环境核心适配点）
# ---------------------------------------------------------------------------
# adb 在 Windows 上输出的字节流可能是 UTF-8（主流）或 GBK（老版/国产模拟器）。
# 逐个按顺序尝试严格解码，全部失败则用 utf-8 + replace 得到"无损但可显示"的文本。
ENCODINGS = [e.strip() for e in os.environ.get("A2_ENCODINGS", "utf-8,gbk").split(",") if e.strip()]

# ---------------------------------------------------------------------------
# UI 交互
# ---------------------------------------------------------------------------
# uiautomator dump 在设备上的临时文件路径
UI_DUMP_DEVICE_PATH = "/sdcard/window_dump.xml"
# input_text 清空旧文本时，最多发送的 DEL 键个数（超长文本场景的机械上限）
MAX_CLEAR_KEYS = int(os.environ.get("A2_MAX_CLEAR_KEYS", "200"))

# ---------------------------------------------------------------------------
# logcat
# ---------------------------------------------------------------------------
# 内存中最多保留的 logcat 行数（超出后丢弃最旧的行，只影响 full 模式可见范围）
LOGCAT_BUFFER_MAX_LINES = int(os.environ.get("A2_LOGCAT_BUFFER", "50000"))

# ---------------------------------------------------------------------------
# 外部工具路径解析：adb（机械化探测，带缓存）
# ---------------------------------------------------------------------------
_adb_path_cache: dict = {"value": None, "resolved": False}


def resolve_adb_path() -> str:
    """
    解析 adb.exe 绝对路径。探测顺序固定：
      1. 环境变量 A2_ADB_PATH；
      2. 系统 PATH 中的 adb；
      3. ADB_CANDIDATE_PATHS 中的常见模拟器路径。
    找不到返回 ""（由调用方生成明确的 error，本函数不做兜底）。
    """
    if _adb_path_cache["resolved"]:
        return _adb_path_cache["value"]

    path = os.environ.get("A2_ADB_PATH", "").strip()
    if path and os.path.isfile(path):
        _adb_path_cache.update(value=os.path.abspath(path), resolved=True)
        return _adb_path_cache["value"]

    which = shutil.which("adb")
    if which:
        _adb_path_cache.update(value=which, resolved=True)
        return which

    for cand in ADB_CANDIDATE_PATHS:
        if cand and os.path.isfile(cand):
            _adb_path_cache.update(value=cand, resolved=True)
            return cand

    _adb_path_cache.update(value="", resolved=True)
    return ""
