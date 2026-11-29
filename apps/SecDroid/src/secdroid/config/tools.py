# -*- coding: utf-8 -*-
"""外部工具与 Frida/mitm/静态解析配置（S4 拆分自 config.py §5/§8/§9 + resolve_*）。"""
import os
import shutil
import sys

__all__ = [
    "DEX2JAR_PATH",
    "FERNFLOWER_PATH",
    "FRIDA_DEVICE_TIMEOUT",
    "FRIDA_MAX_LOGS",
    "FRIDA_WAIT_SECS",
    "JADX_PATH",
    "JADX_TIMEOUT",
    "MAX_STRING_LITERALS",
    "MAX_TEXT_RETURN_BYTES",
    "VINEFLOWER_PATH",
    "resolve_apktool_cmd",
    "resolve_dex2jar_path",
    "resolve_fernflower_path",
    "resolve_jadx_path",
    "resolve_mitmdump_cmd",
    "resolve_python_for",
    "runtime_root",
]

# ---------------------------------------------------------------------------
# Frida
# ---------------------------------------------------------------------------
# attach 连接设备的超时（秒）；脚本加载后默认收集日志的时长（秒）
FRIDA_DEVICE_TIMEOUT = int(os.environ.get("A2_FRIDA_DEVICE_TIMEOUT", "10"))
FRIDA_WAIT_SECS = float(os.environ.get("A2_FRIDA_WAIT_SECS", "8"))
# 单次 exec_script 返回的日志条数上限（超出截断并在 data 中标注 truncated）
FRIDA_MAX_LOGS = int(os.environ.get("A2_FRIDA_MAX_LOGS", "2000"))

# ---------------------------------------------------------------------------
# 静态解析（jadx）
# ---------------------------------------------------------------------------
JADX_PATH = os.environ.get("A2_JADX_PATH", "").strip()
JADX_TIMEOUT = int(os.environ.get("A2_JADX_TIMEOUT", "1800"))
# 反编译源码中提取硬编码字符串的最大条数（机械上限，超出标注 truncated）
MAX_STRING_LITERALS = int(os.environ.get("A2_MAX_STRING_LITERALS", "20000"))

# 可选反编译引擎（多引擎支持；缺失时对应 engine 请求直接返回明确 error，不自动安装）
FERNFLOWER_PATH = os.environ.get("A2_FERNFLOWER_PATH", "").strip()   # fernflower.jar 绝对路径
VINEFLOWER_PATH = os.environ.get("A2_VINEFLOWER_PATH", "").strip()   # vineflower 别名，指向同一 jar
DEX2JAR_PATH = os.environ.get("A2_DEX2JAR_PATH", "").strip()         # dex2jar 可执行（APK->JAR 中转）

# ---------------------------------------------------------------------------
# 文件读取
# ---------------------------------------------------------------------------
# 文本内容直接返回的最大字节数；超过则落盘为本地文件并返回路径（避免撑爆内存）
MAX_TEXT_RETURN_BYTES = int(os.environ.get("A2_MAX_TEXT_RETURN_BYTES", str(2 * 1024 * 1024)))


# 进程级解析缓存：resolve_* 每次调用都做 shutil.which + isfile 探测（PATH 扫描）。
# 以「相关环境变量取值 + sys.executable + runtime_root」为签名缓存结果；测试改 env 会自动失效重算。
_resolve_cache: dict[str, tuple] = {}


def _cached(key: str, env_names, compute, sig_extra=None):
    extra = tuple(sig_extra()) if callable(sig_extra) else tuple(sig_extra or ())
    sig = tuple((n, os.environ.get(n, "")) for n in env_names) \
        + (("exe", sys.executable),) + extra
    entry = _resolve_cache.get(key)
    if entry is not None and entry[0] == sig:
        return entry[1]
    value = compute()
    _resolve_cache[key] = (sig, value)
    return value


def runtime_root() -> str:
    """
    APP 根目录：runtime/（frida/mitm 独立 venv，P1-10 §5.4）所在层。
      - frozen（onedir 产物）：exe 所在目录（runtime/ 与 SecDroid.exe 并列）；
      - 源码模式：项目根目录。
    """
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.dirname(os.path.abspath(__file__)))))  # src/secdroid/config/ -> 仓库根


def resolve_python_for(module: str) -> list:
    """
    为重依赖（frida/mitm）找独立解释器（P1-10 §5.4）：
      优先 runtime/<module>/venv（或 runtime/<module> 便携布局），
      回退 sys.executable。返回 list 形式的命令前缀（可直接与 -m 组合）。
    """
    root = runtime_root()
    sub, exe_name = ("Scripts", "python.exe") if os.name == "nt" else ("bin", "python")
    for cand in (os.path.join(root, "runtime", module, "venv"),
                 os.path.join(root, "runtime", module)):
        exe = os.path.join(cand, sub, exe_name)
        if os.path.isfile(exe):
            return [os.path.abspath(exe)]
    return [sys.executable]


def resolve_jadx_path() -> str:
    """解析 jadx 可执行文件路径（环境变量 A2_JADX_PATH -> PATH 中的 jadx / jadx.bat）。"""
    def _c():
        path = os.environ.get("A2_JADX_PATH", "").strip() or JADX_PATH
        if path and os.path.isfile(path):
            return os.path.abspath(path)
        which = shutil.which("jadx") or shutil.which("jadx.bat")
        return which or ""
    return _cached("jadx", ("A2_JADX_PATH",), _c)


def resolve_fernflower_path() -> str:
    """解析 fernflower/vineflower jar 路径（环境变量 -> PATH）。缺失返回 ""（调用方报错，不自动装）。"""
    def _c():
        path = os.environ.get("A2_FERNFLOWER_PATH", "").strip() or os.environ.get("A2_VINEFLOWER_PATH", "").strip()
        if not path:
            path = FERNFLOWER_PATH or VINEFLOWER_PATH
        if path and os.path.isfile(path):
            return os.path.abspath(path)
        which = shutil.which("fernflower") or shutil.which("vineflower")
        return which or ""
    return _cached("fernflower", ("A2_FERNFLOWER_PATH", "A2_VINEFLOWER_PATH"), _c)


def resolve_dex2jar_path() -> str:
    """解析 dex2jar 可执行路径（环境变量 A2_DEX2JAR_PATH -> PATH）。缺失返回 ""。"""
    def _c():
        path = os.environ.get("A2_DEX2JAR_PATH", "").strip() or DEX2JAR_PATH
        if path and os.path.isfile(path):
            return os.path.abspath(path)
        which = shutil.which("d2j-dex2jar") or shutil.which("dex2jar")
        return which or ""
    return _cached("dex2jar", ("A2_DEX2JAR_PATH",), _c)


def resolve_mitmdump_cmd() -> list:
    """
    返回启动 mitmdump 的命令前缀（list 形式，P1-10 §5.4 顺序）：
      1. 显式环境变量 A2_MITMDUMP_PATH；
      2. 随包独立 venv：runtime/mitm/venv（或 runtime/mitm）；
      3. PATH 中的 mitmdump；
      4. 当前 venv/解释器同级 Scripts 探测；
      5. 兜底用当前解释器 `python -m mitmdump`。
    找不到返回 []（由调用方报错）。
    """
    def _c():
        env = os.environ.get("A2_MITMDUMP_PATH", "").strip()
        if env and os.path.isfile(env):
            return [os.path.abspath(env)]
        root = runtime_root()
        for base in (os.path.join(root, "runtime", "mitm", "venv"),
                     os.path.join(root, "runtime", "mitm")):
            for cand in (os.path.join(base, "Scripts", "mitmdump.exe"),
                         os.path.join(base, "Scripts", "mitmdump"),
                         os.path.join(base, "bin", "mitmdump")):
                if os.path.isfile(cand):
                    return [os.path.abspath(cand)]
        which = shutil.which("mitmdump")
        if which:
            return [which]
        exe_dir = os.path.dirname(sys.executable)
        for cand in (os.path.join(exe_dir, "mitmdump.exe"),
                     os.path.join(exe_dir, "mitmdump"),
                     os.path.join(exe_dir, "Scripts", "mitmdump.exe"),
                     os.path.join(exe_dir, "Scripts", "mitmdump"),
                     os.path.join(exe_dir, "bin", "mitmdump")):
            if os.path.isfile(cand):
                return [cand]
        return [sys.executable, "-m", "mitmdump"]
    return _cached("mitmdump", ("A2_MITMDUMP_PATH",), _c, sig_extra=lambda: (runtime_root(),))


def resolve_apktool_cmd() -> str:
    """
    解析 apktool 可执行路径（供 static.decompile_raw 在 jadx 缺失时降级用）。
    探测顺序：环境变量 A2_APKTOOL_PATH -> PATH 中的 apktool/apktool.bat ->
    C:\\Tools 等常见目录。缺失返回 ""（由调用方给出安装指引）。
    """
    def _c():
        path = os.environ.get("A2_APKTOOL_PATH", "").strip()
        if path and os.path.isfile(path):
            return os.path.abspath(path)
        which = shutil.which("apktool") or shutil.which("apktool.bat")
        if which:
            return which
        for cand in (r"C:\Tools\apktool.bat", r"C:\Tools\apktool\apktool.bat",
                     r"C:\Tools\windows\apktool.bat", r"C:\apktool\apktool.bat"):
            if os.path.isfile(cand):
                return cand
        return ""
    return _cached("apktool", ("A2_APKTOOL_PATH",), _c)
