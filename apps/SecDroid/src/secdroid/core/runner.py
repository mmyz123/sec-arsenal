# -*- coding: utf-8 -*-
"""
Windows 子进程执行器
====================

所有外部命令（adb / jadx / mitmdump）统一经由本模块执行，集中解决 Windows 平台的
四个经典坑：

  1. 控制台弹窗    -> subprocess.CREATE_NO_WINDOW 隐藏窗口；
  2. 中文乱码      -> 按 config.ENCODINGS 顺序（utf-8 -> gbk）逐个严格解码，
                      全部失败时退化为 utf-8 + replace（保证永远有文本可返回）；
  3. 二进制安全    -> 提供 binary=True 模式，stdout 以原始 bytes 返回
                      （截图、APK 内文件读取必须走这里，绝不能经过文本解码）；
  4. 死命令卡死    -> 全部命令强制 timeout，超时杀进程并返回明确 error。

本模块只执行、只采集，不做任何重试/修复/兜底：失败原样返回 returncode+stderr。
"""

import subprocess
import sys
import time

from secdroid.core.logger import get_logger

_log = get_logger("runner")

from secdroid import config


def decode(raw: bytes) -> str:
    """
    字节流 -> 文本。按 config.ENCODINGS（默认 utf-8, gbk）顺序严格解码；
    全部失败则用 utf-8 + errors=replace 兜出可显示文本（这是编码适配，
    不是业务兜底：绝不静默丢弃内容）。
    """
    for enc in config.ENCODINGS:
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            # 该编码不适配本段字节，按候选链尝试下一个；最终用 utf-8+replace 兜底
            continue
    return raw.decode("utf-8", errors="replace")


# 历史上按"内部工具"命名；保留别名以兼容既有调用方（backup/filesystem/logcat 等）。
_decode = decode


def creation_flags() -> int:
    """Windows 下隐藏子进程控制台窗口；其他平台返回 0。"""
    if sys.platform == "win32":
        # 跨平台说明：typeshed 只在 win32 桩里定义 CREATE_NO_WINDOW，非 Windows
        # 环境 mypy 会报 attr-defined；而 Windows 环境该属性存在，ignore 反被
        # --warn-unused-ignores 判为未使用。跨平台项目必然有此单向性，故
        # warn-unused-ignores 不进本项目门禁（见 pyproject.toml 说明）。
        return subprocess.CREATE_NO_WINDOW  # type: ignore[attr-defined]
    return 0


# 别名，兼容既有调用方。
_creation_flags = creation_flags


def _brief(args) -> str:
    """命令行摘要（日志用，截断防刷屏；不落盘完整输出）。"""
    try:
        return " ".join(str(a) for a in args)[:160]
    except Exception:
        return repr(args)[:160]


def run_bytes(args, timeout: int | None = None):
    """
    执行命令并返回 (returncode, stdout_bytes, stderr_bytes)。二进制安全。
    :param args:    命令及参数 list，例如 [adb_path, "-s", serial, "shell", cmd]
    :param timeout: 超时秒数；超时将杀死进程并返回 returncode=-1 + 错误信息
    """
    timeout = timeout or config.ADB_TIMEOUT
    t0 = time.perf_counter()
    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=creation_flags(),
        )
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
            err = (err or b"") + (f"[A2 runner] 命令超时({timeout}s)已被强制终止").encode()
            _log.warning("run timeout(%ss) %.0fms cmd=%s",
                         timeout, (time.perf_counter() - t0) * 1000, _brief(args))
            return -1, out or b"", err
        ms = (time.perf_counter() - t0) * 1000
        if proc.returncode == 0:
            _log.info("run rc=0 %.0fms cmd=%s", ms, _brief(args))
        else:
            _log.warning("run rc=%s %.0fms cmd=%s", proc.returncode, ms, _brief(args))
        return proc.returncode, out or b"", err or b""
    except FileNotFoundError:
        _log.warning("run missing-exe cmd=%s", _brief(args))
        return -2, b"", (f"[A2 runner] 可执行文件不存在: {args[0] if args else args}").encode()
    except Exception as e:
        _log.warning("run error %s: %s cmd=%s", type(e).__name__, e, _brief(args))
        return -3, b"", (f"[A2 runner] 启动命令异常: {type(e).__name__}: {e}").encode()


def run_text(args, timeout: int | None = None):
    """
    执行命令并返回 (returncode, stdout_text, stderr_text)。文本自动按编码阶梯解码。
    """
    code, out, err = run_bytes(args, timeout=timeout)
    return code, decode(out), decode(err)
