"""
日志审计模块
统一日志格式与输出控制
异步: QueueHandler 非阻塞 emit，atexit 保证进程退出前 drain
"""
from __future__ import annotations

import atexit
import contextlib
import logging
import logging.handlers
import queue
import sys

_queue_listener: logging.handlers.QueueListener | None = None


def _configure_stdout_encoding() -> None:
    """
    控制台编码分治（P0-8 / R1）:
    - 交互式控制台(TTY): 跟随系统 codepage，仅 errors="replace"，避免在
      chcp 936 下强制 UTF-8 造成反向乱码（控制台按 GBK 渲染 UTF-8 字节）。
    - 重定向/管道(非 TTY): 强制 UTF-8，保证验收脚本/CI/日志管道按 UTF-8
      正确解析中文。冻结态 stdout 默认回落系统 ANSI(cp936)，故必须在任何
      输出前显式处理，且 reconfigure 作用于 TextIOWrapper 本身（QueueListener
      持有的 handler 复用同一 stream）。
    """
    stream = sys.stdout
    if stream is None or not hasattr(stream, "reconfigure"):
        return
    try:
        interactive = bool(stream.isatty())
    except (OSError, ValueError, AttributeError):
        interactive = False
    with contextlib.suppress(OSError, ValueError, AttributeError):
        if interactive:
            stream.reconfigure(errors="replace")
        else:
            stream.reconfigure(encoding="utf-8", errors="replace")


def setup_logger(
    name: str = "reconbot", level: int = logging.INFO, log_file: str | None = None
) -> logging.Logger:
    """
    配置并返回 logger 实例
    异步: 使用 QueueHandler，emit 非阻塞，避免多线程 FileHandler 串行写
    编码: 控制台按 TTY/重定向分治（见 _configure_stdout_encoding），日志文件恒定 UTF-8
    """
    global _queue_listener
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger
    logger.setLevel(level)
    # R1: 先对 stdout 分治配置编码（须早于任何输出）
    _configure_stdout_encoding()
    formatter = logging.Formatter(
        "[%(asctime)s] [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )
    console = logging.StreamHandler(sys.stdout)
    console.setLevel(level)
    console.setFormatter(formatter)

    handlers: list[logging.Handler] = [console]
    if log_file:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setLevel(level)
        fh.setFormatter(formatter)
        handlers.append(fh)

    # D4: 异步日志 —— QueueHandler + QueueListener
    log_queue: queue.Queue[logging.LogRecord] = queue.Queue(-1)
    queue_handler = logging.handlers.QueueHandler(log_queue)
    logger.addHandler(queue_handler)

    _queue_listener = logging.handlers.QueueListener(log_queue, *handlers, respect_handler_level=True)
    _queue_listener.start()
    # atexit: 进程退出前 drain 队列，防止丢失最后几条日志
    atexit.register(_stop_listener)
    return logger


def _stop_listener() -> None:
    """停止 QueueListener 并 drain 剩余日志"""
    global _queue_listener
    if _queue_listener is not None:
        with contextlib.suppress(Exception):
            _queue_listener.stop()
        _queue_listener = None


def log_phase(logger: logging.Logger, phase_num: int, phase_name: str, detail: str = "") -> None:
    """打印阶段信息"""
    msg = f"[Phase {phase_num}] {phase_name}"
    if detail:
        msg += f" - {detail}"
    logger.info(msg)



