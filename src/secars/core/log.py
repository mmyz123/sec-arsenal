"""Shared logging facade for all secars domains.

Two historically different setups are unified here:
- reconbot.core.audit.setup_logger: async QueueHandler, TTY/redirect encoding split
- vulnshot.infra.log.get_logger: RotatingFileHandler under VAR, console at WARN+

Both entry points are preserved verbatim so existing callers keep working.
"""
from __future__ import annotations

import atexit
import contextlib
import logging
import logging.handlers
import os
import queue
import sys

_queue_listener: logging.handlers.QueueListener | None = None


def _configure_stdout_encoding() -> None:
    """TTY follows system codepage; redirect/pipe forces UTF-8."""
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
    name: str = "secars", level: int = logging.INFO, log_file: str | None = None
) -> logging.Logger:
    """Configure and return a logger with async QueueHandler.

    Encoding: console TTY/redirect split (see _configure_stdout_encoding);
    log file always UTF-8.
    """
    global _queue_listener
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger
    logger.setLevel(level)
    _configure_stdout_encoding()
    formatter = logging.Formatter(
        "[%(asctime)s] [%(levelname)s] %(message)s", datefmt="%H:%M:%S"
    )
    ch = logging.StreamHandler(sys.stdout)
    ch.setFormatter(formatter)
    handlers: list[logging.Handler] = [ch]
    if log_file:
        with contextlib.suppress(OSError):
            os.makedirs(os.path.dirname(os.path.abspath(log_file)), exist_ok=True)
            fh = logging.handlers.RotatingFileHandler(
                log_file, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
            )
            fh.setFormatter(logging.Formatter("%(asctime)s %(name)s %(levelname)s %(message)s"))
            handlers.append(fh)
    q: queue.Queue = queue.Queue()
    qh = logging.handlers.QueueHandler(q)
    logger.handlers = [qh]
    _queue_listener = logging.handlers.QueueListener(q, *handlers, respect_handler_level=True)
    _queue_listener.start()
    atexit.register(_queue_listener.stop)
    return logger


def log_phase(
    logger: logging.Logger,
    phase_num: int | str,
    phase_name: str,
    detail: str = "",
) -> None:
    """Print a phase line. Reconbot contract: [Phase N] name - detail.

    Accepts str phase_num too, so generic callers can pass a label directly.
    """
    msg = f"[Phase {phase_num}] {phase_name}"
    if detail:
        msg += f" - {detail}"
    logger.info(msg)


def get_logger(name: str, root: str = "secars", log_dir: str | None = None) -> logging.Logger:
    """Return a logger under `root` namespace, with rotating file under log_dir.

    Preserves vulnshot.infra.log.get_logger semantics: stdout JSON contract of
    scripts is untouched; this logger is for internal diagnostics only.
    """
    root_logger = logging.getLogger(root)
    if not root_logger.handlers and log_dir:
        with contextlib.suppress(OSError):
            os.makedirs(log_dir, exist_ok=True)
            fh = logging.handlers.RotatingFileHandler(
                os.path.join(log_dir, f"{root}.log"),
                maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8",
            )
            fh.setFormatter(logging.Formatter("%(asctime)s %(name)s %(levelname)s %(message)s"))
            root_logger.addHandler(fh)
            ch = logging.StreamHandler()
            ch.setLevel(logging.WARNING)
            ch.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
            root_logger.addHandler(ch)
            root_logger.setLevel(logging.INFO)
    full = name if name.startswith(root + ".") else f"{root}.{name}"
    return logging.getLogger(full)
