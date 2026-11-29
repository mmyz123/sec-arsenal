# -*- coding: utf-8 -*-
"""结构化日志（P0-2 修复版）。
===============================================

修复内容（对照 secdroid_optimization_plan.md §P0-2）：
  1. 原实现把 FileHandler 挂在 "secdroid.<name>" 子 logger 上且全局只配置一次
     -> 第二个不同 name 的调用方拿到的是"无 handler 且 propagate=False"的哑 logger，
        日志静默丢失。现改为：唯一共享父 logger "secdroid" 持有全部 handler，
        子 logger 仅命名分级、默认 propagate 上浮。
  2. 原 FileHandler 无轮转 -> 单文件无限增长。现为 RotatingFileHandler
     （5MB x 3 份备份）。

对外接口不变：
    get_logger(name) -> logging.Logger

环境变量（不变）：
    A2_LOG_LEVEL    DEBUG/INFO/WARNING/ERROR（默认 WARNING，保持安静）
    A2_LOG_CONSOLE  1 = 同时输出到控制台
"""

import logging
import logging.handlers
import os

from secdroid import config

_configured = False
_MAX_BYTES = 5 * 1024 * 1024
_BACKUP_COUNT = 3


def _configure_root() -> None:
    """幂等配置共享父 logger "secdroid"（持唯一文件/控制台 handler 集）。"""
    global _configured
    if _configured:
        return
    root = logging.getLogger("secdroid")
    level = os.environ.get("A2_LOG_LEVEL", "WARNING").upper()
    root.setLevel(getattr(logging, level, logging.WARNING))
    if not root.handlers:
        config.ensure_dirs()
        try:
            fh = logging.handlers.RotatingFileHandler(
                os.path.join(str(config.LOG_DIR), "secdroid.log"),
                maxBytes=_MAX_BYTES, backupCount=_BACKUP_COUNT, encoding="utf-8")
            fh.setFormatter(logging.Formatter(
                "%(asctime)s %(levelname)s %(name)s %(message)s"))
            root.addHandler(fh)
        except OSError:
            # 日志目录不可写时静默降级为仅控制台：日志本身不应让业务失败
            # （但 A2_LOG_CONSOLE=1 的显式控制台输出仍会生效）
            pass
        if os.environ.get("A2_LOG_CONSOLE", "") == "1":
            sh = logging.StreamHandler()
            sh.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
            root.addHandler(sh)
    root.propagate = False
    _configured = True


def get_logger(name: str = "secdroid") -> logging.Logger:
    """返回挂在共享父 logger 下的命名 logger（handler 修复后所有 name 均可达）。"""
    _configure_root()
    return logging.getLogger("secdroid." + name)
