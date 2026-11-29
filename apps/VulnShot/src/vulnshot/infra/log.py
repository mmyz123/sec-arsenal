"""Central logging (plan §2.8): one RotatingFileHandler under VAR, console at WARN+.

Scripts keep their stdout/stderr JSON contract; this logger is for internal
diagnostics that are safe to rotate away.
"""
from __future__ import annotations

import logging
import logging.handlers
import os

from vulnshot.infra.paths import VAR

_configured = False


def get_logger(name: str) -> logging.Logger:
    global _configured
    root = logging.getLogger("vulnshot")
    if not _configured:
        try:
            os.makedirs(VAR, exist_ok=True)
            fh = logging.handlers.RotatingFileHandler(
                os.path.join(VAR, "vulnshot.log"),
                maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8")
            fh.setFormatter(logging.Formatter(
                "%(asctime)s %(name)s %(levelname)s %(message)s"))
            root.addHandler(fh)
            ch = logging.StreamHandler()
            ch.setLevel(logging.WARNING)
            ch.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
            root.addHandler(ch)
            root.setLevel(logging.INFO)
            _configured = True
        except OSError:
            _configured = True  # never let logging setup break a CLI run
    return logging.getLogger(name if name.startswith("vulnshot.") else "vulnshot." + name)
