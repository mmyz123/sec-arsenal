"""VulnShot-central logging (plan §2.8), moved to secars.core. one RotatingFileHandler under VAR, console at WARN+.

Scripts keep their stdout/stderr JSON contract; this logger is for internal
diagnostics that are safe to rotate away.
"""
from __future__ import annotations

import logging
import logging.handlers
import os

def _var_dir() -> str:
    """Resolve VulnShot's writable var/ dir (dev tree, or env override)."""
    import sys as _sys
    if _sys.modules.get("vulnshot.infra.paths"):
        from vulnshot.infra.paths import VAR as _v
        return _v
    _env = os.environ.get("VULNSHOT_VAR")
    if _env:
        return _env
    _d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.isfile(os.path.join(_d, "pyproject.toml")):
            return os.path.join(_d, "var")
        _p = os.path.dirname(_d)
        if _p == _d:
            break
        _d = _p
    return os.path.join(os.path.expanduser("~"), ".vulnshot", "var")


VAR = _var_dir()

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
