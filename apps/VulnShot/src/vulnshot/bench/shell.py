"""Subprocess helper shared by every regression check."""
from __future__ import annotations

import os
import subprocess
import sys


def _sh(cmd: list[str], timeout: int = 180) -> tuple[int, str, str]:
    """Run ``cmd`` and return ``(rc, stdout, stderr)``.

    Forces UTF-8 on the child (the project's stdout is not GBK-safe on Windows)
    and decodes with replacement so a stray byte cannot raise.
    """
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env=env, timeout=timeout)
    return r.returncode, r.stdout or "", r.stderr or ""


def py() -> str:
    """The interpreter to use for child VulnShot scripts."""
    return sys.executable
