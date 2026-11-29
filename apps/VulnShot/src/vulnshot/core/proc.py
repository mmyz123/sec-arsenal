"""Subprocess helpers with the standard VulnShot environment."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence

from vulnshot.infra.paths import ROOT


def child_env() -> dict[str, str]:
    """Return env dict with UTF-8 encoding + project root in PYTHONPATH for child processes."""
    e = dict(os.environ)
    e["PYTHONIOENCODING"] = "utf-8"
    project_root = ROOT
    sep = ";" if os.name == "nt" else ":"
    existing = e.get("PYTHONPATH", "")
    if project_root not in existing.split(sep):
        e["PYTHONPATH"] = (project_root + sep + existing) if existing else project_root
    return e
def run(cmd: Sequence[str], timeout: float = 30) -> subprocess.CompletedProcess:
    """Run a subprocess with standard VulnShot settings (UTF-8, child_env, errors=replace)."""
    return subprocess.run(
        cmd, capture_output=True, text=True,
        encoding="utf-8", errors="replace",
        env=child_env(), timeout=timeout
    )
def run_powershell(target: str, *args: str, timeout: float = 30,
                   as_command: bool = False) -> subprocess.CompletedProcess:
    """Run a PowerShell script/command with standard flags (-NoProfile -ExecutionPolicy Bypass)."""
    flag = "-Command" if as_command else "-File"
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", flag, target] + list(args)
    return subprocess.run(
        cmd, capture_output=True, text=True,
        encoding="utf-8", errors="replace",
        timeout=timeout
    )
