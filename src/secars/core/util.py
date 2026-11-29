"""Shared generic utilities: subprocess wrapper, filename cleaning, IP/CIDR checks.

Extracted from reconbot.core.util. The reconbot-specific PATH injection for
get_tool_dir is now an optional parameter so the core has no domain imports.
"""
from __future__ import annotations

import ipaddress
import os
import re
import subprocess
from collections.abc import Sequence
from pathlib import Path


def _build_env(prepend_paths: Sequence[str] | None = None) -> dict[str, str]:
    """Build subprocess env; prepend given dirs to PATH (Windows key-case safe)."""
    env = os.environ.copy()
    paths = [str(p) for p in (prepend_paths or []) if p]
    if not paths:
        return env
    path_key = next((k for k in env if k.upper() == "PATH"), "PATH")
    parts = [p for p in env.get(path_key, "").split(os.pathsep) if p]
    for p in reversed(paths):
        if p not in parts:
            parts.insert(0, p)
    env[path_key] = os.pathsep.join(parts)
    return env


def run_cmd(
    cmd: str | list[str],
    timeout: int = 60,
    cwd: str | None = None,
    prepend_paths: Sequence[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run an external command with forced UTF-8 decoding.

    Never raises: returns CompletedProcess(returncode=-1, stderr=<reason>)
    on timeout / not found / other errors.
    """
    if cwd is None:
        cwd = str(Path.home())
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            cwd=cwd,
            env=_build_env(prepend_paths),
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, returncode=-1, stdout="", stderr="timeout")
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, returncode=-1, stdout="", stderr="not_found")
    except Exception as e:
        return subprocess.CompletedProcess(cmd, returncode=-1, stdout="", stderr=str(e))


def safe_filename(name: str) -> str:
    """Remove Windows-illegal characters from a filename."""
    name = re.sub(r'[<>:"/\\|?*]', "", name)
    name = name.strip(". ")
    return name or "unnamed"


def sep_line(char: str = "-", length: int = 60) -> str:
    return char * length


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False


def is_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return "/" in value
    except (ValueError, TypeError):
        return False
