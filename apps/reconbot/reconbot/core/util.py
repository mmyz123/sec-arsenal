"""
通用工具模块
提供 subprocess 统一封装、文件名清洗、分隔线等公用方法
"""
from __future__ import annotations

import ipaddress
import os
import re
import subprocess
from pathlib import Path

from reconbot.core.config import get_tool_dir


def _build_env() -> dict[str, str]:
    """构造子进程环境变量: 把本地工具目录前置到 PATH。

    `--install-tools` 会把二进制装到 ~/.reconbot/tools，但该目录默认不在
    PATH 中。不前置的话，tool_checker 能找到工具、run_cmd 却执行不到。
    """
    env = os.environ.copy()
    # Windows 环境块里的键名可能是 "Path" 而非 "PATH"
    path_key = next((k for k in env if k.upper() == "PATH"), "PATH")
    tool_dir = str(get_tool_dir())
    parts = [p for p in env.get(path_key, "").split(os.pathsep) if p]
    if tool_dir not in parts:
        parts.insert(0, tool_dir)
    env[path_key] = os.pathsep.join(parts)
    return env


def run_cmd(cmd: str | list[str], timeout: int = 60, cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    """
    统一执行外部命令，强制 UTF-8 编码，防止中文 Windows GBK 解码崩溃
    :param cmd: 命令列表 (list) 或字符串 (str)
    :param timeout: 超时秒数
    :param cwd: 工作目录，默认使用用户 HOME 目录
    :return: subprocess.CompletedProcess
    """
    if cwd is None:
        cwd = str(Path.home())
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            cwd=cwd,
            env=_build_env(),
        )
        return result
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            cmd, returncode=-1, stdout="", stderr="timeout"
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess(
            cmd, returncode=-1, stdout="", stderr="not_found"
        )
    except Exception as e:
        return subprocess.CompletedProcess(
            cmd, returncode=-1, stdout="", stderr=str(e)
        )


def safe_filename(name: str) -> str:
    """
    清洗文件名，移除 Windows 非法字符
    """
    name = re.sub(r'[<>:"/\\|?*]', "", name)
    name = name.strip(". ")
    return name or "unnamed"


def sep_line(char: str = "-", length: int = 60) -> str:
    """生成分隔线"""
    return char * length


def is_ip(value: str) -> bool:
    """判断字符串是否为合法 IP 地址"""
    try:
        ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False


def is_cidr(value: str) -> bool:
    """判断字符串是否为合法 CIDR"""
    try:
        ipaddress.ip_network(value, strict=False)
        return "/" in value
    except (ValueError, TypeError):
        return False
