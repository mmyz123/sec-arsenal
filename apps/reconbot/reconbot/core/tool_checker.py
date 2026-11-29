"""
外部工具验证模块
三级降级策略: primary -> fallback -> script
支持自动下载的本地工具目录查找
"""
from __future__ import annotations

import logging
import shutil
from pathlib import Path
from typing import Any

from reconbot.core.constants import TOOLS_PATHS

TOOL_SPECS: dict[str, dict[str, Any]] = {
    "subfinder": {
        "primary": "subfinder",
        "fallback": None,
        "script": "仅 crt.sh + openssl SAN",
        "category": "subdomain",
    },
    "assetfinder": {
        "primary": "assetfinder",
        "fallback": None,
        "script": "仅 crt.sh + openssl SAN",
        "category": "subdomain",
    },
    "crtsh": {
        "primary": "curl",
        "fallback": None,
        "script": "requests 库在线查询",
        "category": "subdomain",
    },
    "openssl": {
        "primary": "openssl",
        "fallback": None,
        "script": "ssl 模块连接",
        "category": "subdomain",
    },
    "theHarvester": {
        "primary": "theHarvester",
        "fallback": None,
        "script": "无直接替代 (需手动查询搜索引擎)",
        "category": "subdomain",
    },
    "katana": {
        "primary": "katana",
        "fallback": None,
        "script": "无直接替代",
        "category": "subdomain",
    },
    "amass": {
        "primary": "amass",
        "fallback": None,
        "script": "无直接替代",
        "category": "subdomain",
    },
    "mapcidr": {
        "primary": "mapcidr",
        "fallback": None,
        "script": "Python ipaddress 模块展开",
        "category": "cidr",
    },
    "fscan": {
        "primary": "fscan",
        "fallback": None,
        "script": "socket 并发存活探测",
        "category": "intranet",
    },
    "dnsx": {
        "primary": "dnsx",
        "fallback": None,
        "script": "Python socket.getaddrinfo",
        "category": "dns",
    },
    "httpx": {
        "primary": "httpx",
        "fallback": None,
        "script": "requests 库 HTTP 检测",
        "category": "alive",
    },
    "naabu": {
        "primary": "naabu",
        "fallback": "nmap",
        "script": "socket 并发端口扫描",
        "category": "portscan",
    },
    "nmap": {
        "primary": "nmap",
        "fallback": None,
        "script": "socket 端口探测",
        "category": "portscan",
    },
    "nuclei": {
        "primary": "nuclei",
        "fallback": None,
        "script": "无直接替代",
        "category": "vuln",
    },
}


def _find_tool_on_path(name: str) -> str | None:
    """在 PATH 及本地工具目录中查找可执行文件"""
    result = shutil.which(name)
    if result:
        return result
    for tool_dir in TOOLS_PATHS:
        tool_path = Path(tool_dir) / name
        if tool_path.exists():
            return str(tool_path)
        tool_path_exe = Path(tool_dir) / f"{name}.exe"
        if tool_path_exe.exists():
            return str(tool_path_exe)
    return None


def check_tool(name: str) -> dict[str, Any]:
    """
    检查单个工具的可用性
    返回: dict {available, level, reason, cmd}
    """
    spec = TOOL_SPECS.get(name)
    if not spec:
        return {"available": False, "level": "none", "reason": "未知工具", "cmd": ""}

    primary_cmd = spec["primary"]
    primary_path = _find_tool_on_path(primary_cmd)
    if primary_path:
        return {"available": True, "level": "primary", "reason": "", "cmd": primary_cmd}

    fallback = spec.get("fallback")
    if fallback:
        fallback_path = _find_tool_on_path(fallback)
        if fallback_path:
            return {
                "available": True,
                "level": "fallback",
                "reason": f"首选 {primary_cmd} 未安装，降级为: {fallback}",
                "cmd": fallback,
            }

    return {
        "available": True,
        "level": "script",
        "reason": f"首选 {primary_cmd} 及备选均未安装，降级为: {spec['script']}",
        "cmd": "",
    }


def check_all_tools() -> dict[str, dict[str, Any]]:
    """检查所有工具的可用性，返回字典"""
    results = {}
    for name in TOOL_SPECS:
        results[name] = check_tool(name)
    return results


def check_tools_print(logger: logging.Logger) -> dict[str, dict[str, Any]]:
    """
    检查所有工具并打印结果
    返回: dict
    """
    results = check_all_tools()
    logger.info("工具可用性检查:")
    for name, info in results.items():
        status = "OK" if info["available"] else "MISSING"
        level = info["level"]
        cmd = info["cmd"]
        reason = info["reason"]
        msg = f"  [{status}] {name:<15} level={level:<10}"
        if cmd:
            msg += f" cmd={cmd}"
        if reason:
            msg += f" ({reason})"
        logger.info(msg)
    return results


def get_available_tools() -> list[str]:
    """获取所有可用工具的列表"""
    results = check_all_tools()
    return [name for name, info in results.items() if info["available"]]


def get_tool_cmd(name: str) -> str:
    """获取工具的实际命令名"""
    info = check_tool(name)
    return info["cmd"] or name
