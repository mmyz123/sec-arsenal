"""
配置层
优先级: CLI 参数 > 环境变量 RECONBOT_* > 默认值
默认输出目录: 当前工作目录下 ./recon_todo（向后兼容 sec-recon skill 契约）
所有函数按需（调用时）求值，不缓存运行时环境
"""
import os
from pathlib import Path

# 默认子目录名（纯常量，不依赖运行时环境）
_DEFAULT_OUTPUT_SUBDIR = "recon_todo"


def get_output_dir() -> Path:
    """
    输出目录解析（按需求值）:
    1. 环境变量 RECONBOT_OUTPUT_DIR（可跨目录固定输出位置）
    2. 当前工作目录 ./recon_todo（与 sec-recon skill 契约一致，向后兼容）
    """
    env = os.environ.get("RECONBOT_OUTPUT_DIR")
    if env:
        return Path(env)
    return Path.cwd() / _DEFAULT_OUTPUT_SUBDIR


def get_tool_dir() -> Path:
    """
    外部工具目录解析（按需求值）:
    1. 环境变量 RECONBOT_TOOL_DIR
    2. ~/.reconbot/tools
    """
    env = os.environ.get("RECONBOT_TOOL_DIR")
    if env:
        return Path(env)
    return Path.home() / ".reconbot" / "tools"


def resolve_output_dir(cli_output: str | None) -> Path:
    """
    输出目录单一出口（优先级: -o 参数 > env RECONBOT_OUTPUT_DIR > 默认 ./recon_todo）
    :param cli_output: CLI 传入的 -o 值（可为 None）
    """
    if cli_output:
        return Path(cli_output)
    return get_output_dir()
