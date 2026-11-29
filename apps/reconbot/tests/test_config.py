"""core/config.py 配置层测试"""
from pathlib import Path

from reconbot.core.config import get_output_dir, get_tool_dir, resolve_output_dir


def test_env_override_output(monkeypatch):
    monkeypatch.setenv("RECONBOT_OUTPUT_DIR", "C:/custom/out")
    assert get_output_dir() == Path("C:/custom/out")


def test_env_override_tool(monkeypatch):
    monkeypatch.setenv("RECONBOT_TOOL_DIR", "C:/custom/tools")
    assert get_tool_dir() == Path("C:/custom/tools")


def test_default_output_is_cwd_based(monkeypatch):
    """默认输出目录为 cwd 相对 ./recon_todo（与 sec-recon skill 契约一致）"""
    monkeypatch.delenv("RECONBOT_OUTPUT_DIR", raising=False)
    assert get_output_dir() == Path.cwd() / "recon_todo"


def test_default_tool_dir(monkeypatch):
    monkeypatch.delenv("RECONBOT_TOOL_DIR", raising=False)
    assert get_tool_dir() == Path.home() / ".reconbot" / "tools"


def test_resolve_cli_priority():
    assert resolve_output_dir("C:/cli/path") == Path("C:/cli/path")


def test_resolve_falls_back_to_default(monkeypatch):
    monkeypatch.delenv("RECONBOT_OUTPUT_DIR", raising=False)
    assert resolve_output_dir(None) == get_output_dir()

