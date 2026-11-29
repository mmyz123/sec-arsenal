"""tool_checker 单测: 三级降级（primary/fallback/script）与 PATH/本地目录查找（不启动子进程）"""
from __future__ import annotations

import logging

import reconbot.core.tool_checker as tc

# ---------- _find_tool_on_path ----------

def test_find_on_path_hit(monkeypatch):
    monkeypatch.setattr(tc.shutil, "which", lambda n: f"/usr/bin/{n}" if n == "nmap" else None)
    assert tc._find_tool_on_path("nmap") == "/usr/bin/nmap"


def test_find_in_tool_dir_exe(monkeypatch, tmp_path):
    monkeypatch.setattr(tc.shutil, "which", lambda n: None)
    monkeypatch.setattr(tc, "TOOLS_PATHS", [str(tmp_path)])
    (tmp_path / "subfinder.exe").write_text("x", encoding="utf-8")
    assert tc._find_tool_on_path("subfinder") == str(tmp_path / "subfinder.exe")


def test_find_in_tool_dir_no_ext(monkeypatch, tmp_path):
    monkeypatch.setattr(tc.shutil, "which", lambda n: None)
    monkeypatch.setattr(tc, "TOOLS_PATHS", [str(tmp_path)])
    (tmp_path / "nuclei").write_text("x", encoding="utf-8")
    assert tc._find_tool_on_path("nuclei") == str(tmp_path / "nuclei")


def test_find_not_anywhere(monkeypatch, tmp_path):
    monkeypatch.setattr(tc.shutil, "which", lambda n: None)
    monkeypatch.setattr(tc, "TOOLS_PATHS", [str(tmp_path)])
    assert tc._find_tool_on_path("ghost") is None


# ---------- check_tool ----------

def test_check_tool_unknown():
    r = tc.check_tool("no-such-tool")
    assert r == {"available": False, "level": "none", "reason": "未知工具", "cmd": ""}


def test_check_tool_primary(monkeypatch):
    monkeypatch.setattr(tc.shutil, "which", lambda n: "/x/subfinder" if n == "subfinder" else None)
    r = tc.check_tool("subfinder")
    assert r["available"] is True
    assert r["level"] == "primary"
    assert r["cmd"] == "subfinder"


def test_check_tool_fallback(monkeypatch):
    # naabu 缺失、nmap 存在 → fallback
    monkeypatch.setattr(tc.shutil, "which", lambda n: "/x/nmap" if n == "nmap" else None)
    monkeypatch.setattr(tc, "TOOLS_PATHS", [])
    r = tc.check_tool("naabu")
    assert r["available"] is True
    assert r["level"] == "fallback"
    assert r["cmd"] == "nmap"
    assert "降级为: nmap" in r["reason"]


def test_check_tool_script_level(monkeypatch):
    monkeypatch.setattr(tc.shutil, "which", lambda n: None)
    monkeypatch.setattr(tc, "TOOLS_PATHS", [])
    r = tc.check_tool("subfinder")
    assert r["available"] is True      # 有脚本替代方案仍算可用
    assert r["level"] == "script"
    assert r["cmd"] == ""
    assert "降级为" in r["reason"]


# ---------- 批量接口 ----------

def test_check_all_tools_covers_every_spec(monkeypatch):
    monkeypatch.setattr(tc.shutil, "which", lambda n: None)
    monkeypatch.setattr(tc, "TOOLS_PATHS", [])
    out = tc.check_all_tools()
    assert set(out.keys()) == set(tc.TOOL_SPECS.keys())
    assert all(v["level"] == "script" for v in out.values())


def test_check_tools_print_logs_each(monkeypatch, caplog):
    monkeypatch.setattr(tc.shutil, "which", lambda n: None)
    monkeypatch.setattr(tc, "TOOLS_PATHS", [])
    lg = logging.getLogger("test_tool_checker")
    with caplog.at_level(logging.INFO, logger="test_tool_checker"):
        out = tc.check_tools_print(lg)
    assert "工具可用性检查" in caplog.text
    assert "[OK]" in caplog.text and "level=script" in caplog.text
    assert len(out) == len(tc.TOOL_SPECS)


def test_get_available_tools(monkeypatch):
    monkeypatch.setattr(tc.shutil, "which", lambda n: None)
    monkeypatch.setattr(tc, "TOOLS_PATHS", [])
    names = tc.get_available_tools()
    # script 级也算可用 → 应覆盖全部工具
    assert set(names) == set(tc.TOOL_SPECS.keys())


def test_get_tool_cmd_prefers_level_cmd(monkeypatch):
    monkeypatch.setattr(tc.shutil, "which", lambda n: "/x/nmap" if n == "nmap" else None)
    monkeypatch.setattr(tc, "TOOLS_PATHS", [])
    assert tc.get_tool_cmd("naabu") == "nmap"
    # script 级无 cmd → 回退为工具名本身
    assert tc.get_tool_cmd("subfinder") == "subfinder"


# ---------- check_tools_print: cmd 存在时拼进日志 ----------

def test_check_tools_print_includes_cmd_and_reason(monkeypatch, caplog):
    """cmd 非空时拼 cmd=；reason 非空时括号附注"""
    import logging

    monkeypatch.setattr(tc, "check_all_tools", lambda: {
        "nmap": {"available": True, "level": "full", "cmd": "nmap", "reason": ""},
        "naabu": {"available": False, "level": "script", "cmd": "", "reason": "未安装"},
    })
    lg = logging.getLogger("test_tc")
    with caplog.at_level("INFO", logger="test_tc"):
        out = tc.check_tools_print(lg)
    assert out["nmap"]["available"] is True
    msgs = [r.message for r in caplog.records]
    assert any("cmd=nmap" in m for m in msgs)
    assert any("(未安装)" in m for m in msgs)
