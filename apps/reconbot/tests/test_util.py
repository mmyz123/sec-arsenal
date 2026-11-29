"""util 模块单测: run_cmd 三条降级路径 + 文件名清洗 + IP/CIDR 判定（不启动真实子进程）"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import reconbot.core.util as util_mod
from reconbot.core.config import get_tool_dir
from reconbot.core.util import is_cidr, is_ip, run_cmd, safe_filename, sep_line

# ---------- run_cmd ----------

def test_run_cmd_success_uses_utf8_and_home_cwd(monkeypatch):
    captured: dict = {}

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        captured.update(kw)
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr(util_mod.subprocess, "run", fake_run)
    r = run_cmd(["echo", "hi"], timeout=5)
    assert r.returncode == 0
    assert r.stdout == "ok"
    assert captured["encoding"] == "utf-8"
    assert captured["errors"] == "replace"
    assert captured["timeout"] == 5
    assert captured["capture_output"] is True
    assert captured["cwd"] == str(Path.home())
    # 自动下载的工具目录必须前置到 PATH，否则装好的二进制执行不到
    path_key = next(k for k in captured["env"] if k.upper() == "PATH")
    assert str(get_tool_dir()) in captured["env"][path_key].split(os.pathsep)


def test_build_env_keeps_single_tool_dir(monkeypatch):
    tool_dir = str(get_tool_dir())
    monkeypatch.setenv("PATH", tool_dir + os.pathsep + "C:/Windows")
    env = util_mod._build_env()
    path_key = next(k for k in env if k.upper() == "PATH")
    assert env[path_key].split(os.pathsep).count(tool_dir) == 1


def test_run_cmd_custom_cwd(monkeypatch):
    captured: dict = {}

    def fake_run(cmd, **kw):
        captured.update(kw)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(util_mod.subprocess, "run", fake_run)
    run_cmd("dir", cwd="C:/tmp")
    assert captured["cwd"] == "C:/tmp"


def test_run_cmd_timeout_degrades(monkeypatch):
    def fake_run(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd="x", timeout=1)

    monkeypatch.setattr(util_mod.subprocess, "run", fake_run)
    r = run_cmd(["slow"], timeout=1)
    assert r.returncode == -1
    assert r.stdout == ""
    assert r.stderr == "timeout"


def test_run_cmd_not_found_degrades(monkeypatch):
    def fake_run(cmd, **kw):
        raise FileNotFoundError("missing")

    monkeypatch.setattr(util_mod.subprocess, "run", fake_run)
    r = run_cmd(["nope"])
    assert r.returncode == -1
    assert r.stderr == "not_found"


def test_run_cmd_generic_exception_degrades(monkeypatch):
    def fake_run(cmd, **kw):
        raise RuntimeError("boom")

    monkeypatch.setattr(util_mod.subprocess, "run", fake_run)
    r = run_cmd(["x"])
    assert r.returncode == -1
    assert "boom" in r.stderr


# ---------- 小工具 ----------

def test_safe_filename_strips_illegal_chars():
    assert safe_filename('a<b>c:d/e\\f|g?h*i') == "abcdefghi"


def test_safe_filename_empty_falls_back():
    assert safe_filename("...") == "unnamed"
    assert safe_filename("   ") == "unnamed"


def test_safe_filename_keeps_normal():
    assert safe_filename("资产待办清单_2026-10-18") == "资产待办清单_2026-10-18"


def test_sep_line_default_and_custom():
    assert sep_line() == "-" * 60
    assert sep_line("=", 10) == "=" * 10


def test_is_ip():
    assert is_ip("192.168.1.1") is True
    assert is_ip("::1") is True
    assert is_ip("example.com") is False
    assert is_ip("") is False


def test_is_cidr():
    assert is_cidr("192.168.1.0/24") is True
    assert is_cidr("192.168.1.1") is False   # 合法 IP 但不是 CIDR
    assert is_cidr("nope") is False
