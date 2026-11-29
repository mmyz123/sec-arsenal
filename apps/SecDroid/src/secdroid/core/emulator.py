# -*- coding: utf-8 -*-
"""模拟器生命周期管理封装（MuMu 6.0 / 12）
==================================

对外接口：
    mumu_status(vmindex=0)    查询 MuMu 实例状态（是否启动/Android 引擎版本）
    mumu_launch(vmindex=0)    启动 MuMu 实例（v6 新 CLI，失败自动回退 MuMu 12 旧 CLI）

定位规则：优先从已解析 adb.exe 的同级目录找 MuMuManager.exe
（MuMu 6.0 = nx_main/，MuMu 12 = shell/），再退回常见安装路径。
仅封装命令执行与结果解析，不做任何智能判断。
"""

import json
import os

from secdroid import config
from secdroid.core import runner
from secdroid.core.result import SecResult, fail, ok, wrap_call

_MUMU_MANAGER_CANDIDATES = [
    r"C:\Program Files\Netease\MuMu\nx_main\MuMuManager.exe",
    r"D:\Program Files\Netease\MuMu\nx_main\MuMuManager.exe",
    r"C:\Program Files\Netease\MuMu Player 12\shell\MuMuManager.exe",
    r"C:\Program Files\Netease\MuMuPlayer-12.0\shell\MuMuManager.exe",
]


def _find_mumu_manager() -> str:
    """从 adb 同级目录与常见安装路径探测 MuMuManager.exe；找不到返回 ""。"""
    adb_path = config.resolve_adb_path()
    cands = []
    if adb_path:
        cands.append(os.path.join(os.path.dirname(adb_path), "MuMuManager.exe"))
    cands += _MUMU_MANAGER_CANDIDATES
    for c in cands:
        if os.path.isfile(c):
            return c
    return ""


def _parse_json_out(out: str):
    try:
        return json.loads(out)
    except (ValueError, TypeError):
        return None


def mumu_status(vmindex: int = 0) -> SecResult:
    """查询 MuMu 实例状态。data: {"started", "process_started", "android_version", "raw"}"""
    return wrap_call(_mumu_status, vmindex)


def _mumu_status(vmindex) -> SecResult:
    mgr = _find_mumu_manager()
    if not mgr:
        return fail("未找到 MuMuManager.exe（MuMu 6.0: nx_main/；MuMu 12: shell/）")
    code, out, err = runner.run_text([mgr, "info", "-v", str(vmindex)], timeout=30)
    data = _parse_json_out(out)
    if code != 0 or not isinstance(data, dict) or data.get("errcode") not in (0, None):
        return fail("MuMuManager info 失败(code={}): {}".format(
            code, (data or {}).get("errmsg") or (err or out).strip()[:200]))
    return ok({
        "started": bool(data.get("is_android_started")),
        "process_started": bool(data.get("is_process_started")),
        "android_version": data.get("android_version", ""),
        "manager": mgr,
        "raw": data,
    })


def mumu_launch(vmindex: int = 0) -> SecResult:
    """启动 MuMu 实例（异步命令，返回即已下发；就绪需轮询 mumu_status / adb get-state）。
    优先 MuMu 6.0 新 CLI（control -v N launch），失败回退 MuMu 12 旧 CLI（api -v N launch）。"""
    return wrap_call(_mumu_launch, vmindex)


def _mumu_launch(vmindex) -> SecResult:
    mgr = _find_mumu_manager()
    if not mgr:
        return fail("未找到 MuMuManager.exe（MuMu 6.0: nx_main/；MuMu 12: shell/）")
    code, out, err = runner.run_text(
        [mgr, "control", "-v", str(vmindex), "launch"], timeout=60)
    data = _parse_json_out(out)
    if code != 0 or (isinstance(data, dict) and data.get("errcode") not in (0, None)):
        # 回退 MuMu 12 旧 CLI
        code2, out2, err2 = runner.run_text(
            [mgr, "api", "-v", str(vmindex), "launch"], timeout=60)
        if code2 != 0:
            return fail(f"MuMuManager 启动失败: {(err or out).strip()[:150]} {(err2 or out2).strip()[:150]}")
    return ok({"manager": mgr, "vmindex": vmindex,
               "note": "启动命令已下发；就绪请轮询 mumu_status 或 adb get-state"})
