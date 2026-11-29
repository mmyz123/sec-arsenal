# -*- coding: utf-8 -*-
"""Frida 动态运行时路由（S5 拆分自 app.py）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.collection import frida as m5
from secdroid.server.deps import _call

router = APIRouter()


@router.post("/frida/exec_script", summary="附加/孵化进程并执行Agent下发的JS脚本")
def frida_exec_script(body: dict[str, Any] = Body(default={})):
    """body: {package_name, js_script, spawn?, wait_seconds?, serial?}"""
    return _call(m5.frida_exec_script, body)


@router.post("/frida/stop", summary="关闭Frida会话")
def frida_stop(body: dict[str, Any] = Body(default={})):
    """body: {serial?}（T3 多设备定向，缺省走默认设备）"""
    return _call(lambda **_: m5.frida_stop(), body)


@router.post("/frida/logs", summary="拉取脚本运行日志（可增量）")
def frida_logs(body: dict[str, Any] = Body(default={})):
    """body: {clear?, serial?}"""
    return _call(m5.frida_get_logs, body)


@router.post("/frida/status", summary="Frida会话状态")
def frida_status(body: dict[str, Any] = Body(default={})):
    """body: {serial?}（T3 多设备定向，缺省走默认设备）"""
    return _call(lambda **_: m5.frida_status(), body)
