# -*- coding: utf-8 -*-
"""自动探索与绕过脚本库路由（S5 拆分自 app.py）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.intelligence import explore as m15
from secdroid.server.deps import _call

router = APIRouter()


@router.post("/explore/fuzz_intent", summary="变异 Intent extras，返回待发配置列表（纯函数）")
def fuzz_intent(body: dict[str, Any] = Body(default={})):
    """body: {component, extra_templates?, actions?}"""
    return _call(m15.fuzz_intent, body)


@router.post("/explore/fuzz_deeplink", summary="构造畸形 scheme，返回待发 URL 列表（纯函数）")
def fuzz_deeplink(body: dict[str, Any] = Body(default={})):
    """body: {deeplink, param_templates?}"""
    return _call(m15.fuzz_deeplink, body)


@router.post("/explore/ui_crawl", summary="基于 UI 树自动点击遍历（需设备）")
def ui_crawl(body: dict[str, Any] = Body(default={})):
    """body: {pkg, max_steps?, serial?}"""
    return _call(m15.ui_crawl, body)


@router.post("/explore/deeplink_param_injection", summary="Deep link 参数注入响应差异（需设备；无设备返回候选列表）")
def deeplink_param_injection(body: dict[str, Any] = Body(default={})):
    """body: {deeplink, param_templates?, send_fn?}（send_fn 需上层注入，离线仅返回候选）"""
    return _call(m15.deeplink_param_injection, body)


@router.post("/bypass/ssl_pinning_script", summary="返回 SSL pinning 绕过 Frida 脚本（纯函数）")
def ssl_pinning_script(body: dict[str, Any] = Body(default={})):
    """body: {}"""
    return _call(m15.frida_ssl_pinning_bypass_script, body)


@router.post("/bypass/root_script", summary="返回 root 检测绕过 Frida 脚本（纯函数）")
def root_bypass_script(body: dict[str, Any] = Body(default={})):
    """body: {}"""
    return _call(m15.frida_root_bypass_script, body)


@router.post("/bypass/ssl_pinning", summary="经 m5.frida_exec_script 下发 SSL pinning 绕过（需设备+frida）")
def ssl_pinning(body: dict[str, Any] = Body(default={})):
    """body: {pkg, spawn?, wait_seconds?, serial?}"""
    return _call(m15.frida_ssl_pinning_bypass, body)


@router.post("/bypass/root", summary="经 m5.frida_exec_script 下发 root 检测绕过（需设备+frida）")
def root_bypass(body: dict[str, Any] = Body(default={})):
    """body: {pkg, spawn?, wait_seconds?, serial?}"""
    return _call(m15.frida_root_bypass, body)


@router.post("/explore/fuzz_crash_monitor", summary="Fuzz + 崩溃监控闭环（载荷下发 -> FATAL EXCEPTION 关联）")
def fuzz_crash_monitor(body: dict[str, Any] = Body(default={})):
    """body: {pkg, component?, deeplink?, settle_seconds?, serial?}"""
    return _call(m15.fuzz_crash_monitor, body)


@router.post("/explore/broadcast_leak", summary="广播泄露实测：带标记广播 + 日志观测")
def broadcast_leak(body: dict[str, Any] = Body(default={})):
    """body: {action, extras?, target_component?（Android 12+ 隐式广播可能不投递，建议显式）, serial?}"""
    return _call(m15.broadcast_leak_test, body)
