# -*- coding: utf-8 -*-
"""模拟器与 APP 生命周期路由（S5 拆分自 app.py，路径/行为 1:1 不变）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.device import lifecycle as m1
from secdroid.server.deps import _call

router = APIRouter()


@router.post("/lifecycle/install_apk", summary="安装APK+授权+重置数据，返回包名/主Activity")
def install_apk(body: dict[str, Any] = Body(default={})):
    """body: {apk_path, package_name?, grant_permissions?, reset_data?, timeout?, serial?}"""
    return _call(m1.install_apk, body)


@router.post("/lifecycle/reset_app", summary="强制清空应用数据/缓存/进程")
def reset_app(body: dict[str, Any] = Body(default={})):
    """body: {package_name, serial?}"""
    return _call(m1.reset_app, body)


@router.post("/lifecycle/start_app", summary="冷启动APP到前台")
def start_app(body: dict[str, Any] = Body(default={})):
    """body: {package_name, activity?, kill_first?, serial?}"""
    return _call(m1.start_app, body)


@router.post("/lifecycle/stop_app", summary="强杀APP全部进程")
def stop_app(body: dict[str, Any] = Body(default={})):
    """body: {package_name, serial?}"""
    return _call(m1.stop_app, body)


@router.post("/lifecycle/device_status", summary="ADB状态/root状态/前台页面")
def device_status(body: dict[str, Any] = Body(default={})):
    """body: {serial?}（T3 多设备定向，缺省走默认设备）"""
    return _call(lambda **_: m1.get_device_status(), body)
