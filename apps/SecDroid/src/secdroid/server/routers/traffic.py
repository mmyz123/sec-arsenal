# -*- coding: utf-8 -*-
"""网络流量抓包/改包/重放路由（S5 拆分自 app.py）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.collection import traffic as m6
from secdroid.server.deps import _call

router = APIRouter()


@router.post("/traffic/proxy_start", summary="启动mitmdump抓包")
def proxy_start(body: dict[str, Any] = Body(default={})):
    """body: {port?, host?, extra_args?, serial?}"""
    return _call(m6.proxy_start, body)


@router.post("/traffic/proxy_stop", summary="停止mitmdump")
def proxy_stop(body: dict[str, Any] = Body(default={})):
    """body: {serial?}（T3 多设备定向，缺省走默认设备）"""
    return _call(lambda **_: m6.proxy_stop(), body)


@router.post("/traffic/get_traffic", summary="增量/全量返回原始流量")
def get_traffic(body: dict[str, Any] = Body(default={})):
    """body: {incremental?, serial?}"""
    return _call(m6.get_traffic, body)


@router.post("/traffic/set_device_proxy", summary="设置模拟器全局HTTP代理")
def set_device_proxy(body: dict[str, Any] = Body(default={})):
    """body: {host?, port?, serial?}"""
    return _call(m6.set_device_proxy, body)


@router.post("/traffic/clear_device_proxy", summary="清除模拟器全局代理")
def clear_device_proxy(body: dict[str, Any] = Body(default={})):
    """body: {serial?}（T3 多设备定向，缺省走默认设备）"""
    return _call(lambda **_: m6.clear_device_proxy(), body)


@router.post("/traffic/proxy_status", summary="读取模拟器当前代理设置")
def proxy_status(body: dict[str, Any] = Body(default={})):
    """body: {serial?}（T3 多设备定向，缺省走默认设备）"""
    return _call(lambda **_: m6.get_proxy_status(), body)


@router.post("/traffic/push_ca_cert", summary="推送mitmproxy CA证书到模拟器")
def push_ca_cert(body: dict[str, Any] = Body(default={})):
    """body: {serial?}（T3 多设备定向，缺省走默认设备）"""
    return _call(lambda **_: m6.push_ca_cert(), body)


# --- 改写代理（A 改包）---
@router.post("/traffic/proxy_rewrite_start", summary="启动带改写插件的 mitmdump（抓包+改包并存）")
def proxy_rewrite_start(body: dict[str, Any] = Body(default={})):
    """body: {rules?:list, port?, host?, extra_args?, serial?}
       rules 规则结构见 resources/mitm_rewrite.py docstring：
       [{"match":{"url_contains","method"},"request":{"set_headers","set_params","body_replace"},
         "response":{"set_headers","body_replace"}}]"""
    return _call(m6.proxy_rewrite_start, body)


@router.post("/traffic/set_rewrite_rules", summary="热更新改写规则（下一 flow 生效，无需重启）")
def set_rewrite_rules(body: dict[str, Any] = Body(default={})):
    """body: {rules:list, serial?}"""
    return _call(m6.set_rewrite_rules, body)


@router.post("/traffic/get_rewrite_rules", summary="读取当前改写规则")
def get_rewrite_rules(body: dict[str, Any] = Body(default={})):
    """body: {serial?}（T3 多设备定向，缺省走默认设备）"""
    return _call(lambda **_: m6.get_rewrite_rules(), body)


# --- 重放（B）---
@router.post("/traffic/replay_request", summary="机械重发请求（改包验证/竞态测试）；不判定漏洞")
def replay_request(body: dict[str, Any] = Body(default={})):
    """body: {method, url, headers?, body?, proxy?, times?, concurrency?, timeout?}
       proxy=None 默认过当前 mitm；proxy='' 直连；times>1+concurrency>1 做竞态"""
    return _call(m6.replay_request, body)


@router.post("/traffic/replay_flow", summary="从抓包记录条目重放（可覆盖 header/body/params）")
def replay_flow(body: dict[str, Any] = Body(default={})):
    """body: {flow_entry:dict, modifications?:{'set_headers':{},'body':...,'set_params':{}},
       times?, concurrency?, proxy?, timeout?}
       flow_entry 取自 /traffic/get_traffic 的某条"""
    return _call(m6.replay_flow, body)
