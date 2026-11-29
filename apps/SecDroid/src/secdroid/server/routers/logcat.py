# -*- coding: utf-8 -*-
"""日志采集路由（S5 拆分自 app.py）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.collection import logcat as m7
from secdroid.server.deps import _call

router = APIRouter()


@router.post("/logcat/get", summary="增量/全量返回logcat原始行")
def get_logcat(body: dict[str, Any] = Body(default={})):
    """body: {incremental?, serial?}"""
    return _call(m7.get_logcat, body)


@router.post("/logcat/clear", summary="清空设备与本地logcat缓冲")
def clear_logcat(body: dict[str, Any] = Body(default={})):
    """body: {serial?}（T3 多设备定向，缺省走默认设备）"""
    return _call(lambda **_: m7.clear_logcat(), body)


@router.post("/logcat/watch_sensitive", summary="敏感信息监控流（logcat 关键词轮询标注）")
def watch_sensitive(body: dict[str, Any] = Body(default={})):
    """body: {duration?, keywords?, poll?, serial?}"""
    return _call(m7.watch_sensitive_logcat, body)
