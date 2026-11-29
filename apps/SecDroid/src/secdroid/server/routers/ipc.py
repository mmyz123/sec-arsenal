# -*- coding: utf-8 -*-
"""IPC 组件攻击接口路由（S5 拆分自 app.py）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.core.result import fail, ok
from secdroid.device import intent as m3
from secdroid.server.deps import _call

router = APIRouter()


@router.post("/intent/send_intent", summary="自由构造Intent并执行am start（不校验不修改）")
def send_intent(body: dict[str, Any] = Body(default={})):
    """body: {action?, data?, mime_type?, categories?, component?, flags?, extras?, user?, extra_args?, serial?}
    注：body 即 intent_config 本身（扁平字典），整体作为单参传给底层 send_intent。"""
    return _call(lambda **kw: m3.send_intent(kw), body)


@router.post("/intent/build", summary="纯函数预检：intent_config -> am命令（不执行）")
def build_intent(body: dict[str, Any] = Body(default={})):
    """body: 同 /intent/send_intent；返回将执行的设备命令字符串"""
    try:
        cfg = body.get("intent_config", body)
        return ok({"am_args": m3.build_am_args(cfg), "command": m3.build_am_command(cfg)})
    except Exception as e:
        return fail(f"构造失败: {type(e).__name__}: {e}")
