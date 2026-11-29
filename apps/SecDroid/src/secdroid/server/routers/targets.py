# -*- coding: utf-8 -*-
"""已授权目标持久化路由（S5 拆分自 app.py，原 /config/*）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid import config
from secdroid.core.result import ok
from secdroid.server.deps import _call

router = APIRouter()


@router.post("/config/authorized_target", summary="登记已授权目标(pkg+serial+可选proxy)，落盘免重探")
def authorized_target(body: dict[str, Any] = Body(default={})):
    """body: {pkg, serial, proxy?} -> config.set_authorized_target"""
    return _call(lambda **kw: ok(config.set_authorized_target(**kw)), body)


@router.post("/config/load_target", summary="读取已授权目标配置")
def load_target(body: dict[str, Any] = Body(default={})):
    """body: {}（无参数） -> config.load_target_config"""
    return _call(lambda **_: ok(config.load_target_config()), body)
