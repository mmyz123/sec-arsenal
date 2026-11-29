# -*- coding: utf-8 -*-
"""主动验证闭环路由（S5 拆分自 app.py）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.intelligence import verify as m17
from secdroid.server.deps import _call, _merge_options

router = APIRouter()


@router.post("/verify/entry", summary="主动验证闭环：对单条入口型发现下发载荷并观测确认")
def verify_entry(body: dict[str, Any] = Body(default={})):
    """body: {entry, options?, serial?}（需设备；无设备时跳过并返回 skipped，不伪造；
    serial 合并进 options 供定向设备观测）"""
    return _call(m17.verify_entry, _merge_options(body, keys=("serial",)))


@router.post("/verify/findings", summary="对一批入口型发现做主动确认并回写 confirmed")
def verify_findings(body: dict[str, Any] = Body(default={})):
    """body: {findings, options?, serial?}（serial 合并进 options，T3 多设备定向）"""
    return _call(m17.verify_findings, _merge_options(body, keys=("serial",)))
