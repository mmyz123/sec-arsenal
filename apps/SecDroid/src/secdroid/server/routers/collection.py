# -*- coding: utf-8 -*-
"""采集与重打包路由（S5 拆分自 app.py）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.collection import backup as m_backup
from secdroid.collection import repack as m_repack
from secdroid.server.deps import _call

router = APIRouter()


@router.post("/collection/repack", summary="APK 重打包+重签名（apktool b + apksigner/jarsigner）")
def repack_apk_route(body: dict[str, Any] = Body(default={})):
    """body: {apk_path, patches?:[{path,find,replace}], out_dir?, sign?}（仅授权靶机）"""
    return _call(m_repack.repack_apk, body)


@router.post("/device/backup_extract", summary="allowBackup 实际利用：adb backup + ab 解析（自动点确认框）")
def device_backup_extract(body: dict[str, Any] = Body(default={})):
    """body: {pkg, timeout?}"""
    return _call(m_backup.backup_extract, body)
