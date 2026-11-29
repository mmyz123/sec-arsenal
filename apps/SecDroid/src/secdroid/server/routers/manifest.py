# -*- coding: utf-8 -*-
"""Manifest / 组件暴露分析路由（S5 拆分自 app.py）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.detection import manifest as m9
from secdroid.server.deps import _call

router = APIRouter()


@router.post("/manifest/get_manifest", summary="取 manifest 文本（apk 文件走 jadx；包名走 adb pull + jadx）")
def get_manifest(body: dict[str, Any] = Body(default={})):
    """body: {pkg, serial?}"""
    return _call(m9.get_manifest, body)


@router.post("/manifest/analyze_exported", summary="解析 exported 组件清单（含默认导出规则）")
def analyze_exported(body: dict[str, Any] = Body(default={})):
    """body: {pkg?|manifest_text?, serial?}"""
    return _call(m9.analyze_exported, body)


@router.post("/manifest/list_deeplinks", summary="解析 deeplink（scheme://host/path）")
def list_deeplinks(body: dict[str, Any] = Body(default={})):
    """body: {pkg?|manifest_text?, serial?}"""
    return _call(m9.list_deeplinks, body)


@router.post("/manifest/provider_traversal", summary="标记可导遍历的 exported provider")
def provider_traversal(body: dict[str, Any] = Body(default={})):
    """body: {pkg?|manifest_text?, serial?}"""
    return _call(m9.find_provider_traversal, body)


@router.post("/manifest/provider_sqli", summary="Content Provider SQL 注入检测（manifest + 源码扫描）")
def provider_sqli(body: dict[str, Any] = Body(default={})):
    """body: {pkg?|manifest_text?, sources_dir?, serial?}"""
    return _call(m9.find_provider_sqli, body)


@router.post("/manifest/broadcast_risk", summary="Broadcast Receiver 越权检测（导出且无权限保护）")
def broadcast_risk(body: dict[str, Any] = Body(default={})):
    """body: {pkg?|manifest_text?, serial?}"""
    return _call(m9.find_broadcast_risk, body)


@router.post("/manifest/baseline", summary="Manifest 基线检查（allowBackup/debuggable/NSC/明文）")
def manifest_baseline(body: dict[str, Any] = Body(default={})):
    """body: {manifest_text?|pkg?, sources_dir?, pkg_name?, serial?}"""
    return _call(m9.manifest_baseline, body)
