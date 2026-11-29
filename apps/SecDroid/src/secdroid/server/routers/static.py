# -*- coding: utf-8 -*-
"""APK 静态原始解析路由（S5 拆分自 app.py）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.detection import static as m8
from secdroid.server.deps import _call

router = APIRouter()


@router.post("/static/decompile_raw", summary="反编译APK/XAPK：Manifest/权限/组件/字符串原料，支持多引擎与XAPK")
def decompile_raw(body: dict[str, Any] = Body(default={})):
    """body: {apk_path, output_dir?, deobf?, scan_strings?, timeout?, engine?}
       engine: jadx(默认) | fernflower | vineflower | both；apk_path 支持 .xapk/.apks 容器"""
    return _call(m8.decompile_raw, body)


@router.post("/static/fingerprint_apk", summary="APK指纹识别：框架/HTTP栈/混淆/原生库/SDK（仅返回原始检测事实）")
def fingerprint_apk(body: dict[str, Any] = Body(default={})):
    """body: {apk_path, scan_strings?}"""
    return _call(m8.fingerprint_apk, body)


@router.post("/static/extract_api_calls", summary="扫描反编译源码中的API调用点（按类别返回原始匹配）")
def extract_api_calls(body: dict[str, Any] = Body(default={})):
    """body: {sources_dir, categories?}
       categories 可选子集: retrofit/okhttp/volley/ktor/apollo/koin/urls/auth"""
    return _call(m8.extract_api_calls, body)


@router.post("/static/recover_kotlin_names", summary="从Kotlin元数据恢复混淆类名映射（原始映射，不保证100%）")
def recover_kotlin_names(body: dict[str, Any] = Body(default={})):
    """body: {sources_dir, out_dir?}"""
    return _call(m8.recover_kotlin_names, body)


@router.post("/detection/packer", summary="加固识别（梆梆/爱加密/360/乐固等静态特征）")
def detection_packer(body: dict[str, Any] = Body(default={})):
    """body: {apk_path}"""
    return _call(m8.detect_packer, body)


@router.post("/static/collect_endpoints", summary="API 端点清单汇总（URL/Retrofit 路径去重）")
def collect_endpoints(body: dict[str, Any] = Body(default={})):
    """body: {sources_dir}"""
    return _call(m8.collect_endpoints, body)
