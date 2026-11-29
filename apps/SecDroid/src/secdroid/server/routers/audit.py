# -*- coding: utf-8 -*-
"""编排层路由（S5 拆分自 app.py）：orchestrator 惰性导入（A3 修复）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.server.deps import _call, _merge_options, _serial_to_device

router = APIRouter()


def _orch():
    from secdroid import orchestration as orch  # 惰性导入：首次请求时才加载编排层
    return orch


@router.post("/audit/plan_target", summary="静态规划：指纹+manifest攻击面+deeplink+API扫描+WebView，输出下一步该测什么")
def plan_target(body: dict[str, Any] = Body(default={})):
    """body: {apk_path, options?, manifest_text?, sources_dir?}
       离线/缓存：可注入 manifest_text 与 sources_dir 跳过反编译"""
    return _call(_orch().plan_target, body)


@router.post("/audit/audit_apk", summary="端到端编排（stages 控制 static/dynamic/traffic/frida）")
def audit_apk(body: dict[str, Any] = Body(default={})):
    """body: {apk_path, options?, serial?}  serial=T3 多设备定向（等价 options.serial）"""
    return _call(_orch().audit_apk, _merge_options(body))


@router.post("/audit/audit_apk_dynamic", summary="端到端动态编排 glue：代理+抓包+遍历+明文/隐私检测（需设备）")
def audit_apk_dynamic(body: dict[str, Any] = Body(default={})):
    """body: {pkg, options?, serial?}  serial=T3 多设备定向（等价 options.serial）"""
    return _call(_orch().audit_apk_dynamic, _merge_options(body))


@router.post("/audit/auto", summary="auto_audit 半自治闭环：静态规划->动态执行->再规划（无设备只跑静态并给 next_steps）")
def auto_audit(body: dict[str, Any] = Body(default={})):
    """body: {apk_path?, manifest_text?, sources_dir?, storage_samples?,
        traffic_samples?, device?, serial?, max_rounds?}  serial=device 兜底（T3）"""
    return _call(_orch().auto_audit, _serial_to_device(body))


@router.post("/audit/batch_audit", summary="目录多 APK 批量审计并汇总（CI 可按 high 阈值出 exit_code）")
def batch_audit(body: dict[str, Any] = Body(default={})):
    """body: {apk_dir, options?, serial?, devices?, serial_map?}
       options.triage=true 时先跑 batch_triage 前置分诊（risk_score 降序）再审计
       T3 多设备：顶层 serial/devices/serial_map 合并进 options；devices 按序轮转分配，
       动态+互不相同的显式 serial 才放开 workers>1 并发"""
    return _call(_orch().batch_audit, _merge_options(body))
