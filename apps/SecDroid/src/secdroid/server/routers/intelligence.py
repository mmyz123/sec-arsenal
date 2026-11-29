# -*- coding: utf-8 -*-
"""智能层支撑路由：MASVS 覆盖/批量分诊/自定义规则/CVE/AI（S5 拆分自 app.py）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.intelligence import ai_triage as m16
from secdroid.intelligence import batch_triage as m_batch
from secdroid.intelligence import custom_rules as m_rules
from secdroid.intelligence import cve_match as cve
from secdroid.intelligence import masvs_coverage as m_cov
from secdroid.server.deps import _call

router = APIRouter()


@router.post("/intelligence/coverage", summary="findings -> MASVS 覆盖矩阵 + 覆盖率汇总（纯对齐，不判漏洞）")
def coverage(body: dict[str, Any] = Body(default={})):
    """body: {findings: [...]}"""
    return _call(m_cov.build_coverage_matrix, body)


@router.post("/intelligence/batch_triage", summary="目录批量分诊：每 APK 指纹+manifest 事实，按 risk_score 降序")
def batch_triage(body: dict[str, Any] = Body(default={})):
    """body: {apk_dir, options?{recursive?}}"""
    return _call(m_batch.scan_directory, body)


@router.post("/intelligence/custom_rules", summary="自定义规则引擎：JSON 规则(正则)扫描反编译源码，输出统一 findings")
def custom_rules(body: dict[str, Any] = Body(default={})):
    """body: {rules_file?|rules?, sources_dir, recursive?}  规则项: {id,pattern,severity,masvs_control?,cwe?,file_glob?,suggest_fix?}"""
    return _call(m_rules.run_custom_rules, body)


@router.post("/cve/match", summary="用指纹关联已知版本漏洞(内置示例知识库)")
def cve_match(body: dict[str, Any] = Body(default={})):
    """body: {fingerprint?, frameworks?}"""
    return _call(cve.match_cve, body)


@router.post("/ai/triage", summary="AI 推理/降噪：对 findings 做可达性研判与同组件攻击链聚合")
def ai_triage(body: dict[str, Any] = Body(default={})):
    """body: {findings:list, sources_dir?, options?}（llm_call 需上层注入，离线走启发式兜底）"""
    return _call(m16.ai_triage, body)


@router.post("/ai/summarize", summary="AI 摘要：一句话风险总结 + 下一步建议")
def ai_summarize(body: dict[str, Any] = Body(default={})):
    """body: {report}"""
    return _call(m16.ai_summarize, body)
