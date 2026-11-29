"""
逐资产测试覆盖标注模块
基于 Phase 8 已采集数据 + playbook 索引做标注，不发起任何新请求
核心原则: 未测 ≠ 安全，not_tested 必须带原因枚举
"""
from __future__ import annotations

from typing import Any

from reconbot.core.constants import (
    REASON_ENUM,
    WEB_NOT_TESTED_CLASSES,
    WEB_TESTED_CLASSES,
)


def _is_reachable(host_info: dict[str, Any], waf_blocked: bool = False) -> bool:
    """主机是否可达（有 url 且非 WAF 拦截）"""
    if not host_info.get("url"):
        return False
    return not (waf_blocked or host_info.get("blocked"))


def build_test_coverage(
    alive_hosts: list[dict[str, Any]],
    vuln_pass: list[dict[str, Any]] | None,
    tested_hosts: set[str] | None = None,
    vulnpass_skipped: bool = False,
) -> list[dict[str, Any]]:
    """
    为每个存活 host 构建一条 coverage 记录
    :param alive_hosts: 存活主机列表 [{host, url, ...}]
    :param vuln_pass: Phase 8 结果 [{host, probed_classes, cors, ...}]
    :param tested_hosts: 断点续跑时已在前次运行测过的主机集合
    :param vulnpass_skipped: Phase 8 是否被 --no-vulnpass 整体跳过
    :return: list[coverage]，数量 == len(alive_hosts)
    """
    tested_hosts = tested_hosts or set()
    vuln_map = {r.get("host", ""): r for r in (vuln_pass or [])}
    coverage = []

    for host_info in alive_hosts:
        host = host_info.get("host", "")
        waf = host_info.get("waf", "None")
        waf_blocked = waf in ("Blocked",) or host_info.get("blocked", False)
        reachable = _is_reachable(host_info, waf_blocked)

        vp = vuln_map.get(host)
        # 前次运行已测但本轮 resume 跳过的主机: 视为已测
        prior_tested = host in tested_hosts and vp is None
        probed = set()
        if vp:
            probed = set(vp.get("probed_classes", []))
        if prior_tested:
            # 无法重放前次 probed，按全类已测标注（成果取 TSV/旧数据不可得则 CLEAN）
            probed = {tc["class"] for tc in WEB_TESTED_CLASSES}

        tested_entries = []
        not_tested_entries = []

        for tc in WEB_TESTED_CLASSES:
            cls = tc["class"]
            if not reachable:
                # 不可达: 全类 skipped_unreachable（不夸大红线外范围）
                not_tested_entries.append({
                    "class": cls,
                    "playbook": tc["playbook"],
                    "reason": "skipped_unreachable",
                    "detail": "主机不可达，未做额外探测" if not waf_blocked
                              else "WAF 拦截，未做额外探测",
                })
                continue
            if cls in probed and vp:
                tested_entries.append({
                    "class": cls,
                    "playbook": tc["playbook"],
                    "result": _extract_result(vp, tc),
                    "detail": _extract_detail(vp, tc),
                })
            elif prior_tested:
                tested_entries.append({
                    "class": cls,
                    "playbook": tc["playbook"],
                    "result": "CLEAN",
                    "detail": "前次运行已完成探测（断点续跑）",
                })
            elif vulnpass_skipped:
                # Phase 8 被 --no-vulnpass 整体跳过
                not_tested_entries.append({
                    "class": cls,
                    "playbook": tc["playbook"],
                    "reason": "not_automated",
                    "detail": "Phase 8 已被 --no-vulnpass 跳过，未执行该类探测",
                })
            else:
                # 可达但该类未实际探测（根请求失败/单类探测异常）
                not_tested_entries.append({
                    "class": cls,
                    "playbook": tc["playbook"],
                    "reason": "skipped_unreachable",
                    "detail": "根请求或该类探测请求失败",
                })

        for nc in WEB_NOT_TESTED_CLASSES:
            reason = "skipped_unreachable" if not reachable else nc["reason"]
            detail = ("主机不可达，未做额外探测" if not reachable
                      else ("WAF 拦截，未做额外探测" if waf_blocked else nc["detail"]))
            not_tested_entries.append({
                "class": nc["class"],
                "playbook": nc["playbook"],
                "reason": reason,
                "detail": detail,
            })

        coverage.append({
            "host": host,
            "reachable": reachable,
            "tested": tested_entries,
            "not_tested": not_tested_entries,
            "results": _summarize_results(tested_entries),
        })

    return coverage


def _extract_result(vp: dict[str, Any], tc: dict[str, Any]) -> str:
    """从 vuln_pass 记录提取该类的判定结果"""
    field = tc["field"]
    if field == "cors":
        return str(vp.get("cors", "CLEAN"))
    if field == "open_redirect":
        return "OPEN_REDIRECT" if vp.get("open_redirect") else "CLEAN"
    if field == "xss":
        return "REFLECTED_XSS" if vp.get("xss") else "CLEAN"
    if field == "sensitive":
        sens = vp.get("sensitive", [])
        if sens:
            if vp.get("catch_all"):
                return "FALSE_POSITIVE"
            return ",".join(sens)
        if vp.get("catch_all"):
            return "CATCH_ALL_FALLBACK"
        return "CLEAN"
    if field == "leak":
        return "STACK_TRACE" if vp.get("leak") else "CLEAN"
    return "CLEAN"


def _extract_detail(vp: dict[str, Any], tc: dict[str, Any]) -> str:
    """从 vuln_pass 记录提取该类的详情"""
    field = tc["field"]
    if field == "cors":
        cors = vp.get("cors", "CLEAN")
        if cors == "CORS_REFLECT_ACAC":
            return "反射任意源+ACAC:true"
        if cors == "CORS_REFLECT_NO_CREDENTIALS":
            return "反射任意源，但未开启ACAC"
        if cors == "CORS_ACAC_ONLY":
            return "仅ACAC:true不反射"
        if cors == "CORS_WILDCARD_ACAC":
            return "ACAO:*+ACAC:true"
        if cors == "CORS_WHITELIST_OK":
            return "固定白名单"
        return "无CORS头"
    if field == "open_redirect":
        if vp.get("open_redirect"):
            return str(vp.get("redirect_detail", "")) or "3xx跳转到授权域外"
        return "无参数可注入"
    if field == "xss":
        return "payload原样反射" if vp.get("xss") else "浅字典0命中"
    if field == "sensitive":
        sens = vp.get("sensitive", [])
        if sens:
            return "命中: " + ",".join(str(s) for s in sens)
        if vp.get("catch_all"):
            return "回显SPA壳(CATCH_ALL)"
        return "强签名0命中"
    if field == "leak":
        return "栈帧回显" if vp.get("leak") else "无畸形GET栈帧回显"
    return ""


def _summarize_results(tested_entries: list[dict[str, Any]]) -> str:
    """汇总该 host 的已测结果为一行成果引用"""
    positives = [t for t in tested_entries
                 if t["result"] not in ("CLEAN", "FALSE_POSITIVE", "CATCH_ALL_FALLBACK")]
    fps = [t for t in tested_entries
           if t["result"] in ("FALSE_POSITIVE", "CATCH_ALL_FALLBACK")]
    parts = []
    if positives:
        parts.append("; ".join(f"{t['class']}={t['result']}" for t in positives))
    if fps:
        parts.append(f"假阳性x{len(fps)}")
    if not parts:
        return "CLEAN"
    return "; ".join(parts)


def build_coverage_summary(coverage: list[dict[str, Any]]) -> dict[str, Any]:
    """
    全局 coverage 汇总
    :return: {hosts_total, hosts_with_full_test, by_class, untested_reason_breakdown}
    """
    hosts_total = len(coverage)
    by_class: dict[str, dict[str, Any]] = {}
    untested_reason_breakdown: dict[str, int] = dict.fromkeys(REASON_ENUM, 0)

    # 初始化所有类
    for tc in WEB_TESTED_CLASSES:
        by_class[tc["class"]] = {"tested": 0, "not_tested": 0}
    for nc in WEB_NOT_TESTED_CLASSES:
        by_class[nc["class"]] = {"tested": 0, "not_tested": 0, "reasons": {}}

    hosts_with_full_test = 0

    for cov in coverage:
        tested_classes = {t["class"] for t in cov.get("tested", [])}
        not_tested = cov.get("not_tested", [])

        for cls in tested_classes:
            if cls in by_class:
                by_class[cls]["tested"] += 1

        for nt in not_tested:
            cls = nt.get("class", "")
            reason = nt.get("reason", "")
            if cls in by_class:
                by_class[cls]["not_tested"] += 1
                if reason:
                    by_class[cls].setdefault("reasons", {})
                    by_class[cls]["reasons"][reason] = (
                        by_class[cls]["reasons"].get(reason, 0) + 1
                    )
            if reason in untested_reason_breakdown:
                untested_reason_breakdown[reason] += 1

        # 全类已测 = 所有 WEB_TESTED_CLASSES 都在 tested 中
        all_tested = all(tc["class"] in tested_classes for tc in WEB_TESTED_CLASSES)
        if all_tested:
            hosts_with_full_test += 1

    return {
        "hosts_total": hosts_total,
        "hosts_with_full_test": hosts_with_full_test,
        "by_class": by_class,
        "untested_reason_breakdown": untested_reason_breakdown,
    }
