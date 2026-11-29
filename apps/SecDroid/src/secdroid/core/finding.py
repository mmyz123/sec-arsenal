# -*- coding: utf-8 -*-
"""
统一 finding schema（MASVS 覆盖脊柱 · T2）
===========================================

所有智能层检测模块产出的 finding 统一带 severity / cwe / masvs_control，
便于上层 Agent 按严重度排序、按控制域裁剪、直接喂 sec-report/SRC。

对外接口（均为纯函数，返回普通 dict）：
    make_finding(*, check, severity, cwe, masvs_control, evidence,
                 suggest_fix="", pkg="", component="", **extra) -> dict
    SEV_RANK: severity -> 数值序（用于排序与聚合风险分）

设计边界：
  - 构造器只做字段归一，不做任何漏洞判定（severity 由调用方规则给出）；
  - 非法 severity 一律降级为 "info"（不抛异常，不静默保留脏值）；
  - 返回字典在旧结构（type/component/evidence/suggest_fix）之上【增量】
    增加 check / cwe / masvs_control 字段 —— 对既有消费者增量兼容；
  - type 与 check 同值：旧消费者（orchestrator._dedup 按 type 去重）不受影响。
"""

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def make_finding(*, check, severity, cwe, masvs_control, evidence,
                 suggest_fix="", pkg="", component="", **extra) -> dict:
    """构造统一 schema 的 finding（kwargs-only，防位置参数错位）。

    :param check:         检查项标识（同值写入 type 与 check，兼容旧去重键）
    :param severity:      critical/high/medium/low/info（非法值降级 info）
    :param cwe:           CWE 编号（如 "CWE-312"；未知填 ""）
    :param masvs_control: MASVS 控制 ID（如 "MASVS-STORAGE-2"；未知填 ""）
    :param evidence:      原始证据（字符串/字典，原样透传，不加工）
    :param suggest_fix:   修复建议（可空）
    :param pkg:           应用包名（可空；非空时写入 pkg 字段）
    :param component:     组件/文件定位（缺省回落到 pkg）
    :param extra:         其余键原样并入（如 name/exported/reason 等扩展字段）
    :return: 标准 finding 字典
    """
    sev = severity if severity in SEV_RANK else "info"
    finding = {
        "type": check,
        "check": check,
        "severity": sev,
        "cwe": cwe or "",
        "masvs_control": masvs_control or "",
        "component": component or pkg or "",
        "evidence": evidence,
        "suggest_fix": suggest_fix or "",
    }
    if pkg:
        finding["pkg"] = pkg
    for key, value in extra.items():
        if value is not None:
            finding[key] = value
    return finding
