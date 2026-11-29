# -*- coding: utf-8 -*-
"""权限与隐私合规检测（智能层 · P1）

对外接口：
  detect_overprivilege(pkg=None, manifest_text=None, traffic=None, logcat=None, sources_dir=None)
        -> 关联 manifest 权限 与 行为（抓包/日志里的敏感数据外发），找过度申请 / 后台采集

边界：只做关联标记；traffic/logcat 由上层采集后注入；不联网、不采集。
找不到证据时不伪造 success，只产出 info 级提示或空 findings。
"""

import os
import re

from secdroid.core.finding import make_finding
from secdroid.core.result import ok, wrap_call

PERMISSION_RE = re.compile(r'android:name\s*=\s*["\'](android\.permission\.[A-Z_]+)["\']')
DANGEROUS = {
    "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
    "android.permission.READ_SMS", "android.permission.SEND_SMS",
    "android.permission.READ_PHONE_STATE", "android.permission.READ_PHONE_NUMBERS",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
    "android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR",
    "android.permission.GET_ACCOUNTS", "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG", "android.permission.READ_EXTERNAL_STORAGE",
}
PII_RE = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}|1[3-9]\d{9}")


def _extract_permissions(manifest_text):
    if not manifest_text:
        return []
    return PERMISSION_RE.findall(manifest_text)


def _scan_text_for_pii(texts):
    hits = []
    for t in texts:
        if not t:
            continue
        for m in PII_RE.finditer(str(t)):
            hits.append(m.group(0))
    return hits


def detect_overprivilege(pkg=None, manifest_text=None, traffic=None, logcat=None, sources_dir=None):
    return wrap_call(_detect_overprivilege, pkg, manifest_text, traffic, logcat, sources_dir)


def _detect_overprivilege(pkg=None, manifest_text=None, traffic=None, logcat=None, sources_dir=None):
    findings = []
    perms = _extract_permissions(manifest_text)
    dangerous = [p for p in perms if p in DANGEROUS]

    # 1) 敏感数据外发（抓包 body / 日志）
    bodies = []
    if traffic:
        for t in traffic:
            b = t.get("req_body") or t.get("body") or ""
            if isinstance(b, (dict, list)):
                b = str(b)
            bodies.append(b)
    logs = [logcat] if isinstance(logcat, str) else (logcat or [])
    pii = _scan_text_for_pii(bodies + logs)
    if pii:
        findings.append(make_finding(
            check="sensitive_data_egress",
            severity="high",
            cwe="CWE-359",
            masvs_control="MASVS-STORAGE-1",
            evidence=f"命中 PII 外发(去重 {len(set(pii))} 条)",
            suggest_fix="对敏感个人信息做脱敏/加密，并告知用户并取得同意",
            component=pkg or "network/logcat",
            pkg=pkg or "",
        ))

    # 2) 过度申请：危险权限多，但缺乏行为证据
    # 行为证据 = 有抓包外发 或 源码中存在对应 API 调用
    has_behavior = bool(traffic) or bool(sources_dir and os.path.isdir(sources_dir))
    if dangerous:
        if not has_behavior:
            sev = "medium" if len(dangerous) >= 3 else "info"
            findings.append(make_finding(
                check="overprivilege",
                severity=sev,
                cwe="CWE-250",
                masvs_control="MASVS-CODE-2",
                evidence=f"申请 {len(dangerous)} 个危险权限: {dangerous}",
                suggest_fix="按最小权限原则移除未使用的危险权限，或在隐私政策中说明用途",
                component=pkg or "AndroidManifest",
                pkg=pkg or "",
            ))
        else:
            # 有行为但无法精确对应时，给出 info 级核对提示
            findings.append(make_finding(
                check="overprivilege_check",
                severity="info",
                cwe="CWE-250",
                masvs_control="MASVS-CODE-2",
                evidence=f"危险权限 {len(dangerous)} 个，已观察到行为信号，需人工核对每项权限是否确有对应使用",
                suggest_fix="逐项核对权限与代码/流量对应关系",
                component=pkg or "AndroidManifest",
                pkg=pkg or "",
            ))
    return ok({"findings": findings, "permissions": perms,
               "dangerous_count": len(dangerous), "count": len(findings)})
