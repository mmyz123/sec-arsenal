# -*- coding: utf-8 -*-
"""明文传输 / 证书缺失检测（智能层 · P1）

对外接口：
  detect_cleartext(pkg=None, traffic=None, sources_dir=None, manifest_text=None)
        -> 结合抓包(HTTP) + 静态(usesCleartextTraffic / HostnameVerifier 绕过) 标记明文与证书风险

边界：只做标记；traffic 由上层通过 m6.get_traffic 采集后注入；不联网、不采集。
缺失数据(如未给 traffic)时不伪造 success，只产出可用的 findings 或无。
"""

import os
import re

from secdroid.core.finding import make_finding
from secdroid.core.result import ok, wrap_call
from secdroid.core.scan_skips import ScanSkips

_HOSTNAME_VERIFIER_RE = re.compile(r"setHostnameVerifier\s*\(.*?true", re.S | re.I)
_CLEAR_TRAFFIC_RE = re.compile(r"^http://", re.I)
_MANIFEST_CLEAR_RE = re.compile(r'android:usesCleartextTraffic\s*=\s*["\']true["\']', re.I)


def _norm_url(t):
    """兼容多种抓包返回结构：{url} / {request:{url}} / {uri} / {request:{uri}}。"""
    if not isinstance(t, dict):
        return ""
    req = t.get("request") or {}
    if not isinstance(req, dict):
        req = {}
    return t.get("url") or req.get("url") or t.get("uri") or req.get("uri") or ""


def _scan_sources_network(sources_dir):
    """返回 (hits, degraded)。不可读文件跳过并计入覆盖度告警。"""
    hits = []
    degraded = []
    if not sources_dir or not os.path.isdir(sources_dir):
        return hits, degraded
    skips = ScanSkips(degraded, label="network_scan")
    for root, _d, files in os.walk(sources_dir):
        for fn in files:
            if not (fn.endswith(".java") or fn.endswith(".kt") or fn.endswith(".smali")):
                continue
            path = os.path.join(root, fn)
            try:
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError as e:
                skips.skip(path, e)
                continue
            if _HOSTNAME_VERIFIER_RE.search(text):
                hits.append({"file": fn, "kind": "hostname_verifier_always_true",
                             "detail": "setHostnameVerifier 跳过证书主机名校验"})
    skips.flush()
    return hits, degraded


def detect_cleartext(pkg=None, traffic=None, sources_dir=None, manifest_text=None):
    return wrap_call(_detect_cleartext, pkg, traffic, sources_dir, manifest_text)


def _detect_cleartext(pkg=None, traffic=None, sources_dir=None, manifest_text=None):
    findings = []
    # 1) 抓包命中明文 HTTP（兼容 m6.get_traffic 多种返回结构）
    if traffic:
        clear = []
        for t in traffic:
            url = _norm_url(t)
            if _CLEAR_TRAFFIC_RE.match(str(url or "")):
                clear.append(url)
        if clear:
            findings.append(make_finding(
                check="cleartext_traffic",
                severity="high",
                cwe="CWE-319",
                masvs_control="MASVS-NETWORK-1",
                evidence=clear,
                suggest_fix="全站启用 HTTPS 并对敏感接口做证书校验/锁定",
                component=pkg or "network",
                pkg=pkg or "",
            ))
    # 2) manifest 允许明文
    if manifest_text and _MANIFEST_CLEAR_RE.search(manifest_text):
        findings.append(make_finding(
            check="cleartext_enabled",
            severity="medium",
            cwe="CWE-319",
            masvs_control="MASVS-NETWORK-1",
            evidence="android:usesCleartextTraffic=true",
            suggest_fix="移除该标志，强制 HTTPS",
            component=pkg or "AndroidManifest",
            pkg=pkg or "",
        ))
    # 3) 源码 HostnameVerifier 绕过
    net_hits, degraded = _scan_sources_network(sources_dir)
    for h in net_hits:
        findings.append(make_finding(
            check="hostname_verifier_bypass",
            severity="high",
            cwe="CWE-297",
            masvs_control="MASVS-NETWORK-2",
            evidence=h,
            suggest_fix="移除始终返回 true 的 HostnameVerifier，做正确主机名校验",
            component=h["file"],
        ))
    return ok({"findings": findings, "count": len(findings), "degraded": degraded})
