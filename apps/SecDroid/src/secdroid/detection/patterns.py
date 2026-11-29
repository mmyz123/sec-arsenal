# -*- coding: utf-8 -*-
"""源码漏洞模式扫描器（静态 · 补检测覆盖缺口）
================================================

对外接口：
    scan_vuln_patterns(sources_dir) -> 一次扫描四类源码漏洞模式：
      - intent_redirection   不可信 Intent 转发（getParcelableExtra 后 startActivity/startService）
      - pending_intent_mutable  PendingIntent 未带 FLAG_IMMUTABLE（Android 12+ 可变 PI 风险）
      - trust_manager_bypass X509TrustManager.checkServerTrusted 疑似空实现（信任所有证书）
      - sql_injection_global 非 provider 场景的 rawQuery/execSQL 字符串拼接（±4 行窗口）

边界：启发式窗口匹配，命中=疑似（附 file/line/片段），最终判定由上层确认。
"""

import os
import re

from secdroid.core.result import SecResult, fail, ok, wrap_call

_SRC_SUFFIXES = (".java", ".kt")

_UNTRUSTED_GET = re.compile(
    r"getParcelableExtra\s*\(|getIntent\s*\(\s*\)\s*\.getParcelableExtra")
_START_CALL = re.compile(
    r"\b(startActivity|startService|startForegroundService|sendBroadcast)\s*\(")
_PENDING_RE = re.compile(
    r"PendingIntent\.(?:getActivity|getBroadcast|getService|getForegroundService)\s*\(")
_IMMUTABLE_RE = re.compile(r"FLAG_IMMUTABLE")
_SQL_SINK_RE = re.compile(r"\b(?:rawQuery|execSQL)\s*\(")
_SQL_CONCAT_RE = re.compile(r"[\"'][^\"']*(?:WHERE|FROM|SELECT)[^\"']*[\"']\s*\+|\+\s*[A-Za-z_][A-Za-z0-9_]*\s*[,\)]")
_TRUSTMGR_RE = re.compile(r"checkServerTrusted\s*\(")
_THROW_RE = re.compile(r"\bthrow\b")
_VALIDATE_HINT_RE = re.compile(r"(?i)(checkServerTrusted|verify|certificate|X509Certificate|hostname| expiration)")

_WINDOW = 12


def _load(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return ""


# 各类 finding 的固定严重度（detail 里带变量的仍留在各扫描函数里）
_FINDING_SEVERITY = {
    "intent_redirection": "high",
    "pending_intent_mutable": "medium",
    "trust_manager_bypass": "high",
    "sql_injection": "high",
}

# SQL 拼接检测的窗口半径（sink 行上下各 4 行）
_SQL_WINDOW_RADIUS = 4
# TrustManager 只看方法体近邻这几行（签名行含 X509Certificate 参数类型，会误中提示词）
_TRUSTMGR_BODY_LINES = 7


def _finding(path, line, snippet, kind, detail):
    """统一 finding dict 结构（原为四处同构内联字面量）。"""
    return {"kind": kind, "severity": _FINDING_SEVERITY[kind],
            "file": path, "line": line, "snippet": snippet, "detail": detail}


def _scan_intent_redirection(path, lines):
    """不可信 Parcelable 来源行之后 _WINDOW 行内出现转发调用。"""
    findings = []
    for i, ln in enumerate(lines):
        if not _UNTRUSTED_GET.search(ln):
            continue
        window = lines[i + 1: i + 1 + _WINDOW]
        for j, w in enumerate(window):
            if _START_CALL.search(w):
                findings.append(_finding(
                    path, i + j + 2, w.strip()[:200], "intent_redirection",
                    f"getParcelableExtra 之后 {j + 1} 行内出现转发调用（疑似不可信 Intent 重定向）"))
                break
    return findings


def _scan_pending_intent(path, lines):
    """PendingIntent 构造调用后 _WINDOW 行内无 FLAG_IMMUTABLE。"""
    findings = []
    for i, ln in enumerate(lines):
        if _PENDING_RE.search(ln):
            window = lines[i: i + 1 + _WINDOW]
            if not any(_IMMUTABLE_RE.search(w) for w in window):
                findings.append(_finding(
                    path, i + 1, ln.strip()[:200], "pending_intent_mutable",
                    "PendingIntent 构造附近未发现 FLAG_IMMUTABLE（可被劫持/修改）"))
    return findings


def _scan_trust_manager(path, lines):
    """checkServerTrusted 后近邻无 throw、无校验关键词、方法体提前闭合。"""
    findings = []
    for i, ln in enumerate(lines):
        if not _TRUSTMGR_RE.search(ln):
            continue
        body = lines[i + 1: i + _TRUSTMGR_BODY_LINES]
        joined = chr(10).join(body)
        empty_like = (("{" in ln or "{" in joined) and "}" in joined
                      and not _THROW_RE.search(joined)
                      and not _VALIDATE_HINT_RE.search(joined))
        if empty_like:
            findings.append(_finding(
                path, i + 1,
                "; ".join(x.strip() for x in body if x.strip())[:200],
                "trust_manager_bypass",
                "checkServerTrusted 疑似空实现（信任所有证书）——需人工确认"))
    return findings


def _scan_sql_injection(path, lines):
    """sink 行 ±_SQL_WINDOW_RADIUS 行内出现 SQL 关键字拼接。"""
    findings = []
    r = _SQL_WINDOW_RADIUS
    for i, ln in enumerate(lines):
        if not _SQL_SINK_RE.search(ln):
            continue
        window = lines[max(0, i - r): i + r + 1]
        for w in window:
            if _SQL_CONCAT_RE.search(w):
                findings.append(_finding(
                    path, i + 1, ln.strip()[:200], "sql_injection",
                    "rawQuery/execSQL 附近存在 SQL 字符串拼接（非 provider 场景）"))
                break
    return findings


# 四类规则按固定顺序执行，顺序即输出顺序（保持与重构前一致）
_SCAN_RULES = (
    _scan_intent_redirection,
    _scan_pending_intent,
    _scan_trust_manager,
    _scan_sql_injection,
)


def _scan_one(path):
    """对单个源码文件跑全部四类模式扫描，按规则表顺序汇总 finding。"""
    text = _load(path)
    if not text:
        return []
    lines = text.splitlines()
    findings = []
    for scan in _SCAN_RULES:
        findings.extend(scan(path, lines))
    return findings


def scan_vuln_patterns(sources_dir: str) -> SecResult:
    return wrap_call(_scan_vuln_patterns, sources_dir)


def _scan_vuln_patterns(sources_dir) -> SecResult:
    if not sources_dir or not os.path.isdir(sources_dir):
        return fail(f"sources_dir 不是有效目录: {sources_dir}")
    findings = []
    scanned = 0
    for root, _dirs, files in os.walk(sources_dir):
        for fn in files:
            if not fn.lower().endswith(_SRC_SUFFIXES):
                continue
            scanned += 1
            findings.extend(_scan_one(os.path.join(root, fn)))
    by_kind: dict[str, list] = {}
    for f in findings:
        by_kind.setdefault(f["kind"], []).append(f)
    return ok({
        "count": len(findings),
        "scanned_files": scanned,
        "findings": findings,
        "by_kind": {k: len(v) for k, v in by_kind.items()},
        "note": "启发式窗口匹配，命中=疑似；最终判定由上层确认",
    })
