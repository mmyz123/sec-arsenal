# -*- coding: utf-8 -*-
"""不安全存储检测（智能层 · P1）

对外接口：
  detect_insecure_storage(pkg=None, files=None)
        -> 扫描 shared_prefs/*.xml、databases/*.db 等里的明文 token/密码/PII
        files: 直接注入 [{path, content}] 用于离线测试；否则按 pkg 走设备采集。

边界：只做"扫描 + 标记"，severity 由规则给出；不采集（除非传入 pkg 时复用 m4 底座）。
对设备采集的失败会明确 fail，不伪造 success。
"""

import re

import secdroid.collection.filesystem as m4
from secdroid.core.finding import make_finding
from secdroid.core.result import fail, ok, wrap_call

# 明文敏感值规则：key 名 或 值形态 命中即标记
# 注意：auth 用边界词，避免误匹配 author / authority
SENSITIVE_KEY_RE = re.compile(
    r"(?i)(token|secret|password|passwd|pwd|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|cookie|session|auth_token|authorization|authentication|"
    r"jwt|bearer|otp|pin)",
    re.IGNORECASE,
)
PII_VALUE_RE = re.compile(
    r"(?i)([a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})|(1[3-9]\d{9})",  # 邮箱 / 手机号
)
PATTERN_HITS = [
    ("token_in_plain_xml", re.compile(r"<string[^>]*name=[\"'][^\"']*(token|secret|password|cookie|jwt|key)[\"'][^>]*>([^<]+)</string>", re.I)),
    ("cleartext_password_field", re.compile(r"<string[^>]*name=[\"'][^\"']*(password|passwd|pwd)[\"'][^>]*>([^<]+)</string>", re.I)),
]


def _scan_file(path, content):
    hits = []
    if content is None:
        return hits
    # key 名敏感
    if SENSITIVE_KEY_RE.search(path) or SENSITIVE_KEY_RE.search(content):
        hits.append({"file": path, "kind": "sensitive_key", "detail": "文件名或内容命中敏感 key 名"})
    # 明文 token/密码 值
    for label, rx in PATTERN_HITS:
        if rx.search(content):
            hits.append({"file": path, "kind": label, "detail": "疑似明文敏感值"})
    # PII 值
    for m in PII_VALUE_RE.finditer(content):
        hits.append({"file": path, "kind": "pii_value", "detail": f"命中 PII: {m.group(0)}"})
    return hits


def _collect_from_device(pkg, serial=None):
    listing = m4.list_app_files(pkg, subdir="", serial=serial)
    if not listing["success"]:
        return None, "list_app_files 失败: {}".format(listing["error"])
    files = []
    _SCAN_SUFFIX = (".xml", ".db", ".db-wal", ".db-shm", ".json")
    for item in listing["data"].get("files", []):
        p = item.get("path", "")
        # 覆盖 shared_prefs、databases、app_webview、Cache 等敏感目录
        if p.endswith(_SCAN_SUFFIX) or "/app_webview/" in p or "/Cache/" in p:
            rf = m4.read_file(p, serial=serial)
            if rf["success"]:
                files.append({"path": p, "content": rf["data"].get("content", "")})
    return files, ""


# 统一 finding schema（T2）：命中类型 -> (CWE, MASVS 控制)
_KIND_META = {
    "cleartext_password_field": ("CWE-312", "MASVS-STORAGE-2"),
    "token_in_plain_xml": ("CWE-312", "MASVS-STORAGE-2"),
    "sensitive_key": ("CWE-522", "MASVS-STORAGE-2"),
    "pii_value": ("CWE-359", "MASVS-STORAGE-1"),
}


def detect_insecure_storage(pkg=None, files=None, serial: str | None = None):
    return wrap_call(_detect_insecure_storage, pkg, files, serial)


def _detect_insecure_storage(pkg=None, files=None, serial=None):
    if files is None and pkg:
        files, err = _collect_from_device(pkg, serial=serial)
        if err:
            return fail(err)
    if not files:
        return fail("未提供 files（离线注入）也未提供可用 pkg（设备采集失败）")
    findings = []
    for f in files:
        if isinstance(f, str):
            f = {"path": f, "content": ""}
        if not isinstance(f, dict):
            continue
        for h in _scan_file(f.get("path", ""), f.get("content", "")):
            cwe, control = _KIND_META.get(h["kind"], ("CWE-312", "MASVS-STORAGE-2"))
            findings.append(make_finding(
                check="insecure_storage",
                severity="high" if h["kind"] in ("cleartext_password_field", "token_in_plain_xml") else "medium",
                cwe=cwe,
                masvs_control=control,
                evidence=h,
                suggest_fix="敏感数据加密存储（EncryptedSharedPreferences / SQLCipher），避免明文落盘",
                component=f.get("path", ""),
                pkg=pkg or "",
            ))
    return ok({
        "findings": findings,
        "count": len(findings),
        "scanned": len(files),
    })
