# -*- coding: utf-8 -*-
"""MASVS 补齐静态检查（T5 · 检测层，基于 jadx 反编译源码，不退化为裸 grep 管道）

对外接口（统一 {success,data,error} 三字段，findings 走 core.finding.make_finding）：
  detect_ui_privacy(sources_dir=None, files=None)
        -> FLAG_SECURE 缺失（截图泄露）/ ClipboardManager 剪贴板 /
           inputType 键盘缓存（textAutoComplete/textAutoCorrect）
           对应 MASVS-STORAGE-4（剪贴板）、MASVS-STORAGE-5（防截图/键盘缓存）
  detect_log_leaks(sources_dir=None, files=None)
        -> Log.v/d/i/w/e(、System.out.print*、logger 调用且附近（±1 行）含
           password/token/secret 等敏感词 -> MASVS-STORAGE-3（CWE-532）
  detect_code_injection(sources_dir=None, files=None)
        -> Runtime.exec / evaluateJavascript / loadUrl('javascript:) /
           extends PreferenceActivity / 隐式 sendBroadcast|startActivity
           对应 MASVS-CODE-1 与 MASVS-PLATFORM-4
  detect_network_security(sources_dir=None, files=None)
        -> SSLCertificateSocketFactory.getInsecure / HostnameVerifier 放行 /
           onReceivedSslError+.proceed / 用 SSLContext 却未装 ProviderInstaller
           对应 MASVS-NETWORK-1/2

设计边界：
  - 机械文本命中（行级窗口辅助上下文），不做可达性/漏洞判定，severity 由规则表给出；
  - 命中即 finding，证据带 file:line，供上层 Agent 人工核对（正则命中 ≠ 漏洞）；
  - 无 sources_dir/files 时如实 fail，不伪造空 findings 当成功。
"""

import os
import re

from secdroid.core.finding import make_finding
from secdroid.core.io import read_text_limited
from secdroid.core.logger import get_logger
from secdroid.core.result import fail, ok, wrap_call

_log = get_logger("detection.masvs_checks")

SRC_SUFFIXES = (".java", ".kt", ".smali")
XML_SUFFIXES = (".xml",)


# ---------------------------------------------------------------------------
# 公共扫描工具（目录 / 注入 files 两种来源统一成 (rel, lineno, line, lines, idx)）
# ---------------------------------------------------------------------------
def _iter_units(sources_dir, files, suffixes):
    if files:
        for f in files:
            if isinstance(f, str):
                f = {"path": f, "content": ""}
            if not isinstance(f, dict):
                continue
            text = f.get("content", "") or ""
            lines = text.splitlines()
            path = str(f.get("path", "?"))
            for i, line in enumerate(lines):
                yield path, i, line, lines, i
        return
    if not sources_dir or not os.path.isdir(sources_dir):
        return
    for root, _dirs, names in os.walk(sources_dir):
        for name in names:
            if not name.lower().endswith(suffixes):
                continue
            path = os.path.join(root, name)
            rel = os.path.relpath(path, sources_dir)
            try:
                lines = read_text_limited(path, 16 * 1024 * 1024).splitlines()
            except OSError as e:
                _log.debug("MASVS 扫描读取失败 %s: %s", path, e)
                continue
            for i, line in enumerate(lines):
                yield rel, i, line, lines, i


def _count_files(sources_dir, files, suffixes):
    if files:
        return len(files)
    if not sources_dir or not os.path.isdir(sources_dir):
        return 0
    n = 0
    for _root, _dirs, names in os.walk(sources_dir):
        n += sum(1 for x in names if x.lower().endswith(suffixes))
    return n


def _read_file_text(sources_dir, rel):
    try:
        with open(os.path.join(sources_dir, rel), encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return ""


def _resolve(sources_dir, files):
    if not sources_dir and not files:
        return False, "需提供 sources_dir（jadx 反编译目录）或 files（离线注入）"
    if sources_dir and not isinstance(sources_dir, str):
        return False, "sources_dir 必须是字符串"
    return True, ""


def _group(kind, hits, severity, cwe, control, suggest_fix, check):
    """把同 kind 的多处命中聚合成一条 finding（与 crypto/webview 的聚合风格一致）。"""
    if not hits:
        return None
    locs = sorted({h if isinstance(h, str) else h[0] for h in hits})
    return make_finding(
        check=check,
        severity=severity,
        cwe=cwe,
        masvs_control=control,
        evidence={"kind": kind, "count": len(locs), "locations": locs[:20]},
        suggest_fix=suggest_fix,
        component=locs[0].split(":")[0] if locs else "",
    )


# ---------------------------------------------------------------------------
# 1) UI 隐私：FLAG_SECURE / 剪贴板 / 键盘缓存
# ---------------------------------------------------------------------------
_CLIPBOARD_RE = re.compile(r"\bClipboardManager\b|\bsetPrimaryClip\s*\(")
_FLAG_SECURE_RE = re.compile(r"\bFLAG_SECURE\b")
_ACTIVITY_UI_RE = re.compile(r"\bsetContentView\s*\(|extends\s+\w*Activity\b|:\s*\w*Activity\s*\(")
_INPUT_TYPE_RE = re.compile(r'inputType\s*=\s*"[^"]*(?:textAutoComplete|textAutoCorrect)[^"]*"')


def detect_ui_privacy(sources_dir=None, files=None):
    return wrap_call(_detect_ui_privacy, sources_dir, files)


def _collect_ui_privacy_hits(sources_dir, files, suffixes):
    """按行扫描剪贴板 / 键盘缓存两类命中 -> (clipboard_locs, inputtype_locs)。

    只看行文本，不含文件级判定（FLAG_SECURE 缺失需整文件视角，见
    _collect_activity_and_secure_files）。
    """
    clipboard, inputtype = [], []
    for rel, _i, line, _lines, _idx in _iter_units(sources_dir, files, suffixes):
        if _CLIPBOARD_RE.search(line):
            clipboard.append(f"{rel}:{_i + 1}")
        if _INPUT_TYPE_RE.search(line):
            inputtype.append(f"{rel}:{_i + 1}")
    return clipboard, inputtype


def _is_source_rel(rel):
    return rel.lower().endswith(SRC_SUFFIXES)


def _collect_activity_and_secure_files(sources_dir, files, suffixes):
    """按行聚合（目录模式）：出现 UI 的文件 / 设置了 FLAG_SECURE 的文件。"""
    activity_files, secure_files = set(), set()
    for rel, _i, line, _lines, _idx in _iter_units(sources_dir, files, suffixes):
        if not _is_source_rel(rel):
            continue
        if _ACTIVITY_UI_RE.search(line):
            activity_files.add(rel)
        if _FLAG_SECURE_RE.search(line):
            secure_files.add(rel)
    return activity_files, secure_files


def _collect_activity_and_secure_by_file(files):
    """按文件聚合（files 注入模式）：FLAG_SECURE 判定需要整文件视角而非单行。"""
    activity_files, secure_files = set(), set()
    for f in files:
        if not isinstance(f, dict):
            continue
        text = f.get("content", "") or ""
        path = str(f.get("path", "?"))
        if _ACTIVITY_UI_RE.search(text):
            activity_files.add(path)
        if _FLAG_SECURE_RE.search(text):
            secure_files.add(path)
    return activity_files, secure_files


# (kind, 取证据列表的函数名, severity, CWE, MASVS 控制项, 修复建议)
_UI_PRIVACY_RULES = (
    ("clipboard_usage", "medium", "CWE-359", "MASVS-STORAGE-4",
     "剪贴板写入敏感内容会跨应用可见：改用内部存储/加密，用完即清（clearPrimaryClip）"),
    ("flag_secure_missing", "low", "CWE-200", "MASVS-STORAGE-5",
     "含界面的 Activity 未设置 WindowManager.LayoutParams.FLAG_SECURE，截图/录屏会泄露页面内容"),
    ("keyboard_cache_inputtype", "low", "CWE-312", "MASVS-STORAGE-5",
     "inputType 含 textAutoComplete/textAutoCorrect 会把输入缓存进词库：改用 textNoSuggestions"),
)


def _ui_privacy_findings(clipboard, missing_secure, inputtype):
    """把三类命中按规则表聚合为 findings（顺序即规则表顺序）。"""
    evidence_by_kind = {
        "clipboard_usage": [(l, "") for l in clipboard],
        "flag_secure_missing": [(l + ":1", "") for l in missing_secure],
        "keyboard_cache_inputtype": [(l, "") for l in inputtype],
    }
    findings = []
    for kind, severity, cwe, control, suggest_fix in _UI_PRIVACY_RULES:
        hit = _group(kind, evidence_by_kind[kind], severity, cwe, control,
                     suggest_fix, "ui_privacy")
        if hit:
            findings.append(hit)
    return findings


def _detect_ui_privacy(sources_dir, files):
    okv, err = _resolve(sources_dir, files)
    if not okv:
        return fail(err)
    suffixes = SRC_SUFFIXES + XML_SUFFIXES

    clipboard, inputtype = _collect_ui_privacy_hits(sources_dir, files, suffixes)
    # files 注入模式下 FLAG_SECURE 需要整文件视角：单独按文件聚合
    if files and not sources_dir:
        activity_files, secure_files = _collect_activity_and_secure_by_file(files)
    else:
        activity_files, secure_files = _collect_activity_and_secure_files(
            sources_dir, files, suffixes)

    findings = _ui_privacy_findings(clipboard, sorted(activity_files - secure_files),
                                    inputtype)
    return ok({"findings": findings, "count": len(findings),
               "scanned_files": _count_files(sources_dir, files, suffixes)})


# ---------------------------------------------------------------------------
# 2) 敏感日志泄露（±1 行窗口内含敏感词才算命中，避免普通日志噪音）
# ---------------------------------------------------------------------------
_LOG_CALL_RE = re.compile(
    r"\bLog\s*\.\s*[vdiew]\s*\("
    r"|\bSystem\s*\.\s*(?:out|err)\s*\.\s*print"
    r"|\b(?:logger|Logger|sLogger)\s*\.\s*\w+\s*\(")
_SENSITIVE_RE = re.compile(
    r"(?i)\b(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|"
    r"authorization|credential|session[_-]?id|private[_-]?key|cookie)\b")


def detect_log_leaks(sources_dir=None, files=None):
    return wrap_call(_detect_log_leaks, sources_dir, files)


def _detect_log_leaks(sources_dir, files):
    okv, err = _resolve(sources_dir, files)
    if not okv:
        return fail(err)
    hits = []
    for rel, i, line, lines, _idx in _iter_units(sources_dir, files, SRC_SUFFIXES):
        if not _LOG_CALL_RE.search(line):
            continue
        window = " ".join(lines[max(0, i - 1): i + 2])
        if _SENSITIVE_RE.search(window):
            hits.append(f"{rel}:{i + 1}")
    finding = _group("sensitive_log", hits, "high", "CWE-532", "MASVS-STORAGE-3",                     "移除敏感字段日志或输出前脱敏（release 构建用 ProGuard 剔除 Log 调用）",
                     "log_leak")
    findings = [finding] if finding else []
    return ok({"findings": findings, "count": len(findings),
               "scanned_files": _count_files(sources_dir, files, SRC_SUFFIXES)})


# ---------------------------------------------------------------------------
# 3) 代码层注入 / RCE / Fragment 注入 / 隐式 Intent
# ---------------------------------------------------------------------------
_RUNTIME_EXEC_RE = re.compile(r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|\bRuntime\s*\.\s*exec\s*\(")
_JS_EVAL_RE = re.compile(r"\bevaluateJavascript\s*\(|\bloadUrl\s*\(\s*[\"']javascript:")
_PREF_ACTIVITY_RE = re.compile(r"extends\s+PreferenceActivity\b|:\s*PreferenceActivity\s*\(")
_IMPLICIT_SEND_RE = re.compile(
    r"\b(?:sendBroadcast|sendOrderedBroadcast|startActivity|startService|bindService)\s*\(")
_EXPLICIT_RE = re.compile(
    r"setComponent\s*\(|setClass\s*\(|setClassName\s*\(|new\s+Intent\s*\([^)]*\.class")


def detect_code_injection(sources_dir=None, files=None):
    return wrap_call(_detect_code_injection, sources_dir, files)


def _detect_code_injection(sources_dir, files):
    okv, err = _resolve(sources_dir, files)
    if not okv:
        return fail(err)
    exec_hits, js_hits, pref_hits, implicit_hits = [], [], [], []
    for rel, i, line, lines, _idx in _iter_units(sources_dir, files, SRC_SUFFIXES):
        loc = f"{rel}:{i + 1}"
        if _RUNTIME_EXEC_RE.search(line):
            exec_hits.append((loc, ""))
        if _JS_EVAL_RE.search(line):
            js_hits.append((loc, ""))
        if _PREF_ACTIVITY_RE.search(line):
            pref_hits.append((loc, ""))
        if _IMPLICIT_SEND_RE.search(line):
            window = "\n".join(lines[i: i + 3])
            if not _EXPLICIT_RE.search(window):
                implicit_hits.append((loc, line.strip()[:160]))
    findings = []
    for hits, kind, sev, cwe, control, fix in (
        (exec_hits, "runtime_exec", "high", "CWE-78", "MASVS-CODE-1",
         "命令拼接执行可被注入：禁用 Runtime.exec 拼接不可信输入，改用参数化白名单"),
        (js_hits, "js_dynamic_eval", "high", "CWE-95", "MASVS-CODE-1",
         "动态拼接 JS 执行存在注入：禁止不可信数据进入 evaluateJavascript/loadUrl(\"javascript:\"）"),
        (pref_hits, "fragment_injection", "high", "CWE-94", "MASVS-CODE-1",
         "PreferenceActivity 允许外部注入 Fragment：升级 androidx 并校验 isValidFragment 或移除该父类"),
        (implicit_hits, "implicit_intent", "medium", "CWE-927", "MASVS-PLATFORM-4",
         "隐式 Intent 可被任意应用拦截/劫持：显式 setComponent/setClass 指定目标组件"),
    ):
        hit = _group(kind, hits, sev, cwe, control, fix, "code_injection")
        if hit:
            findings.append(hit)
    return ok({"findings": findings, "count": len(findings),
               "scanned_files": _count_files(sources_dir, files, SRC_SUFFIXES)})


# ---------------------------------------------------------------------------
# 4) 网络安全细节：getInsecure / HostnameVerifier 放行 / SSL 错误放行 /
#    使用 SSL 却未装 ProviderInstaller（absence 机械判定）
# ---------------------------------------------------------------------------
_GET_INSECURE_RE = re.compile(r"SSLCertificateSocketFactory\s*\.\s*getInsecure\s*\(")
_HOSTNAME_OPEN_RE = re.compile(r"ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\(.*\btrue\b")
_SSL_ERROR_RE = re.compile(r"onReceivedSslError\s*\(")
_PROCEED_RE = re.compile(r"\.proceed\s*\(")
_SSL_CONTEXT_RE = re.compile(r"SSLContext\s*\.\s*getInstance\s*\(|checkServerTrusted\s*\(")
_PROVIDER_INSTALLER_RE = re.compile(r"ProviderInstaller")


def detect_network_security(sources_dir=None, files=None):
    return wrap_call(_detect_network_security, sources_dir, files)


def _detect_network_security(sources_dir, files):
    okv, err = _resolve(sources_dir, files)
    if not okv:
        return fail(err)
    insecure_hits, hostname_hits, sslerr_hits = [], [], []
    uses_ssl_stack = False
    has_provider_installer = False
    for rel, i, line, lines, _idx in _iter_units(sources_dir, files, SRC_SUFFIXES):
        loc = f"{rel}:{i + 1}"
        if _GET_INSECURE_RE.search(line):
            insecure_hits.append((loc, ""))
        if _HOSTNAME_OPEN_RE.search(line):
            hostname_hits.append((loc, ""))
        if _SSL_ERROR_RE.search(line):
            window = "\n".join(lines[i: i + 12])
            if _PROCEED_RE.search(window):
                sslerr_hits.append((loc, ""))
        if _SSL_CONTEXT_RE.search(line):
            uses_ssl_stack = True
        if _PROVIDER_INSTALLER_RE.search(line):
            has_provider_installer = True
    findings = []
    for hits, kind, sev, cwe, control, fix in (
        (insecure_hits, "ssl_get_insecure", "high", "CWE-295", "MASVS-NETWORK-2",
         "getInsecure 返回信任全部证书的 SocketFactory：删除该路径，使用默认校验或自定义 TrustManager 并做证书固定"),
        (hostname_hits, "hostname_verifier_open", "high", "CWE-297", "MASVS-NETWORK-2",
         "HostnameVerifier 放行任意主机名：实现严格校验，禁止 ALLOW_ALL/return true"),
        (sslerr_hits, "ssl_error_proceed", "high", "CWE-295", "MASVS-NETWORK-2",
         "onReceivedSslError 中 proceed() 忽略证书错误：默认 handler.cancel()，异常时中断加载"),
    ):
        hit = _group(kind, hits, sev, cwe, control, fix, "network_security")
        if hit:
            findings.append(hit)
    if uses_ssl_stack and not has_provider_installer:
        findings.append(make_finding(
            check="network_security",
            severity="info",
            cwe="CWE-326",
            masvs_control="MASVS-NETWORK-1",
            evidence={"kind": "provider_installer_absent",
                      "detail": "源码使用 SSLContext/checkServerTrusted 但未见 ProviderInstaller"},
            suggest_fix="在建立 SSL 连接前调用 ProviderInstaller.installIfNeeded(context)，"
                        "失败时降级中断连接而非静默使用旧安全 Provider",
            component="source",
        ))
    return ok({"findings": findings, "count": len(findings),
               "scanned_files": _count_files(sources_dir, files, SRC_SUFFIXES)})
