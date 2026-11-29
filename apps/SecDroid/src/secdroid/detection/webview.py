# -*- coding: utf-8 -*-
"""WebView / JSBridge 检测（智能层 · P1）

对外接口：
  detect_webview_issues(pkg=None, sources_dir=None, files=None)
        -> 扫描反编译源码里的 WebView 风险 API（addJavascriptInterface / setAllowFileAccess
           / loadUrl(file://) / evaluateJavascript / setJavaScriptEnabled）
        files: 直接注入 [{path, content}] 用于离线测试；否则按 sources_dir 扫描 .java/.kt/.smali。

边界：只做静态扫描 + 标记；不采集、不依赖 m8 的 API 分类（其分类不含 WebView）。
命中记录 file:line 便于定位（.smali 同样可见 addJavascriptInterface 等）。
"""

import os
import re

from secdroid.core.finding import make_finding
from secdroid.core.logger import get_logger
from secdroid.core.result import SecResult, fail, ok, wrap_call
from secdroid.core.scan_skips import ScanSkips

_log = get_logger("detection.webview")

# 统一 finding schema（T2）：WebView 风险 API -> (CWE)；控制域统一 MASVS-PLATFORM-3
API_CWE = {
    "addJavascriptInterface": "CWE-749",
    "setAllowFileAccess": "CWE-22",
    "setJavaScriptEnabled": "CWE-829",
    "evaluateJavascript": "CWE-95",
    "loadUrl": "CWE-200",
    "loadUrl(file://)": "CWE-22",
}
WEBVIEW_CONTROL = "MASVS-PLATFORM-3"

# 关注的 WebView 风险 API（短名匹配源码即可）；severity + 修复建议
RISK_APIS = {
    "addJavascriptInterface": ("high", "暴露 Java 对象给 JS，未做桥接校验易 RCE/越权，应加 @JavascriptInterface 且限定调用方"),
    "setAllowFileAccess": ("high", "允许 file:// 访问，配合 loadUrl 可越权读应用内文件"),
    "setJavaScriptEnabled": ("medium", "开启了 JS 执行，需确认加载内容来源可信"),
    "evaluateJavascript": ("medium", "动态执行 JS，需确认来源可信"),
    "loadUrl": ("info", "核查是否加载 file:/// 或不可信远程 URL"),
}
# loadUrl 的 file:// 特判
FILE_URL_RE = re.compile(r'loadUrl\s*\(\s*["\']file://', re.I)
SRC_SUFFIXES = (".java", ".kt", ".smali")


def _scan_sources(sources_dir):
    """返回 {api: [(file, line), ...], "loadUrl(file://)": [(file, line), ...]}。"""
    hits = {}
    degraded = []
    skips = ScanSkips(degraded, label="webview_scan")
    if not sources_dir or not os.path.isdir(sources_dir):
        return hits, degraded
    for root, _d, files in os.walk(sources_dir):
        for fn in files:
            if not fn.lower().endswith(SRC_SUFFIXES):
                continue
            path = os.path.join(root, fn)
            try:
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    rel = os.path.relpath(path, sources_dir)
                    for lineno, line in enumerate(fh, 1):
                        for api in RISK_APIS:
                            if api in line:
                                hits.setdefault(api, []).append(f"{rel}:{lineno}")
                        m = FILE_URL_RE.search(line)
                        if m:
                            hits.setdefault("loadUrl(file://)", []).append(f"{rel}:{lineno}")
            except OSError as e:
                skips.skip(path, e)
                continue
    skips.flush()
    return hits, degraded


def _scan_files(files):
    hits = {}
    for f in files or []:
        text = f.get("content", "") or ""
        path = f.get("path", "?")
        for lineno, line in enumerate(text.splitlines(), 1):
            for api in RISK_APIS:
                if api in line:
                    hits.setdefault(api, []).append(f"{path}:{lineno}")
            if FILE_URL_RE.search(line):
                hits.setdefault("loadUrl(file://)", []).append(f"{path}:{lineno}")
    return hits


def _pkg_class_from_path(rel_path, sources_dir):
    """从相对 sources_dir 的路径反推 package 与宿主类，用于把 WebView 发现归一到宿主 Activity。

    例：rel=com/x/WebViewActivity.smali -> pkg="com.x", cls="WebViewActivity"
        rel=Main.java (扁平目录) -> pkg="", cls="Main"
    """
    rel = (rel_path or "").replace("\\", "/")
    parts = rel.split("/")
    pkg = ".".join(parts[:-1]) if len(parts) > 1 else ""
    cls = os.path.splitext(parts[-1])[0]
    return pkg, cls


def detect_webview_issues(pkg=None, sources_dir=None, files=None):
    return wrap_call(_detect_webview_issues, pkg, sources_dir, files)


def _detect_webview_issues(pkg=None, sources_dir=None, files=None):
    degraded = []
    if files is not None:
        hits = _scan_files(files)
        src_label = None
    elif sources_dir:
        hits, degraded = _scan_sources(sources_dir)
        src_label = sources_dir
    elif pkg:
        return fail("detect_webview_issues 需提供 sources_dir 或 files（离线注入）；pkg 方式需先反编译得到源码目录")
    else:
        return fail("需提供 sources_dir 或 files（离线注入）")
    if not hits:
        return ok({"findings": [], "count": 0, "risk_apis_checked": list(RISK_APIS.keys()),
                   "degraded": degraded})
    findings = []
    for api, (sev, fix) in RISK_APIS.items():
        locs = hits.get(api)
        if not locs:
            continue
        for loc in locs:
            rel = loc.split(":", 1)[0]
            pkg_name, cls = _pkg_class_from_path(rel, src_label)
            comp = f"{pkg_name}:{cls}.{api}" if pkg_name else f"{cls}.{api}"
            findings.append(make_finding(
                check="webview_risk",
                severity=sev,
                cwe=API_CWE.get(api, "CWE-749"),
                masvs_control=WEBVIEW_CONTROL,
                evidence={"api": api, "locations": [loc]},
                suggest_fix=fix,
                component=comp,
                pkg=pkg or "",
            ))
    if hits.get("loadUrl(file://)"):
        for loc in hits["loadUrl(file://)"]:
            rel = loc.split(":", 1)[0]
            pkg_name, cls = _pkg_class_from_path(rel, src_label)
            comp = "{}:{}.{}".format(pkg_name, cls, "loadUrl(file://)") if pkg_name else "{}.{}".format(cls, "loadUrl(file://)")
            findings.append(make_finding(
                check="webview_risk",
                severity="high",
                cwe=API_CWE["loadUrl(file://)"],
                masvs_control=WEBVIEW_CONTROL,
                evidence={"api": "loadUrl(file://)", "locations": [loc]},
                suggest_fix="避免通过 file:// 加载不可信内容，设置 WebView 安全策略",
                component=comp,
                pkg=pkg or "",
            ))
    return ok({
        "findings": findings,
        "count": len(findings),
        "risk_apis_checked": list(RISK_APIS.keys()),
        "degraded": degraded,
    })


# ---------------------------------------------------------------------------
# WebView 深化审计：JS 桥方法枚举 / PoC 生成 / onReceivedSslError 放行检测
# ---------------------------------------------------------------------------
def webview_deep_audit(sources_dir: str, gen_poc: bool = True) -> SecResult:
    return wrap_call(_webview_deep_audit, sources_dir, gen_poc)


# 参与深审的源码后缀
_DEEP_AUDIT_SUFFIXES = (".java", ".kt", ".smali")
# @JavascriptInterface 注解后向下看几行找方法声明
_JS_ANNOTATION_LOOKAHEAD = 400
_JS_ANNOTATION_DECL_LINES = (1, 4)     # 只看注解行的后 1~3 行
# onReceivedSslError 之后向下看几行找 proceed()
_SSL_LOOKAHEAD_LINES = 12
_SSL_SNIPPET_LIMIT = 160
# PoC 文件名与存放目录（相对 config.DATA_DIR）
_POC_SUBDIR = "poc"
_POC_FILENAME = "jsbridge_poc.html"

# onReceivedSslError 放行 findings 的固定字段
_SSL_FINDING = {
    "check": "webview_ssl_error_proceed",
    "severity": "high",
    "cwe": "CWE-295",
    "masvs_control": "MASVS-NETWORK-2",
    "suggest_fix": "onReceivedSslError 默认 cancel()，禁止 proceed() 忽略证书错误",
}


def _scan_bridges(text, rel, bridges):
    """找 addJavascriptInterface("name", ...) 里的桥名，就地记入 bridges。"""
    idx = text.find("addJavascriptInterface")
    while idx != -1:
        q1 = text.find('"', idx)
        if q1 != -1:
            q2 = text.find('"', q1 + 1)
            if q2 != -1:
                bridges.setdefault(text[q1 + 1:q2], []).append(rel)
        idx = text.find("addJavascriptInterface", idx + 1)


def _scan_js_methods(text, js_methods):
    """找 @JavascriptInterface 注解标注的方法，就地记入 js_methods（去重）。"""
    cls = None   # 懒解析：只有确实命中方法声明时才求类名
    aidx = text.find("@JavascriptInterface")
    while aidx != -1:
        seg_lines = text[aidx: aidx + _JS_ANNOTATION_LOOKAHEAD].splitlines()
        lo, hi = _JS_ANNOTATION_DECL_LINES
        for ml in seg_lines[lo:hi]:
            name = _method_name_from_decl(ml)
            if name:
                if cls is None:
                    cls = _class_name_from_text(text)
                entry = f"{cls}.{name}" if cls else name
                if entry not in js_methods:
                    js_methods.append(entry)
                break
        aidx = text.find("@JavascriptInterface", aidx + 1)


def _scan_ssl_proceed(text, rel):
    """找 onReceivedSslError 里直接 proceed() 的放行写法。返回 0 或 1 条 finding。"""
    eidx = text.find("onReceivedSslError")
    if eidx == -1:
        return []
    for ml in text[eidx:].splitlines()[:_SSL_LOOKAHEAD_LINES]:
        if "proceed()" in ml:
            snippet = ml.strip()[:_SSL_SNIPPET_LIMIT]
            return [make_finding(evidence=snippet, file=rel, snippet=snippet,
                                 **_SSL_FINDING)]
    return []


def _write_jsbridge_poc(bridges, js_methods):
    """把 (桥名 x 方法名) 组合写成 PoC HTML，返回文件路径。"""
    import secdroid.config as _cfg
    _cfg.ensure_dirs()
    poc_dir = os.path.join(str(_cfg.DATA_DIR), _POC_SUBDIR)
    os.makedirs(poc_dir, exist_ok=True)
    poc_path = os.path.join(poc_dir, _POC_FILENAME)
    script_lines = []
    for name in bridges:
        for m in js_methods:
            short = m.split(".")[-1]
            script_lines.append(f'  try {{ {name}["{short}"](); }} catch(e) {{ }}')
    html = ("<!DOCTYPE html><html><body><h1>SecDroid JSBridge PoC</h1>"
            "<script>\n" + "\n".join(script_lines) + "\n</script></body></html>")
    with open(poc_path, "w", encoding="utf-8") as f:
        f.write(html)
    return poc_path


def _webview_deep_audit(sources_dir, gen_poc) -> SecResult:
    if not sources_dir or not os.path.isdir(sources_dir):
        return fail(f"sources_dir 不是有效目录: {sources_dir}")
    bridges: dict[str, list[str]] = {}
    js_methods: list[str] = []
    ssl_hits: list[str] = []
    degraded: list[str] = []
    skips = ScanSkips(degraded, label="webview_deep_audit")
    for root, _dirs, files in os.walk(sources_dir):
        for fn in files:
            if not fn.endswith(_DEEP_AUDIT_SUFFIXES):
                continue
            path = os.path.join(root, fn)
            rel = os.path.relpath(path, sources_dir)
            try:
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError as e:
                skips.skip(path, e)
                continue
            _scan_bridges(text, rel, bridges)
            _scan_js_methods(text, js_methods)
            ssl_hits.extend(_scan_ssl_proceed(text, rel))

    poc_path = ""
    if gen_poc and bridges and js_methods:
        poc_path = _write_jsbridge_poc(bridges, js_methods)

    skips.flush()
    return ok({
        "bridges": {k: sorted(set(v)) for k, v in bridges.items()},
        "bridge_count": len(bridges),
        "js_methods": js_methods,
        "ssl_error_proceed": ssl_hits,
        "poc_html_path": poc_path,
        "degraded": degraded,
        "note": "机械枚举不含形参签名，PoC 调用可能因参数不符失败，需按实际签名调整",
    })


def _method_name_from_decl(line):
    s = line.strip()
    if not s.startswith(("public", "protected")):
        return ""
    p = s.find("(")
    if p == -1:
        return ""
    head = s[:p].split()
    return head[-1] if head and head[-1] not in ("public", "protected", "static", "final") else ""


def _class_name_from_text(text):
    idx = text.find("class ")
    if idx == -1:
        return ""
    seg = text[idx + 6:].split()
    return seg[0] if seg else ""


# ---------------------------------------------------------------------------
# JNI 导出符号枚举（lib/*.so 内 Java_ 前缀符号的字符串级提取）
# ---------------------------------------------------------------------------
def enumerate_jni_symbols(apk_path: str) -> SecResult:
    return wrap_call(_enumerate_jni_symbols, apk_path)


def _enumerate_jni_symbols(apk_path) -> SecResult:
    import zipfile
    apk_path = os.path.abspath(apk_path)
    if not os.path.isfile(apk_path):
        return fail(f"APK 文件不存在: {apk_path}")
    try:
        zf = zipfile.ZipFile(apk_path)
        names = zf.namelist()
    except Exception as e:
        return fail(f"无法读取 APK(zip): {e}")
    out = {}
    prefix = "Java_"
    for n in names:
        if not n.startswith("lib/") or not n.endswith(".so"):
            continue
        try:
            data = zf.read(n)
        except Exception as e:
            # 单个 .so 条目损坏只影响该库的符号枚举，不阻断其他 native 库扫描
            _log.debug("读取 native 库失败 %s: %s", n, e)
            continue
        syms = set()
        idx = data.find(b"Java_")
        while idx != -1:
            j = idx + len(prefix)
            while j < len(data) and (chr(data[j]).isalnum() or data[j] == ord("_")):
                j += 1
            sym = data[idx:j].decode("ascii", "ignore")
            if len(sym) > len(prefix) + 3:
                syms.add(sym)
            idx = data.find(b"Java_", j)
        if syms:
            mapped = []
            for sym in sorted(syms):
                parts = sym[len(prefix):].split("_")
                mapped.append(".".join(parts) if len(parts) > 1 else sym)
            out[os.path.basename(n)] = sorted(set(mapped))
    return ok({"so_count": len(out), "symbols": out,
               "note": "字符串级提取（非 ELF 符号表精确解析），动态注册的 JNI 方法不可见"})
