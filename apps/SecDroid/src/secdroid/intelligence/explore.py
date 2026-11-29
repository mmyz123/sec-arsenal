# -*- coding: utf-8 -*-
"""自动探索与绕过脚本库（智能层 · P2）

对外接口：
  ui_crawl(pkg, max_steps=10)             -> 基于 m2.get_ui_tree 自动点击遍历（需设备）
  fuzz_intent(component, extra_templates)-> 变异 Intent extras，返回待发配置列表（纯函数）
  fuzz_deeplink(deeplink, param_templates)-> 构造畸形 scheme，返回待发 URL 列表（纯函数）
  frida_ssl_pinning_bypass_script()/frida_root_bypass_script() -> 返回 Frida JS 模板（纯函数）
  frida_ssl_pinning_bypass(pkg, ...)/frida_root_bypass(pkg, ...) -> 经 m5.frida_exec_script 下发（需设备）

边界：fuzz_* 只生成"待执行载荷"，由上层用 m3.send_intent / 构造 Intent 真正发送；不直接发、不自动决策。
绕过脚本仅生成/下发，不保证绕过成功（取决于目标保护强度）。
"""

import json
import re
import time
import xml.etree.ElementTree as ET

from secdroid.core import adb
from secdroid.core.logger import get_logger
from secdroid.core.result import SecResult, fail, ok, wrap_call

_log = get_logger("intelligence.explore")

# 仅这些 class 末端精确命中的才视为可交互（避免 "view" 笼统匹配选中一切控件）
CLICKABLE_CLS = ("button", "imagebutton", "imageview", "checkbox",
                 "switch", "radiobutton", "floatingactionbutton")


def _cls_hit(cls):
    c = (cls or "").lower()
    return any(c.endswith(x) for x in CLICKABLE_CLS)


def _select_click_targets(ui_xml):
    """纯函数：从 UI hierarchy XML 抽取可点击节点，返回 [{bounds, rid, text, cls}]。

    选中条件：clickable=true 或 class 末端精确命中交互控件白名单（不再用笼统的 "view"）。
    """
    targets = []
    if not ui_xml:
        return targets
    try:
        root = ET.fromstring(ui_xml)
    except ET.ParseError:
        return targets
    for node in root.iter():
        a = node.attrib
        clickable = str(a.get("clickable", "")).lower() == "true"
        cls = a.get("class", "")
        bounds = a.get("bounds", "")
        if bounds and (clickable or _cls_hit(cls)):
            m = re.findall(r"\d+", bounds)
            if len(m) >= 4:
                targets.append({
                    "bounds": [int(m[0]), int(m[1]), int(m[2]), int(m[3])],
                    "rid": a.get("resource-id", ""),
                    "text": a.get("text", ""),
                    "cls": cls,
                })
    return targets


def ui_crawl(pkg, max_steps=10, click_filter=None, settle_seconds=1.5,
             serial: str | None = None):
    return wrap_call(_ui_crawl, pkg, max_steps, click_filter, settle_seconds, serial)


def _ui_crawl(pkg, max_steps=10, click_filter=None, settle_seconds=1.5, serial=None):
    import secdroid.device.ui as m2
    visited = []
    visited_keys = set()
    warnings = []
    for _ in range(max_steps):
        tree = m2.get_ui_tree(serial=serial)
        if not tree["success"]:
            return ok({"findings": [], "visited": visited, "error": tree["error"],
                       "warnings": warnings})
        targets = _select_click_targets(tree["data"].get("xml", ""))
        if click_filter:
            targets = [t for t in targets if click_filter(t)]
        # 去重：同一 bounds 不重复点，避免死循环
        targets = [t for t in targets if tuple(t["bounds"]) not in visited_keys]
        if not targets:
            break
        t = targets[0]
        visited_keys.add(tuple(t["bounds"]))
        clicked = m2.click(t["bounds"], serial=serial)
        visited.append({"bounds": t["bounds"], "rid": t["rid"], "clicked": clicked["success"]})
        # 等待界面/流量就绪，提升抓包命中
        try:
            if settle_seconds and settle_seconds > 0:
                time.sleep(float(settle_seconds))
        except Exception as e:
            _log.debug("ui_crawl settle 等待失败: %s", e)
        try:
            m2.press_back(serial=serial)  # 回到上级，避免 activity 栈无限加深
        except Exception as e:
            warnings.append(f"press_back 失败（后续步骤可能停留在当前页）: {type(e).__name__}: {e}")
            _log.warning("ui_crawl press_back 失败", exc_info=True)
    return ok({"findings": [{"type": "ui_crawl", "severity": "info",
                              "component": pkg, "evidence": f"遍历 {len(visited)} 步",
                              "suggest_fix": "结合动态阶段观察每步后的界面/流量变化"}],
                "visited": visited, "steps": len(visited), "warnings": warnings})


def fuzz_intent(component, extra_templates=None, actions=None):
    return wrap_call(_fuzz_intent, component, extra_templates, actions)


def _fuzz_intent(component, extra_templates=None, actions=None):
    extra_templates = extra_templates or [
        ["--es", "cmd", "secret"],
        ["--es", "url", "http://evil/"],
        ["--ei", "uid", "-1"],
        ["--ez", "admin", "true"],
    ]
    actions = actions or ["android.intent.action.VIEW"]
    out = []
    for act in actions:
        base = {"action": act, "component": component}
        for tmpl in extra_templates:
            out.append({**base, "extras": list(tmpl)})
        # 组合全部 extras
        combined = []
        for tmpl in extra_templates:
            combined += list(tmpl)
        out.append({**base, "extras": combined})
        # 带 FLAG 变体
        out.append({**base, "extras": list(extra_templates[0]),
                    "flags": ["FLAG_GRANT_READ_URI_PERMISSION", "FLAG_DEBUG_LOG_RESOLUTION"]})
    return ok({"intents": out, "count": len(out)})


def fuzz_deeplink(deeplink, param_templates=None):
    return wrap_call(_fuzz_deeplink, deeplink, param_templates)


def _fuzz_deeplink(deeplink, param_templates=None):
    param_templates = param_templates or ["", "?token=admin", "/../secret", "#", "//evil.com"]
    base = deeplink.rstrip("/")
    out = []
    for p in param_templates:
        out.append(base + p)
    # scheme 混淆：把 myapp:// 换成 MYAPP://、myapp:/、myapp://// 
    out.append(base.replace("://", ":/"))
    out.append(base.replace("://", ":////"))
    return ok({"deeplinks": out, "count": len(out)})


# ---------------------------------------------------------------------------
# 绕过脚本库（Frida JS 模板；纯函数返回字符串）
# ---------------------------------------------------------------------------
def frida_ssl_pinning_bypass_script():
    script = """// SecDroid SSL pinning bypass 模板：覆盖常见校验点
Java.perform(function () {
  var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
  var TrustManager = Java.use('javax.net.ssl.X509TrustManagerExtensions');
  try {
    var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');
    HttpsURLConnection.setHostnameVerifier.implementation = function (v) {
      return true;
    };
  } catch (e) {}
  try {
    var OkHttpBuilder = Java.use('okhttp3.CertificatePinner');
    OkHttpBuilder['check$okhttp'].implementation = function (host, cert) { return; };
  } catch (e) {}
  try {
    var WebViewClient = Java.use('android.webkit.WebViewClient');
    WebViewClient.onReceivedSslError.implementation = function (view, handler, error) {
      handler.proceed();
    };
  } catch (e) {}
  console.log('[bypass] ssl pinning hooks installed');
});
"""
    return ok({"script": script, "note": "经 m5.frida_exec_script(pkg, script, spawn=True) 下发"})


def frida_root_bypass_script():
    # 注意：正则字面量里的 "/" 必须转义（原实现 `/su$|/s?bin/su|...` 在 JS 引擎里
    # 会报 SyntaxError: Unexpected token '.'——两个正则分隔符之间夹了非转义 "/"，
    # 后半段被当成除法表达式）。这里改用 RegExp 构造器，避免字面量转义陷阱。
    script = """// SecDroid root detection bypass 模板：让常见检测 API 返回"未 root"
Java.perform(function () {
  var Runtime = Java.use('java.lang.Runtime');
  var RE_BIN = new RegExp('(?:^|/)(su|magisk|busybox|s?bin\\\\/su)$');
  Runtime.exec.overloads.forEach(function (ov) {
    ov.implementation = function () {
      var a = arguments[0];
      var s = (a && a.toString) ? a.toString() : '';
      if (RE_BIN.test(s)) {
        console.log('[root] blocked exec: ' + s);
        return null;
      }
      return ov.apply(this, arguments);
    };
  });
  try {
    var Build = Java.use('android.os.Build');
    Build.TAGS.value = '';  // 清掉 "test-keys"
  } catch (e) {}
  try {
    var File = Java.use('java.io.File');
    File.exists.implementation = function () {
      var p = this.getAbsolutePath ? this.getAbsolutePath() : '';
      if (RE_BIN.test(p)) return false;
      return this.exists();
    };
  } catch (e) {}
  console.log('[bypass] root detection hooks installed');
});
"""
    return ok({"script": script, "note": "经 m5.frida_exec_script(pkg, script, spawn=True) 下发"})


def frida_ssl_pinning_bypass(pkg, spawn=True, wait_seconds=None, serial: str | None = None):
    """经 m5.frida_exec_script 下发 SSL pinning 绕过脚本（需设备 + frida-server）。"""
    return wrap_call(_frida_run, pkg, "ssl", spawn, wait_seconds, serial)


def frida_root_bypass(pkg, spawn=True, wait_seconds=None, serial: str | None = None):
    """经 m5.frida_exec_script 下发 root 检测绕过脚本（需设备 + frida-server）。"""
    return wrap_call(_frida_run, pkg, "root", spawn, wait_seconds, serial)


def _frida_run(pkg, kind, spawn, wait_seconds, serial=None):
    import secdroid.collection.frida as m5
    if kind == "ssl":
        r = frida_ssl_pinning_bypass_script()
    else:
        r = frida_root_bypass_script()
    if not r["success"]:
        return r
    return m5.frida_exec_script(pkg, r["data"]["script"], spawn=spawn,
                                wait_seconds=wait_seconds, serial=serial)


# ---------------------------------------------------------------------------
# N4：Deep link 参数注入响应差异（需设备；无设备仅返回候选列表）
# ---------------------------------------------------------------------------
_DEFAULT_DL_PAYLOADS = [
    "?token=admin'--", "?id=1 OR 1=1", "/../secret",
    "?debug=true", "?redirect=http://evil.com",
]


def _diff_significant(base, resp):
    """粗略判定 benign 响应与 payload 响应是否"显著差异"（疑似注入命中）。"""
    if base is None or resp is None:
        return {"significant": False, "reason": "缺失基线或响应"}
    b = base if isinstance(base, str) else json.dumps(base, ensure_ascii=False)
    r = resp if isinstance(resp, str) else json.dumps(resp, ensure_ascii=False)
    if b == r:
        return {"significant": False, "reason": "响应一致"}
    # 长度差异超过 50% 或新增错误/敏感关键字 -> 显著
    lb, lr = len(b), len(r)
    if lb and abs(lr - lb) / max(lb, 1) > 0.5:
        return {"significant": True, "reason": "响应长度显著变化"}
    for kw in ("error", "exception", "stacktrace", "sql", "secret", "root"):
        if kw in r.lower() and kw not in b.lower():
            return {"significant": True, "reason": f"响应出现敏感关键字: {kw}"}
    return {"significant": False, "reason": "响应有差异但非显著"}


def deeplink_param_injection(deeplink, param_templates=None, send_fn=None):
    return wrap_call(_deeplink_param_injection, deeplink, param_templates, send_fn)


def _deeplink_param_injection(deeplink, param_templates=None, send_fn=None):
    """对 deeplink 注入良性/恶意参数并比对响应差异。

    - 无 send_fn（无设备）：仅返回候选 payload 列表，不伪造任何结果。
    - 有 send_fn(payload_url)->响应：逐个发送，benign 作基线，显著差异标为可疑。
    send_fn 由上层注入（经 m3.send_intent / 真正打开 deeplink 并采集响应）。
    """
    templates = param_templates or _DEFAULT_DL_PAYLOADS
    base_url = deeplink.rstrip("/")
    candidates = [base_url + p for p in templates]
    if not callable(send_fn):
        return ok({
            "candidates": candidates,
            "tested": 0,
            "flagged": [],
            "note": "需设备执行 send_fn（返回响应/UI树）以比对 benign 与 payload 差异，未执行不伪造",
        })
    flagged = []
    details = {}
    try:
        baseline = send_fn(base_url)
    except Exception:
        baseline = None
    for url in candidates:
        try:
            resp = send_fn(url)
        except Exception:
            resp = None
        d = _diff_significant(baseline, resp)
        if d["significant"]:
            flagged.append(url)
            details[url] = d
    return ok({
        "candidates": candidates,
        "tested": len(candidates),
        "flagged": flagged,
        "details": details,
    })


# ---------------------------------------------------------------------------
# Fuzz 崩溃监控闭环：发送载荷 -> 监控 FATAL EXCEPTION 并把崩溃栈与载荷关联
# ---------------------------------------------------------------------------
def fuzz_crash_monitor(pkg: str, component: str | None = None, deeplink: str | None = None,
                       settle_seconds: float = 3.0, serial: str | None = None) -> SecResult:
    return wrap_call(_fuzz_crash_monitor, pkg, component, deeplink, settle_seconds, serial)


def _fuzz_crash_monitor(pkg, component, deeplink, settle_seconds, serial=None) -> SecResult:
    import secdroid.collection.logcat as m7
    lc0 = m7.get_logcat(clear=True, serial=serial)
    if not lc0["success"]:
        return fail("logcat 清屏失败: {}".format(lc0["error"]))

    payloads = []
    if component:
        for _kind, cfg in (_gen_intent_payloads(component)):
            payloads.append({"kind": _kind, "config": cfg})
    if deeplink:
        for u in _fuzz_deeplink(deeplink).get("data", {}).get("deeplinks", []):
            payloads.append({"kind": "deeplink",
                             "config": {"action": "android.intent.action.VIEW",
                                        "data": u,
                                        "categories": ["android.intent.category.BROWSABLE"]}})
    if not payloads:
        return fail("未生成任何载荷（需提供 component 或 deeplink）")

    import secdroid.device.intent as m3
    sent = 0
    for p in payloads:
        r = m3.send_intent(p["config"], serial=serial)
        sent += 1 if r.get("success") else 0
        time.sleep(0.3)
    time.sleep(float(settle_seconds))

    lc = m7.get_logcat(incremental=False, serial=serial)
    lines = (lc.get("data") or {}).get("lines", []) if lc.get("success") else []
    crashes = []
    i = 0
    while i < len(lines):
        if "FATAL EXCEPTION" in lines[i]:
            block = []
            j = i
            while j < len(lines) and j - i < 40:
                block.append(lines[j])
                if "Process:" in lines[j] and j > i:
                    break
                j += 1
            block_text = chr(10).join(block)
            if pkg in block_text:
                crashes.append(block_text[:2000])
            i = j + 1
        else:
            i += 1
    return ok({
        "pkg": pkg, "payloads": len(payloads), "sent": sent,
        "crashes": crashes, "crash_count": len(crashes),
        "note": "崩溃栈按 FATAL EXCEPTION 块提取并过滤目标包；无崩溃不代表无漏洞",
    })


def _gen_intent_payloads(component):
    r = _fuzz_intent(component)
    return [("intent", cfg) for cfg in r.get("data", {}).get("intents", [])]


# ---------------------------------------------------------------------------
# 广播泄露实测：发送带标记 token 的广播，观测标记是否被其它组件/应用记录
# ---------------------------------------------------------------------------
def broadcast_leak_test(action: str, extras: dict | None = None,
                        target_component: str | None = None,
                        settle_seconds: float = 2.0, serial: str | None = None) -> SecResult:
    return wrap_call(_broadcast_leak_test, action, extras, target_component,
                     settle_seconds, serial)


def _broadcast_leak_test(action, extras, target_component, settle_seconds, serial=None) -> SecResult:
    import secdroid.collection.logcat as m7
    token = f"LEAKMARK{int(time.time() * 1000) % 100000000}"
    m7.get_logcat(clear=True, serial=serial)

    args = [f"am broadcast -a {action}"]
    if target_component:
        args.append(f"-n {target_component}")
    for k, v in (extras or {}).items():
        args.append(f"--es {k} {v}")
    args.append(f"--es leakmark {token}")
    code, out, err = adb.shell(" ".join(args), timeout=30, serial=serial)
    output = (out + err).strip()
    if code != 0:
        return fail(f"am broadcast 失败(code={code}): {output[:200]}")
    time.sleep(float(settle_seconds))

    lc = m7.get_logcat(incremental=False, serial=serial)
    lines = (lc.get("data") or {}).get("lines", []) if lc.get("success") else []
    # 观测标记 = extras 值 + leakmark（接收方未必记录全部 extra，任一值出现在日志即视为被处理）
    markers = [token] + [str(v) for v in (extras or {}).values()]
    observed = [l.strip()[:200] for l in lines if any(m in l for m in markers)]
    return ok({
        "action": action,
        "target_component": target_component or "",
        "token": token,
        "broadcast_output": output[:200],
        "observed": observed,
        "leaked": bool(observed),
        "note": ("标记出现在日志 = 广播内容被组件处理/记录；"
                 "Android 12+ 隐式广播可能不投递 manifest receiver（实测），"
                 "此时应提供 target_component 显式投递"),
    })
