---
name: android-webview-jsbridge
description: >-
  Android WebView / JSBridge security testing playbook. Use when auditing APK for addJavascriptInterface abuse, file:// access, Javascript Bridge, universal XSS in WebView, and JNI symbol exposure. Driven by sec-workflow Part 2 + secdroid base (detect_webview_issues / webview_deep_audit / enumerate_jni_symbols). Maps to OWASP MASTG-TEST-0334.
---

**执行契约（照 sec-workflow 执行）**：须在 `sec-workflow` **第二部分（软件测试）** 编排下加载，由 `secdroid` 底座提供机械+智能层（模块 ⑪ WebView/JSBridge）。落库 finding 前须对照本 playbook checklist / CWE / MASVS·MASTG 口径，并满足 `secdroid` §D 四字段。输出对齐 `sec-report` §1.2 Android 专项。

# SKILL: Android WebView / JavaScript Bridge

> **AI LOAD INSTRUCTION**: Load for any APK that embeds WebView (almost all). Focus on `addJavascriptInterface` exposing Java objects to JS, `file://`/`content://` access, `setAllowFileAccess`, JS-bridge method abuse, and RCE via reflective methods. Base is `secdroid` (module ⑪ `detect_webview_issues` / `webview_deep_audit` / `enumerate_jni_symbols`). Standard baseline: OWASP MASTG **MASTG-TEST-0334 (Native Code Exposed Through WebViews)**, CWE-749.

### 速查（基于原文）

- **触发关键词**：WebView、addJavascriptInterface、file:// 访问、JSBridge、通用 XSS、JNI 符号暴露
- **核心检测**：
  ```
  secdroid detect_webview_issues / webview_deep_audit / enumerate_jni_symbols
  ```
- **验证要点**：
  - MASTG-TEST-0334 三条同时为真即失败：① JS 启用 ② 至少一处 addJavascriptInterface ③ 至少一 @JavascriptInterface 方法处理敏感数据且可不可信内容触达
  - 动态（需设备+可控 URL/frida）证明 JS 能调危险桥/读本地文件

## 1. WHEN TO LOAD THIS SKILL

Load at `sec-workflow` Part 2 static enumeration — identify WebView usage points and JSBridge exposure, then dynamic verify (load controlled URL to trigger bridge).

## 2. CHECKLIST (CWE / MASVS)

| Check | Vuln | CWE | MASVS / severity base |
|---|---|---|---|
| `addJavascriptInterface(obj,"*")` exposes native method AND WebView loads untrusted URL | Remote JS execution (RCE, API<17 certain) | CWE-749 / CWE-79 | MASVS-PLATFORM; High |
| `setAllowFileAccess(true)` + `file://` readable by JS | Local file theft | CWE-79 / CWE-200 | MASVS-PLATFORM; Medium–High |
| `setJavaScriptEnabled(true)` + loads remote untrusted URL | WebView XSS | CWE-79 | MASVS-PLATFORM; Medium |
| Custom bridge without origin check (use origin-scoped `WebMessageListener`) | Bridge over-authorization | CWE-939 | MASVS-PLATFORM; Medium |
| JNI exports dangerous symbol callable via reflection | Native-layer entry exposure | CWE-749 | MASVS-PLATFORM; Low–Medium |

**MASTG evaluation (MASTG-TEST-0334)**: fail when ALL three hold — ① `setJavaScriptEnabled(true)`; ② at least one `addJavascriptInterface`; ③ at least one `@JavascriptInterface` method handling sensitive data/action reachable from untrusted content (WebView can load arbitrary / weakly-validated URL, or no origin allowlist). MASTG-BEST-0011/0012/0013: safely load files in WebView, disable JS, disable content provider access; prefer origin-scoped `WebMessageListener` over legacy JS bridge.

## 3. QUICK TRIAGE

1. `detect_webview_issues` → WebView config risks (API level / fileAccess / JS enabled).
2. `webview_deep_audit` → POC payload for high-risk points (e.g. craft `javascript:` to call bridge).
3. `enumerate_jni_symbols` → check so exports for sensitive native methods.
4. Dynamic verify (needs device + controlled URL or frida): prove JS can call dangerous bridge / read local file.
5. False-positive filter (`secdroid` §B/C): observe WebView via `watch_sensitive_logcat(keywords=["WebView","loadUrl"])`, never bare `get_logcat`; note obfuscation/reflection/dynamic-load may hide API calls.

## 4. RELATED ROUTES

- Component exposure: [android-component-exposure](../android-component-exposure/SKILL.md)
- Cleartext transmission (bridge over network): [android-cleartext-transmission](../android-cleartext-transmission/SKILL.md)
- Base capability overview: [secdroid](../secdroid/SKILL.md)

## 5. REFERENCES

- MASTG-TEST-0334 Native Code Exposed Through WebViews: https://mas.owasp.org/MASTG/tests/android/MASVS-PLATFORM/MASTG-TEST-0334
- OWASP MASTG (Android WebView / platform interaction testing): https://mas.owasp.org/MASTG/
- Android developer WebView security (addJavascriptInterface / file access): https://developer.android.com/privacy-and-security/risks
