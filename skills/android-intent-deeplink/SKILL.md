---
name: android-intent-deeplink
description: >-
  Android Intent / deeplink attack-surface testing playbook. Use when auditing APK for attacker-controllable deeplinks, Intent parameter injection, unvalidated extras leading to sensitive actions, implicit-intent hijacking, intent redirection, and WebView/component launch via crafted URI. Driven by sec-workflow Part 2 + secdroid base (list_deeplinks / fuzz_intent / fuzz_deeplink / deeplink_param_injection / send_intent). Maps to OWASP MASVS-PLATFORM.
---

**执行契约（照 sec-workflow 执行）**：须在 `sec-workflow` **第二部分（软件测试）** 编排下加载，由 `secdroid` 底座提供机械+智能层（模块 ⑨ Manifest deeplink / 模块 ⑮ 探索 / 模块 ③ IPC）。落库 finding 前须对照本 playbook checklist / CWE / MASVS·MASTG 口径，并满足 `secdroid` §D 四字段。输出对齐 `sec-report` §1.2 Android 专项。

# SKILL: Android Intent / Deeplink Attack Surface

> **AI LOAD INSTRUCTION**: Load for any APK after Manifest enumeration. Focus on `action=VIEW` deeplinks with `scheme∈{http,https}`, attacker-controllable Intent extras, param injection via deeplink, implicit-intent hijacking, intent redirection, and crafted URI launching WebView/component. Base is `secdroid` (module ⑨ `list_deeplinks`; module ⑮ `fuzz_intent` / `fuzz_deeplink` / `deeplink_param_injection`; module ③ `send_intent`). Standard baseline: OWASP MASVS-PLATFORM (Implicit Intent Hijacking / Intent Redirection / Unsafe Deep Links).

### 速查（基于原文）

- **触发关键词**：deeplink、Intent 注入、参数注入、隐式 Intent 劫持、Intent Redirection、开放重定向式劫持
- **核心检测**：
  ```
  secdroid list_deeplinks / fuzz_intent / fuzz_deeplink / deeplink_param_injection / send_intent
  ```
- **验证要点**：
  - deeplink 接受外部 URI 驱动敏感动作（无确认）= 中–高危；导出组件经 deeplink 绕过权限 = 中危
  - 动态（需设备）`send_intent` 显式 `component=pkg/cls` 强攻；隐式 Intent 劫持用 POC 应用验证

## 1. WHEN TO LOAD THIS SKILL

Load at `sec-workflow` Part 2 static enumeration — deeplink / Intent surface inventory, then dynamic verify (craft malicious URI/Intent to trigger unauthorized action).

## 2. CHECKLIST (CWE / MASVS)

| Check | Vuln | CWE | MASVS / severity base |
|---|---|---|---|
| Deeplink accepts external URI to drive sensitive action (no confirm) | Unauthorized operation | CWE-939 / CWE-926 | MASVS-PLATFORM; Medium–High |
| Intent extra unvalidated, used in sensitive logic | Intent injection | CWE-939 | MASVS-PLATFORM; Medium |
| Deeplink param injection → WebView loads malicious URL | Remote content injection | CWE-79 / CWE-939 | MASVS-PLATFORM; Medium–High |
| Implicit Intent hijacked by malicious app (no explicit component/pkg) | Implicit intent hijack | CWE-927 | MASVS-PLATFORM; Low–Medium |
| Exported component bypasses permission via deeplink (Intent Redirection) | Unauthorized launch | CWE-285 / CWE-926 | MASVS-PLATFORM; Medium |
| App Links unverified → system browser / malicious app intercepts | Open-redirect-style hijack | CWE-601 | MASVS-PLATFORM; Low–Medium |

## 3. QUICK TRIAGE

1. `list_deeplinks` → deeplink list (keep `action=VIEW` with `scheme∈{http,https}`, exclude system-broadcast noise — `secdroid` §B).
2. `fuzz_deeplink`/`deeplink_param_injection` → response-difference probing on params.
3. Dynamic verify (needs device): `send_intent` explicit `component=pkg/cls` forced attack; App Links use `am set-app-links` to force domain ownership (`secdroid` §C); implicit-intent hijack via POC app broadcast/launch.
4. False-positive filter (`secdroid` §B): sink must truly exist in business class; param injection must produce observable behavioral difference to count.

## 4. RELATED ROUTES

- Component exposure: [android-component-exposure](../android-component-exposure/SKILL.md)
- WebView / JSBridge: [android-webview-jsbridge](../android-webview-jsbridge/SKILL.md)
- Base capability overview: [secdroid](../secdroid/SKILL.md)

## 5. REFERENCES

- OWASP MASVS-PLATFORM (Implicit Intent Hijacking / Intent Redirection / Unsafe Deep Links): https://mas.owasp.org/MASVS/
- OWASP MASTG (Android platform interaction / Intent·deeplink testing): https://mas.owasp.org/MASTG/
- Android developer Deep Links / App Links security: https://developer.android.com/privacy-and-security/risks
