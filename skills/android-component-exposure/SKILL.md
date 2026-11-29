---
name: android-component-exposure
description: >-
  Android exported component exposure testing playbook. Use when auditing APK/Android app for exported Activity/Service/Receiver/Provider, unsafe Intent handling, Provider traversal/SQLi, and broadcast risk. Driven by sec-workflow Part 2 + secdroid base (analyze_exported / find_provider_traversal / find_provider_sqli / find_broadcast_risk / fuzz_intent). Maps to OWASP MASVS-PLATFORM + MASTG.
---

**执行契约（照 sec-workflow 执行）**：须在 `sec-workflow` **第二部分（软件测试）** 编排下加载，由 `secdroid` 底座提供机械+智能层（模块 ⑨ Manifest / 模块 ⑮ 探索）。本 playbook 不重复工作流；落库 finding 前须对照本 playbook checklist / CWE / MASVS·MASTG 口径，并满足 `secdroid` §D 四字段（`static_evidence`/`dynamic_evidence`/`impact_proof`/`src_verdict`）。输出对齐 `sec-report` §1.2 Android 专项。

# SKILL: Android Exported Component Exposure

> **AI LOAD INSTRUCTION**: Load for any APK target during static enumeration. Focus on `android:exported="true"` components reachable by arbitrary apps, Provider `openFile` traversal / SQLi, broadcast spoofing, and unvalidated Intent extras. Base is `secdroid` (module ⑨ `analyze_exported` / `find_provider_traversal` / `find_provider_sqli` / `find_broadcast_risk`; module ⑮ `fuzz_intent`). Standard baseline: OWASP **MASVS-PLATFORM** (IPC / exported components), MASTG platform-interaction testing (MSTG-PLATFORM-1).

### 速查（基于原文）

- **触发关键词**：导出组件、android:exported=true、Provider 遍历/SQLi、广播伪造、Intent 注入
- **核心检测**：
  ```
  apkanalyzer manifest print app.apk   # 看 exported / permission
  secdroid analyze_exported / find_provider_traversal / find_provider_sqli / find_broadcast_risk
  ```
- **验证要点**：
  - 导出 + 无需权限 + 触及敏感数据/能力 = 高/中危；纯导出无敏感面 = 低危/信息
  - 动态（需设备）`send_intent` 构造越权调用验证是否真执行/返回敏感数据

## 1. WHEN TO LOAD THIS SKILL

Load at `sec-workflow` Part 2 Phase B static enumeration — after Manifest parse, assess exposure surface and exploitability for each exported component.

## 2. CHECKLIST (CWE / MASVS)

| Check | Vuln | CWE | MASVS / severity base |
|---|---|---|---|
| Exported Activity, no permission, can launch sensitive page | Unauthorized navigation | CWE-926 | MASVS-PLATFORM; Medium (account/payment touched) |
| Exported Service receives controlled Intent to execute action | Unauthorized service call | CWE-926 / CWE-939 | MASVS-PLATFORM; Medium |
| Exported Receiver can be spoofed to trigger logic | Broadcast spoofing | CWE-927 | MASVS-PLATFORM; Low–Medium |
| Provider readable/writable without authz | Data over-authorization | CWE-926 / CWE-285 | MASVS-PLATFORM / MASVS-STORAGE; High–Medium |
| Provider `openFile` path traversal | File traversal | CWE-22 / CWE-939 | MASVS-PLATFORM; High |
| Provider SQL injection | Data leak | CWE-89 | MASVS-PLATFORM; High |
| Intent extra unvalidated, used in sensitive op | Intent injection | CWE-939 | MASVS-PLATFORM; Medium |

## 3. QUICK TRIAGE

1. `analyze_exported` → all `exported=true` components + their `permission` (incl. `signature`/`signatureOrSystem` level).
2. On Providers run `find_provider_traversal` / `find_provider_sqli`; on components without `permission` run `fuzz_intent(component=...)`.
3. Dynamic verify (needs device): `send_intent` to construct unauthorized call, observe whether it executes / returns sensitive data.
4. False-positive filter (`secdroid` §B): exclude system broadcast filters, `R.java` noise; sink must truly exist in business class.
5. Severity: exported + no permission + touches sensitive data/capability = High/Medium; pure export with no sensitive surface = Low/Info.

## 4. RELATED ROUTES

- Intent / deeplink attack surface: [android-intent-deeplink](../android-intent-deeplink/SKILL.md)
- WebView / JSBridge: [android-webview-jsbridge](../android-webview-jsbridge/SKILL.md)
- Base capability overview: [secdroid](../secdroid/SKILL.md)

## 5. REFERENCES

- OWASP MASVS-PLATFORM (IPC / exported components): https://mas.owasp.org/MASVS/
- OWASP MASTG (Android platform interaction / exported component testing): https://mas.owasp.org/MASTG/
- Android developer security guide (component risks by MASVS category): https://developer.android.com/privacy-and-security/risks
