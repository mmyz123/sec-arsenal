---
name: android-permission-privacy
description: >-
  Android over-privilege and privacy testing playbook. Use when auditing APK for excessive permission requests, dangerous-permission abuse, privacy data access (location/contacts/SMS), and non-compliant privacy collection. Driven by sec-workflow Part 2 + secdroid base (detect_overprivilege). Maps to OWASP MASVS-PRIVACY + MASVS-PLATFORM.
---

**执行契约（照 sec-workflow 执行）**：须在 `sec-workflow` **第二部分（软件测试）** 编排下加载，由 `secdroid` 底座提供机械+智能层（模块 ⑭ 权限隐私）。落库 finding 前须对照本 playbook checklist / CWE / MASVS·MASTG 口径，并满足 `secdroid` §D 四字段。输出对齐 `sec-report` §1.2 Android 专项。

# SKILL: Android Over-Privilege & Privacy

> **AI LOAD INSTRUCTION**: Load for any APK during static enumeration. Focus on `dangerous` permission requests without justification, runtime-permission bypass, covert privacy collection (location/contacts/SMS/clipboard), and non-compliant data handling. Base is `secdroid` (module ⑭ `detect_overprivilege`). Standard baseline: OWASP **MASVS-PRIVACY** + **MASVS-PLATFORM** (permission / privacy controls).

### 速查（基于原文）

- **触发关键词**：权限过度、dangerous 权限、隐私采集、后台定位/通讯录/短信、剪贴板/无障碍滥用
- **核心检测**：
  ```
  secdroid detect_overprivilege
  ```
- **验证要点**：
  - 声明 dangerous 权限但功能无关 = 低–中危；后台/无告知采集位置/通讯录/短信 = 中危
  - 动态（需设备）`watch_sensitive_logcat` 或 frida hook 隐私 API 验证是否后台/无告知采集

## 1. WHEN TO LOAD THIS SKILL

Load at `sec-workflow` Part 2 static enumeration — permission & privacy surface inventory, then dynamic verify (timing/frequency of actual privacy-API calls at runtime).

## 2. CHECKLIST (CWE / MASVS)

| Check | Vuln | CWE | MASVS / severity base |
|---|---|---|---|
| Declares `dangerous` permission unrelated to function | Over-privilege | CWE-272 / CWE-250 | MASVS-PRIVACY / MASVS-PLATFORM; Low–Medium |
| Background / undisclosed location/contacts/SMS collection | Privacy violation | CWE-200 / CWE-359 | MASVS-PRIVACY; Medium |
| Clipboard / accessibility-service abuse | Sensitive-info eavesdrop | CWE-200 | MASVS-PRIVACY; Medium |
| Permission not tightened across versions (low targetSdk) | Old permission model exploitable | CWE-1188 | MASVS-PLATFORM; Low |
| Custom permission `protectionLevel` mis-set to `normal`/`signature` (spoofable) | Privilege escalation / spoof | CWE-250 / CWE-269 | MASVS-PLATFORM; Low–Medium |

## 3. QUICK TRIAGE

1. `detect_overprivilege` → permission list + dangerous-permission mapping.
2. Compare against functional necessity: mark "related / suspicious / unrelated".
3. Dynamic verify (needs device): `watch_sensitive_logcat` observe privacy-API call timing; or frida hook privacy API to verify background / undisclosed collection.
4. False-positive filter (`secdroid` §B): exclude system/3rd-party SDK required permissions misjudged as business over-privilege.

## 4. RELATED ROUTES

- Cleartext storage: [android-insecure-storage](../android-insecure-storage/SKILL.md)
- Component exposure: [android-component-exposure](../android-component-exposure/SKILL.md)
- Base capability overview: [secdroid](../secdroid/SKILL.md)

## 5. REFERENCES

- OWASP MASVS-PRIVACY / MASVS-PLATFORM: https://mas.owasp.org/MASVS/
- OWASP MASTG (Android device permissions testing): https://mas.owasp.org/MASTG/
- Android developer permission risks (Permission-based access control to exported components, etc.): https://developer.android.com/privacy-and-security/risks
