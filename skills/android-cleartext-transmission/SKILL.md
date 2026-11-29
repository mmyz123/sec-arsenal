---
name: android-cleartext-transmission
description: >-
  Android cleartext transmission testing playbook. Use when auditing APK for HTTP (non-TLS) traffic, plaintext token/session transmission, missing certificate pinning, and MITM-exfiltratable APIs. Driven by sec-workflow Part 2 + secdroid base (detect_cleartext / proxy capture-rewrite-replay). Maps to OWASP MASVS-NETWORK.
---

**执行契约（照 sec-workflow 执行）**：须在 `sec-workflow` **第二部分（软件测试）** 编排下加载，由 `secdroid` 底座提供机械+智能层（模块 ⑫ 明文传输 / 模块 ⑥ 抓包改包重放）。落库 finding 前须对照本 playbook checklist / CWE / MASVS·MASTG 口径，并满足 `secdroid` §D 四字段。输出对齐 `sec-report` §1.2 Android 专项。

# SKILL: Android Cleartext Transmission

> **AI LOAD INSTRUCTION**: Load for any APK during static+dynamic audit. Focus on `http://` endpoints, plaintext session/token in traffic, absent TLS on auth APIs, and missing certificate pinning enabling MITM. Base is `secdroid` (module ⑫ `detect_cleartext`; module ⑥ `proxy_start` / `get_traffic` / `set_rewrite_rules` / `replay_request`). Standard baseline: OWASP **MASVS-NETWORK** (MSTG-NETWORK-1 TLS1.2+ / MSTG-NETWORK-3 certificate pinning).

### 速查（基于原文）

- **触发关键词**：明文传输、http:// 端点、明文令牌/会话、证书固定缺失、MITM 可窃
- **核心检测**：
  ```
  secdroid detect_cleartext / proxy_start / get_traffic / set_rewrite_rules / replay_request
  ```
- **验证要点**：
  - 认证/会话经 `http://` 传输 = 高–中危；无证书锁定且 HTTPS 可代理解密 = 中危
  - 动态（需设备+mitmproxy）`get_traffic` 查认证/会话字段是否明文

## 1. WHEN TO LOAD THIS SKILL

Load at `sec-workflow` Part 2 static enumeration — transport surface inventory, then dynamic verify (mitmproxy capture; without pinning, HTTPS also decryptable to inspect fields).

## 2. CHECKLIST (CWE / MASVS)

| Check | Vuln | CWE | MASVS / severity base |
|---|---|---|---|
| Auth/session over `http://` | Cleartext credential leak | CWE-319 | MASVS-NETWORK (MSTG-NETWORK-1); High–Medium |
| Request body has cleartext token/PII (even HTTPS without pinning) | MITM-stealable | CWE-319 | MASVS-NETWORK; Medium |
| No cert pinning, HTTPS decryptable by proxy | MITM risk surface | CWE-295 / CWE-319 | MASVS-NETWORK (MSTG-NETWORK-3); Medium |
| `android:usesCleartextTraffic=true` globally permits | Cleartext surface amplified | CWE-319 | MASVS-NETWORK; Medium |

**Hardening baseline**: `networkSecurityConfig` set `cleartextTrafficPermitted=false`; enable cert pinning on sensitive domains; minimum TLS1.2 (recommend 1.3); disable `usesCleartextTraffic`.

## 3. QUICK TRIAGE

1. `detect_cleartext` → static http endpoint list (incl. manifest `usesCleartextTraffic` and `networkSecurityConfig`).
2. Dynamic verify (needs device + mitmproxy): `proxy_start` + `set_device_proxy`, `get_traffic` incremental pull, check auth/session fields for cleartext.
3. No root / OkHttp ignores proxy: switch to VPN-type transparent proxy (Reqable/HttpCanary) or frida hook `OkHttpClient$Builder.proxy()` (`secdroid` §C).
4. False-positive filter (`secdroid` §B): fingerprint conclusion must cross-check with live capture; conflict → live wins.

## 4. RELATED ROUTES

- Insecure storage: [android-insecure-storage](../android-insecure-storage/SKILL.md)
- Crypto misuse: [android-crypto-misuse](../android-crypto-misuse/SKILL.md)
- TLS config (server-side): [tls-configuration](../tls-configuration/SKILL.md)
- Base capability overview: [secdroid](../secdroid/SKILL.md)

## 5. REFERENCES

- OWASP MASVS-NETWORK: https://mas.owasp.org/MASVS/
- OWASP MASTG (Android network comms testing, MSTG-NETWORK-1/3): https://mas.owasp.org/MASTG/
- Android developer Cleartext Communications risks: https://developer.android.com/privacy-and-security/risks
