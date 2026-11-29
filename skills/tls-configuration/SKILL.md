---
name: tls-configuration
description: >-
  TLS/SSL configuration testing playbook. Use when auditing HTTPS endpoints for weak protocols (TLS1.0/1.1), weak ciphers, missing certificate chain, expired/self-signed certs, no forward secrecy, and HSTS-preload gaps. Secbrowser-driven review (HTTPS negotiation, cert errors, HSTS header); cert-chain / legacy-protocol depth is outside browser scope and flagged as a manual item.
---

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **先分清哪一项能在浏览器里测、哪一项不能**（铁律 #2 三类人工作业项）：
>    - **浏览器可测**：实际协商到的 TLS 版本与套件、证书错误（域名/过期/自签/不受信）、HSTS 强度与是否在 preload 列表、是否支持 TLS 1.3、混合内容（`http://` 子资源在 https 页）。
>    - **浏览器不可测（人工作业项）**：TLS 1.0/1.1 是否仍开放（浏览器会拒绝）、证书链完整性、套件级枚举、DH 参数强度、OCSP  stapling —— 这些须人工或专用 TLS 评估补充，**不在测试步骤中手敲命令行**。
> ② **浏览器侧怎么取**：导航到 https 页，看 DevTools/网络层报告的协议与套件；证书错误看 `browser.navigate` 返回的 `state`/`error` 与页面拦截提示；HSTS 从 `browser.packetDetail {id}` 读 `Strict-Transport-Security` 头并核 `max-age`/`includeSubDomains`/`preload`。
> ③ **协议降级的可观测代理**：若站点提供 HTTP→HTTPS 跳转，检查跳转目标是否可被篡改成明文（`browser.navigateAndCapture` 看 `finalUrl` 与跳转链）。
> ④ **混合内容检测**：页面里若有 `http://` 子资源（脚本/图片/iframe），用 `browser.navigateAndCapture` 看它们是否被放行——被放行则 HSTS/CSP 存在缺口，可写入报告（`security-headers` 联动）。
> ⑤ **判成功信号**：**浏览器实际用了弱协议/弱套件**（如仅 TLS 1.0）、**证书校验报错**、**无 HSTS 且首访可被降级**、**HTTP 资源被放行**。缺 `Strict-Transport-Security` 本身是独立 finding，不必等到实际降级。
> ⑥ **失败换维度**：看不出协议版本时换**维度**：换子域（不同机器可能配不同）、换端口、看是否有 HSTS 覆盖不到的区域（旧域名/接口域名/IP 直连）。
> ⑦ **不要主动发起降级探测**（不在授权范围内的破坏性动作），人工作业项交由人工在受控环境处理。


**执行契约（照 sec-workflow 执行）**：须在 `sec-workflow` 编排下加载（§3.2 路由 / §3.3 调用契约 / §7 报告门禁）。本 playbook 内所有命令/载荷块均须原样使用，禁止擅自改动 flag/参数/工具；确需调整须先对照 §3.3。落库 finding 前须对照本 playbook 的 checklist / CWE·OWASP·ASVS 口径；输出对齐 `sec-report` §1.1 finding schema。

# SKILL: TLS / SSL Configuration — Protocol, Cipher, Certificate Hygiene

> **AI LOAD INSTRUCTION**: Load for any HTTPS endpoint when auditing transport security. Focus on HSTS header presence/strength, cert errors surfaced by the browser, and protocol negotiation observed via `browser`/`repeater.send`. Cert-chain completeness and legacy-protocol (TLS1.0/1.1) reachability are outside browser scope — flag as a manual review item; never send payloads.

### 速查（基于原文）

- **触发关键词**：HTTPS、TLS1.0/1.1、弱密码套件、证书链、前向保密、HSTS preload
- **核心检测（secbrowser 视角）**：
  - 用 `browser` / `repeater.send` 访问目标 https，记录浏览器对证书/协议的报错与协商结果
  - 用 `browser.packetList` 取响应头核对 HSTS / 证书相关信息
  - 证书链完整性、TLS1.0/1.1 可达性等需握手层探测的项 → 标记为人工作业项（不在本 playbook 以命令行主测）
- **验证要点**：
  - 被动握手读协议/证书/协商套件；探 TLS1.1/1.0 能握手即旧协议启用
  - 中危：启用 TLS1.0/1.1、含 RC4/NULL/EXPORT/3DES、证书链不完整可拦截、无前向保密且协商静态 RSA

## 1. WHEN TO LOAD THIS SKILL

Load for any HTTPS asset during recon/verification — especially before reporting transport-security issues or when a site serves mixed content.

## 2. CONFIG CHECKLIST (CWE / OWASP / ASVS 5.0)

Reference Mozilla Server Side TLS (Modern / Intermediate / Old) and OWASP ASVS 5.0 **V12.1–V12.3** (TLS / HTTPS / inter-service).

| Item | Issue | CWE | OWASP / ASVS | Risk |
|---|---|---|---|---|
| Protocol | TLS1.0 / TLS1.1 enabled (only Mozilla "Old" allows, not recommended) | CWE-326 | A04:2025; ASVS **V12.1** | Downgrade (BEAST etc.) |
| Cipher suite | Contains NULL / EXPORT / RC4 / 3DES / static CBC weak suites | CWE-326 | A04:2025 | Cleartext recovery / MITM |
| Certificate | Expired / self-signed / incomplete chain / domain mismatch | CWE-295 | A04:2025 | MITM forgery |
| Forward secrecy | No ECDHE/DHE (FS missing) | CWE-326 | A04:2025; ASVS **V12.2** | Key leak decrypts historical traffic |
| Key exchange | Weak DH params (<2048, RFC 7919 ffdhe2048 baseline) | CWE-326 | A04:2025 | Logjam |
| HSTS preload | Not submitted to preload list (HSTS deployed = Low only) | CWE-319 | A04:2025; ASVS **V12.1** | First-visit stripping |

**Mozilla three tiers (measured baseline)**:
- **Modern** (TLS1.3 only): `TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`; cert ECDSA P-256; HSTS `max-age=63072000` (2y).
- **Intermediate** (recommended, TLS1.2+1.3): `ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305`; DH ≥2048; cert ECDSA P-256 or RSA 2048.
- **Old** (legacy clients only, not recommended): allows TLS1.0/1.1, 3DES; compatibility only.

## 3. QUICK TRIAGE

1. 浏览器握手：用 `browser` / `repeater.send` 访问目标 https，记录浏览器报告的协议协商、证书错误与 `subject`·`issuer`·`notAfter`。
2. HSTS 头：用 `browser.packetList` 取响应头核对 `Strict-Transport-Security` 强度与 preload 状态。
3. 证书链完整性、TLS1.0/1.1 可达性、套件级弱化等需握手层探测的项 → 标记为人工作业项（不在本 playbook 以命令行主测），由人工或专用 TLS 评估补充；不主动发起降级探测。
4. Severity:
   - **Medium**: TLS1.0/1.1 enabled, or RC4/NULL/EXPORT/3DES suites, or interceptable incomplete cert chain, or no FS negotiating static RSA.
   - **Low**: no FS (but negotiates ECDHE otherwise), weak DH (<2048), HSTS deployed but not preload-submitted.
   - **Info**: cert <30 days to expiry (ops item).

## 4. RELATED ROUTES

- Response-header hardening (HSTS missing separately): [security-headers](../security-headers/SKILL.md)
- Tech stack / cert fingerprint cross-check: [sec-fingerprint](../sec-fingerprint/SKILL.md)

## 5. REFERENCES

- Mozilla Server Side TLS (SSL Configuration Generator): https://wiki.mozilla.org/Security/Server_Side_TLS
- OWASP ASVS 5.0 (V12.1–V12.3 Transport Security): https://github.com/OWASP/ASVS
- testssl.sh: https://testssl.sh/  ·  sslyze: https://github.com/nabla-c0d3/sslyze
