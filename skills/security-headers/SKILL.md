---
name: security-headers
description: >-
  HTTP response security headers testing playbook. Use when auditing missing or weakly-configured HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP/COEP/CORP on web targets. Pure read-only GET/HEAD, zero-risk.
---

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：按下述 ①–⑦ 步执行（secbrowser 唯一执行底座）。
> ① **怎么想（思路来源）**：响应头不是"加分项"，是**安全策略的载体**——判断它是否**真的生效**比判断它是否存在更重要。常见误判：只看首屏响应的头，漏掉 API 响应、错误页响应、静态资源响应；看到 `Content-Security-Policy-Report-Only` 以为有 CSP；看到 `X-Frame-Options: DENY` 就认为点击劫持不可能（现代浏览器同时看 CSP `frame-ancestors`）。另外要判**策略强度**：`unsafe-inline` / `*` / `data:` 出现在 CSP 里等于形同虚设。
>
> ② **怎么构造（逐头验强度，不止验存在）**：
> - `Strict-Transport-Security`：`max-age` 是否 ≥ 1 年 · 是否 `includeSubDomains` / `preload`（**无 max-age 的 HSTS 等于没有**）
> - `Content-Security-Policy`：`default-src` 是否收紧到具体源 · 有无 `unsafe-inline`/`unsafe-eval`/`*` · 有无 `frame-ancestors` · `Report-Only` 与强制版是否并存（并存说明未真正启用）
> - `X-Frame-Options`：`DENY` vs `SAMEORIGIN`（`ALLOW-FROM` 已废弃不可靠）
> - `X-Content-Type-Options`：`nosniff` 是否存在（**缺了它 MIME 混淆可变成 XSS**）
> - `Referrer-Policy`：`no-referrer` / `strict-origin-when-cross-origin` 优于 `unsafe-url`
> - `Permissions-Policy`：是否禁用 `camera`/`microphone`/`geolocation`/`payment` 等敏感能力
> - `Cross-Origin-*`：`Cross-Origin-Opener-Policy` · `Cross-Origin-Resource-Policy` · `Cross-Origin-Embedder-Policy`（浏览器 Agent/嵌入场景相关）
> - 附加：`Server`/`X-Powered-By`/`X-AspNet-Version` 版本指纹外泄
> - 覆盖面：**同一站点多取几个响应**（首页 / API / 4xx / 5xx / 静态资源 / 302 跳转），对比差异
>
> ③ **怎么判成功/失败信号**：
> - 缺失：`repeater.send {"includeBody":false}` 的返回头里没有该头
> - 弱：`present:true` 但值里有 `unsafe-inline`、`*`、无 `max-age`
> - **范围不一致**：首页有 CSP、API 响应没有 → 记"策略覆盖不全"（真问题，比全缺更隐蔽）
> - `recon.fingerprint` 可给出结构化技术栈与安全头概览，作为交叉核对
>
> ④ **失败换哪个维度**：① 换响应类型（API 响应/错误页/静态资源都查）② 换路径（不同路由可能挂不同中间件）③ 换主机/子域（`www` 有、`api` 没有）④ 换判定口径（从"有无"升级到"强度"）⑤ 换影响面（找"缺某头 + 该页可上传 HTML/可嵌入 frame"这类**可利用组合**才是真高危）
>
> ⑤ **具体 RPC 序列**：
> ```
> # 1) 取响应头（不重下正文，省 token）
> repeater.send {"request":{"method":"GET","url":"<页面>"},"includeBody":false}
> # 2) 多个响应类型对比覆盖度
> repeater.send {"request":{"method":"GET","url":"<API>"},"includeBody":false}
> repeater.send {"request":{"method":"GET","url":"<不存在的路径>"},"includeBody":false}     # 4xx
> repeater.send {"request":{"method":"GET","url":"<静态资源>"},"includeBody":false}
> # 3) 结构化指纹交叉核对
> recon.fingerprint {"host":"<host>"}
> # 4) 严格看 CSP 内容（不是只看存在）
> repeater.send {"request":{...},"includeBody":false,"match":"Content-Security-Policy|unsafe-inline|strict-transport"}
> # 5) 组合可利用性：缺 XFO/CSP frame-ancestors 时，验证能否被嵌入
> repeater.send {"request":{"method":"GET","url":"<页面>","headers":{}},"includeBody":false,"match":"frame-ancestors|X-Frame-Options"}
> # 6) nosniff 缺失的验证：把 .txt 当脚本引用（MIME 混淆）
> repeater.send {"request":{"method":"GET","url":"<上传的 .txt>"},"includeBody":false,"match":"Content-Type|nosniff"}
> ```
>
> ⑥ **判定的硬门槛**：缺头/弱头本身是**低危加固项**。只有当它**能被组合利用**时才提级：`X-Frame-Options`+`frame-ancestors` 双缺且页面可被嵌入 → 点击劫持真实可测；`nosniff` 缺失且站内存在用户可控上传内容 → MIME 混淆可升级。报告要写清"**配置缺失 + 具体可利用路径**"，不要只列缺哪个头。
>
> ⑦ **红线**：只读响应头，**不改任何请求去真的攻击第三方**；验证点击劫持用**自己控制的回显页**证明可嵌入，不对目标做真实诱导；不提交违反 CSP 的跨站请求。


**执行契约（照 sec-workflow 执行）**：须在 `sec-workflow` 编排下加载（§3.2 路由 / §3.3 调用契约 / §7 报告门禁）。本 playbook 内所有命令/载荷块均须原样使用，禁止擅自改动 flag/参数/工具；确需调整须先对照 §3.3。落库 finding 前须对照本 playbook 的 checklist / CWE·OWASP·ASVS 口径；输出对齐 `sec-report` §1.1 finding schema。

# SKILL: Security Headers — Missing / Weak Defensive Response Headers

> **AI LOAD INSTRUCTION**: Load for any web asset when auditing response-header hardening. Focus on missing HSTS, weak/permissive CSP, absent X-Frame-Options + frame-ancestors (clickjacking), missing X-Content-Type-Options, leaky Referrer-Policy, over-broad Permissions-Policy, and missing COOP/COEP. Pure read-only; capture headers via secbrowser `repeater.send {"includeBody":false}` 或 `browser.packetDetail`。

### 速查（基于原文）

- **触发关键词**：响应头加固、HSTS 缺失、CSP 过宽、点击劫持、MIME sniff、Referrer 泄露、权限策略过宽
- **核心检测**：
  ```
  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
  Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  ```
- **验证要点**：
  - 取多类页面响应头（首页/登录/API/静态资源）逐项对照缺失·弱·达标
  - HSTS 仅对 HTTPS 有意义，纯 HTTP 站点标 `N/A`
  - 中危：全站无 HSTS 且无 CSP（降级+XSS 双缺口）、或敏感页无 `frame-ancestors` 且无 XFO

## 1. WHEN TO LOAD THIS SKILL

Load when auditing any web asset's response headers — especially after recon fingerprints a web target, or when a page handles auth/sensitive data (login, personal center, payment, API).

## 2. HEADER CHECKLIST (CWE / OWASP / ASVS 5.0)

Reference OWASP Secure Headers Project (OSHP) and OWASP ASVS 5.0 V3.4 (Browser Security Mechanism Headers).

| Header | Missing / Weak | CWE | OWASP / ASVS | Risk |
|---|---|---|---|---|
| `Strict-Transport-Security` (HSTS) | No HSTS site-wide; `max-age` < 31536000 (1y, ASVS L2 floor); missing `includeSubDomains`; `preload` is bonus (not required) | CWE-319 | A04:2025; ASVS 5.0 **V3.4.1** | SSL stripping / protocol downgrade |
| `Content-Security-Policy` (CSP) | No CSP; or `default-src *` / `unsafe-inline` / `unsafe-eval` too permissive; missing `frame-ancestors 'none'` and `object-src 'none'` | CWE-1021 | A02:2025; ASVS 5.0 **V3.4.3** | XSS / injection surface amplification |
| `X-Frame-Options` | Missing AND CSP `frame-ancestors` also absent (frame-ancestors takes precedence; record clickjacking gap only when both absent) | CWE-1021 | A02:2025 | Clickjacking |
| `X-Content-Type-Options` | Missing (should be `nosniff`) | CWE-430 | A02:2025 | MIME sniff → XSS |
| `Referrer-Policy` | Missing or `unsafe-url` / `no-referrer-when-downgrade` leaking full path/query | CWE-200 | A01:2025 | Sensitive URL / token param leak |
| `Permissions-Policy` | Missing or over-granted (`*` opening camera/geolocation/mic) | CWE-1188 | A02:2025 | Browser feature abuse |
| `Cross-Origin-Opener-Policy` (COOP) / `-Embedder-Policy` (COEP) / `-Resource-Policy` (CORP) | High-sensitivity pages (cross-origin resources/worker/iframe) missing COOP/COEP; CORP optional hardening | CWE-1021 | A02:2025 | Cross-window / Spectre-class leak |
| Deprecated / leaky headers | Still sending `X-XSS-Protection: 1` (should be `0`) / `Expect-CT` / `Public-Key-Pins`; or exposing `Server` / `X-Powered-By` with version | CWE-200 | A02:2025 | Info leak / misleading config |

**OWASP recommended baseline**:
- HSTS: `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` (2y, OSHP recommended)
- CSP (roll out via `Content-Security-Policy-Report-Only` first, then enforce): `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests`; for CSRF forms use `form-action 'self'`
- X-Frame-Options: `DENY` (or `SAMEORIGIN`, but prefer CSP `frame-ancestors`)
- X-Content-Type-Options: `nosniff`
- Referrer-Policy: `no-referrer` or `strict-origin-when-cross-origin`
- Noise reduction: strip `Server` / `X-Powered-By` version echo; `X-XSS-Protection` deprecated — set `0` if present

## 3. QUICK TRIAGE

1. Capture response headers from multiple page classes (home / login / key API / static asset) once each: `repeater.send {"url":"https://host/","method":"GET","includeBody":false,"useBrowserSession":true}`；已在页面里跑过的可直接 `browser.packetDetail {id}` 读头，或 `browser.navigateAndCapture` 一次抓多页后批量读。
2. Compare against the table above, mark `missing` / `weak` / `pass`; note HSTS only matters for HTTPS — mark plain-HTTP sites `N/A` (no penalty).
3. Severity:
   - **Medium**: site-wide no HSTS AND no CSP (downgrade + XSS double gap); or sensitive page (login/payment) without HSTS; or sensitive page without `frame-ancestors` and without XFO.
   - **Low**: single auxiliary header missing (Referrer-Policy / Permissions-Policy / X-Content-Type-Options / CORP), or non-sensitive static asset missing CSP.
   - **Info**: individual non-critical page missing, only `Server` version exposed, deprecated header still sent without exploit surface.

## 4. RELATED ROUTES

- Cross-origin trust errors: [cors-cross-origin-misconfiguration](../cors-cross-origin-misconfiguration/SKILL.md)
- Cookie security attributes: [cookie-attributes](../cookie-attributes/SKILL.md)
- Clickjacking exploitation: [clickjacking](../clickjacking/SKILL.md)
- TLS / certificate config: [tls-configuration](../tls-configuration/SKILL.md)

## 5. REFERENCES

- OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/
- OWASP ASVS 5.0 (V3.4 Browser Security Mechanism Headers): https://github.com/OWASP/ASVS
- OWASP HTTP Headers Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html
- ZAP "Potentially authenticated content lacks no-store" alert baseline: https://www.zaproxy.org/docs/alerts/200005-21/
