---
name: cookie-attributes
description: >-
  Cookie security attributes testing playbook. Use when auditing Set-Cookie for missing Secure / HttpOnly / SameSite, over-broad domain/path, missing __Host-/__Secure- prefix, or long-lived session cookies on web targets. Pure read-only, zero-risk.
---

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：按下述 ①–⑦ 步执行（secbrowser 唯一执行底座）。
> ① **怎么想（思路来源）**：Cookie 属性要看的是「**在什么会话形态下会失效**」——同一枚 Cookie 在「跨站跳转 / iframe 嵌入 / 移动端 WebView / 子域劫持」下表现完全不同。多数网站只测了主站登录 Cookie，漏掉：验证码 Cookie、埋点与偏好 Cookie（也常带 PII/标识）、分区 Cookie（`__Host-` / `__Secure-` 前缀是否用）、以及"登出后残留"的 Cookie。定性时必须区分**真实安全缺陷**（会话 Cookie 缺 HttpOnly/Secure）与**理论加固建议**（埋点 Cookie 缺 Secure），别混报。
>
> ② **怎么构造（按会话形态逐个验）**：
> - 属性核对项：`Secure`（是否只走 HTTPS）· `HttpOnly`（JS 是否不可读）· `SameSite`（`Lax`/`Strict`/`None`；**`SameSite=None` 必须配 `Secure`**，否则浏览器直接拒收，这是常见错配）· `Expires`/`Max-Age`（会话 vs 持久）· `Path` / `Domain`（**Domain 过宽 = 任意子域可读写**，应锁 `__Host-` 前缀）· `Partitioned`（CHIPS，配合第三方 Cookie 隔离）
> - `__Host-` 前缀检查：若 Cookie 名为 `__Host-` 却缺 `Secure` / Domain 域 / Path 非 `/` → 浏览器已拒收，视为配置错误
> - 跨站形态验：`SameSite=Lax` 下用 `GET` 导航仍带 Cookie（**CSRF 敏感操作若只用 GET 会被 Lax 覆盖**），`POST` 不带
> - 实际危害验证（区分"缺属性"与"可被利用"）：JS 是否真能读出敏感 Cookie（`document.cookie`）· 非 HTTPS 路径是否真能带上 · 子域能否覆写同名 Cookie（子域被控即越权）
> - 覆盖：登录 Cookie + 验证码/remember-me Cookie + 埋点 Cookie + 跨域登录（OAuth）设置
>
> ③ **怎么判成功/失败信号**：
> - 缺失：`cookie.list` 的对应项 secure/httpOnly/sameSite 标志为 false，或 `repeater.send` 返回的 `Set-Cookie` 里没有该属性
> - 可利用（提级条件）：会话 Cookie 无 HttpOnly **且** 页面存在可注入 XSS（无 HttpOnly 才可能被盗）· 会话 Cookie 无 Secure **且** 存在 HTTP 入口/混合内容 · Domain 过宽 **且** 存在可被控子域（这三点组合才是真高危）
> - `cookie.list` 默认不回真值（经济模式占位 `<len:N>`），需要时显式 `{"includeValue":true}`
> - 失败信号：属性齐备 → 不报；只缺埋点 Cookie 的 `Secure` → 记低危/加固建议，不提级
>
> ④ **失败换哪个维度**：① 换 Cookie 类型（登录/验证码/埋点/跨域）② 换会话形态（同站/跨站跳转/iframe/WebView）③ 换协议维度（HTTP vs HTTPS 是否都可达）④ 换判定口径（从"缺属性"升级到"缺属性 + 可利用链"）⑤ 换影响面（域级影响：子域可覆写 → 影响全部子域）
>
> ⑤ **具体 RPC 序列**：
> ```
> # 1) 拿全部 Cookie 及其属性（登录后）
> cookie.list {"includeValue":true}
> # 2) 看原始 Set-Cookie 头（属性权威来源）
> repeater.send {"request":{"method":"GET","url":"<登录后页面>"},"useBrowserSession":true,"includeBody":false,
>   "match":"Set-Cookie|SameSite|HttpOnly|Secure|__Host-"}
> # 3) 多角色 Cookie 对比（不同角色属性不一致也是问题）
> # 4) 非 HTTPS 是否带 Cookie（验证 Secure 是否真生效）
> repeater.send {"request":{"method":"GET","url":"<HTTP 入口>"},"includeBody":false,"match":"Set-Cookie|Cookie"}
> # 5) 跨站形态：SameSite 是否按预期
> repeater.send {"request":{"method":"POST","url":"<登录态敏感接口>","headers":{"Origin":"https://外站占位","Referer":"https://外站占位/"}},"useBrowserSession":true,"includeBody":false}
> # 6) JS 可读性（HttpOnly 有效性）—— 只判能否读到，不外传
> browser.eval {"expression":"document.cookie"}
> ```
>
> ⑥ **判定的硬门槛**：单独"缺 HttpOnly/Secure"是**加固项，不是高危**。提级必须给出**具体利用链**（如：缺 HttpOnly + 存在可注入 XSS → 可窃取会话）。报告要按 Cookie 类型分级，不把埋点与会话混为一谈。
>
> ⑦ **红线**：只**读取** Cookie 属性与（必要的）值用于自己会话验证，**不外传、不落盘、不用他人 Cookie**；`includeValue` 只用于判属性，**不复制到外部**；不尝试伪造他人会话 Cookie。


**执行契约（照 sec-workflow 执行）**：须在 `sec-workflow` 编排下加载（§3.2 路由 / §3.3 调用契约 / §7 报告门禁）。本 playbook 内所有命令/载荷块均须原样使用，禁止擅自改动 flag/参数/工具；确需调整须先对照 §3.3。落库 finding 前须对照本 playbook 的 checklist / CWE·OWASP·ASVS 口径；输出对齐 `sec-report` §1.1 finding schema。

# SKILL: Cookie Attributes — Secure / HttpOnly / SameSite Hardening

> **AI LOAD INSTRUCTION**: Load when a web target sets cookies (session, CSRF token, tracking). Focus on missing `Secure` (plaintext leak), missing `HttpOnly` (XSS cookie theft), missing/loose `SameSite` (CSRF), over-broad `domain`/`path`, missing `__Host-`/`__Secure-` prefix, and over-long session lifetime. Pure read-only; capture via secbrowser `cookie.list` / `repeater.send` response headers.

### 速查（基于原文）

- **触发关键词**：Set-Cookie、会话 Cookie、Secure/HttpOnly/SameSite、__Host- 前缀、跨子域泄露
- **核心检测**：
  ```
  Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax
  Set-Cookie: csrf=...; SameSite=Strict
  ```
- **验证要点**：
  - 完成一次登录捕获全部 `Set-Cookie` 字段，逐项对照缺失·弱·达标
  - 中危：认证会话 Cookie 同时缺 `HttpOnly`+`Secure`，或 `SameSite=None` 无 `Secure` 且涉资金/权限

## 1. WHEN TO LOAD THIS SKILL

Load when a web target issues cookies — session tokens, CSRF tokens, auth markers, tracking IDs — especially on login/personal-center/payment flows.

## 2. ATTRIBUTE CHECKLIST (CWE / OWASP / ASVS 5.0)

Reference OWASP ASVS 5.0 **V3.4 Cookie Setup** (V3.4.1–V3.4.5) and OWASP Session Management Cheat Sheet.

| Attribute | Missing / Weak | CWE | OWASP / ASVS | Risk |
|---|---|---|---|---|
| `Secure` | Missing (except non-HTTPS sites); or session cookie on HTTPS without `Secure` | CWE-614 / CWE-319 | A02:2025; ASVS 5.0 **V3.4.1** | Sniffed over cleartext link |
| `HttpOnly` | Session/auth cookie missing `HttpOnly` | CWE-1004 | A02:2025; ASVS 5.0 **V3.4.2** | XSS reads `document.cookie` to steal session |
| `SameSite` | Missing; or `None` without `Secure`; sensitive-op cookie `None` widens CSRF | CWE-1275 | A02:2025; ASVS 5.0 **V3.4.3** | Cross-site request forgery |
| `__Host-` prefix | High-sensitivity session not using `__Host-` prefix (unless cross-subdomain sharing required) | CWE-614 | A02:2025; ASVS 5.0 **V3.4.4** | Subdomain override / insecure set |
| `__Secure-` prefix | Not using `__Secure-` when `__Host-` not used | CWE-614 | ASVS 5.0 V3.4.1 | Injected in non-HTTPS context |
| `domain` / `path` | `domain=.example.com` too broad → readable cross-subdomain; or `path=/` too broad | CWE-565 | A02:2025; ASVS 5.0 **V3.4.5** | Cross-subdomain / path leak |
| `Expires` / `Max-Age` | Session cookie with over-long lifetime (e.g. >24h without renewal/invalidation) | — | A07:2025 | Session fixation / long theft window |
| Session token entropy | Session token < 64 bits entropy (ASVS V3.2.2 floor) | CWE-331 | A07:2025; ASVS 5.0 **V3.2.2** | Predictable token |

## 3. QUICK TRIAGE

1. Complete a login (or use existing session) and capture all `Set-Cookie` fields.
2. Compare against the table, mark `missing` / `weak` / `pass`; record full `Set-Cookie` verbatim (mask token value).
3. Severity:
   - **Medium**: auth session cookie missing `HttpOnly` + `Secure`; or `SameSite=None` without `Secure` on fund/privilege operations; or clearly insufficient token entropy.
   - **Low**: CSRF token missing only `SameSite`; or slightly broad `domain` with no direct exploit chain.
   - **Info**: non-auth tracking cookie attribute missing, no trigger surface.

## 4. RELATED ROUTES

- Cross-site request forgery: [csrf-cross-site-request-forgery](../csrf-cross-site-request-forgery/SKILL.md)
- Response-header hardening: [security-headers](../security-headers/SKILL.md)
- Cross-origin trust: [cors-cross-origin-misconfiguration](../cors-cross-origin-misconfiguration/SKILL.md)

## 5. REFERENCES

- OWASP ASVS 5.0 (V3.2 / V3.4 Session & Cookie Setup): https://github.com/OWASP/ASVS
- OWASP Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- OWASP Secure Headers Project (Cookie section): https://owasp.org/www-project-secure-headers/
