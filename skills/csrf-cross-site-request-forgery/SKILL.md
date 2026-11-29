---
name: csrf-cross-site-request-forgery
description: >-
  CSRF testing playbook. Use when reviewing state-changing web flows, anti-CSRF defenses, SameSite behavior, JSON CSRF, login CSRF, and OAuth state handling.
---

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **思路：先分清三类**——**CSRF**（靠浏览器自动带 Cookie，需绕过 SameSite/校验 token）· **CSRF vs 会话固定 vs XSS 三者边界** · **业务型 CSRF**（无需 token 但靠"诱导受害者用自己会话执行了越权操作"，如"管理员点链接就替用户加好友"）。
> ② **前置判定（先查再打，省一半无用功）**：`session.csrf {}` 扫页面是否有 token；`browser.getDom` 看表单里是否有隐藏 token 字段；`browser.packetDetail` 看正常请求是否带自定义头（`X-CSRF-Token`/`X-Requested-With`）。
> ③ **核心判定 —— 三个"缺一即不可利用"**：① 是否缺 token 校验（无 token 或 token 不参与后端校验）② 是否缺 Origin/Referer 校验（读响应头）③ **SameSite 是否挡住了**（读 `cookie.list {"includeValue":true}` 看 `sameSite`；`SameSite=Lax/Strict` 基本免疫 POST 型 CSRF，Lax 时**只用 GET 的状态变更接口才可打**）。
> ④ **构造（跨站自动提交）**：`macro.run` 编排"取 token → 带 token 提交"；或 `match.replace`/`packet.intercept.setEnabled {"replayExisting":true}` 去掉 token 后用 `browser.eval` 在攻击者页 `fetch` 自动提交；无 token 场景直接 `browser.newTab` 打开攻击页自动提交。
> ⑤ **判成功信号**：**受害者会话下该变更真的发生**（用受害者 Cookie 的 `repeater.send` 复查状态已变），而不是"攻击页发出了请求"。
> ⑥ **失败换维度**：打不通时换**维度**：换接口（管理端/财务接口常常 CSRF 防护更弱）→ 换方法（GET 型状态变更）→ 换 SameSite 视角（找 `sameSite` 缺失的 Cookie）→ 换校验绕过（token 只在前端校验、参数可删）。
> ⑦ **与 XSS 区分**：CSRF 不能读响应，XSS 能读——若能读到响应，优先测 XSS。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查（基于原文）
- **触发关键词**：状态变更请求、CSRF 令牌、SameSite、JSON/OAuth CSRF
- **核心检测**：
```
Remove the _csrf_token parameter entirely → does request still succeed?
→ YES → trivial bypass
```
- **验证要点**：
  - 移除 CSRF token 后请求是否仍成功
  - 将 token 改为随机值后请求是否成功
  - 使用其他用户会话的 token 是否成功
  - 检查 POST 端点是否有 GET 版本
  - 检查 SameSite 属性与 CORS 凭证策略

# SKILL: CSRF — Cross-Site Request Forgery — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: Expert CSRF techniques. Covers modern bypass vectors (SameSite gaps, custom header flaws, tokenless bypass patterns), JSON CSRF, multipart CSRF, chaining with XSS. Base models often present only basic CSRF without covering SameSite edge cases and common broken token implementations.

## 0. RELATED ROUTING

Also load:

- [cors cross origin misconfiguration](../cors-cross-origin-misconfiguration/SKILL.md) when JSON endpoints become readable cross-origin
- [oauth oidc misconfiguration](../oauth-oidc-misconfiguration/SKILL.md) when login, account linking, or callback binding relies on OAuth state

---

## 1. CORE CONCEPT

CSRF exploits a victim's active session to perform state-changing requests **from the attacker's origin**.

**Required conditions**:
1. Victim is authenticated (active session cookie)
2. Server identifies session via cookie only (no secondary check)
3. Attacker can predict/construct the valid request
4. Cookie is sent cross-origin (SameSite=None or legacy behavior)

---

## 2. FINDING CSRF TARGETS

**High-value state-changing endpoints**:
```
- Password change         ← account takeover
- Email change            ← account takeover
- Add admin / change role ← privilege escalation
- Bank/payment transfer   ← financial impact
- OAuth app authorization ← hijack oauth flow
- Account deletion
- Two-factor auth disable  
- SSH key / API key addition
- Webhook configuration
- Profile/contact info update
```

---

## 3. TOKEN BYPASS TECHNIQUES

> 具体绕过载荷/判定步骤（No Token / Not Validated / Tied-to-Session / Cookie-Only / Static / Double-Submit）见 `references/csrf_details.md`（需要时显式 Read）。核心判定：**移除 token 后请求是否仍成功**、**token 是否只在前端校验**。

---

## 4–9, 11, 12. 完整 PoC 模板 · SameSite 绕过 · JSON/Multipart CSRF · XSS 组合 · OAuth STATE 缺失 · CSPT2CSRF

> 全部 PoC HTML/JS 模板、SameSite=Lax GET 绕过、JSON CSRF（text/plain 降级 / fetch CORS）、Multipart 文件上传 CSRF、CSRF+XSS token 窃取、OAuth 无 state CSRF、CSPT2CSRF 对照表 —— 见 `references/csrf_details.md`（需要时显式 Read）。

---

## 10. CSRF TESTING CHECKLIST（核心清单）

```
□ 移除 CSRF token 后请求是否仍成功？
□ 将 token 改为随机值后请求是否仍成功？
□ 用另一用户会话的 token 是否仍成功？（token 未绑定用户）
□ POST 端点是否存在 GET 版本？
□ 会话 Cookie 的 SameSite 属性（Lax/Strict → POST 型基本免疫）
□ 改 Content-Type（json → form → text/plain）是否仍处理？
□ CORS 策略是否含 Access-Control-Allow-Credentials: true 且 Origin 通配/攻击者可控？→ 可打 JSON CSRF
□ OAuth 流程是否缺失 state 参数？
□ 基于 Referer 的防护：无 Referer / 伪造子域 Referer 是否绕过？
```
