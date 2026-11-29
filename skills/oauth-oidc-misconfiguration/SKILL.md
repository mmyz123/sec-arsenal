---
name: oauth-oidc-misconfiguration
description: >-
  OAuth and OIDC misconfiguration testing playbook. Use when reviewing redirect URI handling, state and nonce validation, PKCE, token audience, callback binding, and identity-provider trust flaws.
---

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **思路：把 OAuth/OIDC 当成"有状态机的一次性授权流程"来审**，四个关键点：授权端点参数校验 → 回调（`redirect_uri`）校验 → 授权码/令牌交换 → **令牌本身能被谁用**。绝大多数漏洞在第 4 步。
> ② **`redirect_uri` 是首要攻击面**：开放注册 OAuth 应用时，改 `redirect_uri` 到自有域名 → 看是否拿到授权码；用 `browser.navigate` 走完整流程并用 `webhook.start`/`webhook.list` 接回调。变形：子域名绕过（`evil.trusted.com`）、路径拼接（`https://trusted.com/../evil`）、`@` 混淆、`%00` 截断、大小写、尾部点。
> ③ **`state` 缺失 = CSRF 登录**：不带 `state` 或 `state` 不校验 → 攻击者可把受害者导向自己的回调并把授权码取走。测法：不带 state 走一遍，看是否照发授权码。
> ④ **PKCE 缺失或可绕过**：公共客户端（`token_endpoint_auth_method=none`）无 PKCE，或 `code_challenge` 不校验 → 授权码可被截获换令牌。用 `session.autoReauth` 或 `macro.run` 编排"取码→换令牌→用令牌"整链，看是否成功。
> ⑤ **令牌校验（高危区）**：拿到 access/refresh/id token 后——`codec.decode {"op":"jwt"}` 看 `iss`/`aud`/`exp`/`azp` 是否被校验；把 `aud` 改成别的应用看是否仍能调 API（**混淆攻击**）；令牌能否在**另一个客户端/另一个账号**下使用；改 `scope` 提权；refresh 后旧 access token 是否失效。
> ⑥ **OIDC 特有**：`.well-known/openid-configuration` 看是否泄露配置；`nonce` 缺失 = ID token 重放；`acr_values` 能否绕过 MFA 声明；隐式流（`response_type=token`）是否仍开着（会经 URL 泄露令牌）。
> ⑦ **判成功信号**：拿到**不属于我的**令牌访问到了资源、或用令牌调到了**不属于该 scope** 的接口。
> ⑧ **失败换维度**：打不通时换**维度**：换授权类型（授权码↔隐式↔PKCE）→ 换客户端（多客户端对比配置差异）→ 换角色（不同用户拿到不同 `aud`/`scope`）→ 看网关层是否做了额外校验（401/403 来自哪一层）。
> ⑨ **红线**：令牌获取用自有账号，**不得访问他人数据**；发现授权码可泄漏即停，不扩大影响。


# SKILL: OAuth and OIDC Misconfiguration — Redirects, PKCE, Scopes, and Token Binding

> **AI LOAD INSTRUCTION**: Use this skill when the target uses OAuth 2.0 or OpenID Connect and you need a focused misconfiguration checklist: redirect URI validation, state and nonce handling, PKCE enforcement, token audience, and account binding mistakes.

> **执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查（基于原文）

- **触发关键词**：`redirect URI handling`、`state and nonce validation`、`PKCE`、`token audience`
- **核心检测**：详见正文各 §
- **验证要点**：
  - Replay callback flows with altered `state`, `nonce`, and `redirect_uri`
  - Compare SPA, mobile, and web clients for weaker validation
  - Check whether one provider account can be rebound to another local account
  - PKCE: missing for public clients, code verifier not enforced, downgraded flow
  - token audience and issuer: weak `aud` / `iss` checks, cross-client token reuse

## 1. WHEN TO LOAD THIS SKILL

Load when:

- The app supports `Login with Google`, GitHub, Microsoft, Okta, or other IdPs
- You see `authorize`, `callback`, `redirect_uri`, `code`, `state`, `nonce`, or `code_challenge`
- Mobile or SPA clients rely on OAuth or OIDC flows

For token cryptography and JWT header abuse, also load:

- [jwt oauth token attacks](../jwt-oauth-token-attacks/SKILL.md)

## 2. HIGH-VALUE MISCONFIGURATION CHECKS

| Theme | What to Check |
|---|---|
| `state` handling | missing, static, predictable, or not bound to user session |
| `redirect_uri` validation | prefix match, open redirect chaining, path confusion, localhost leftovers |
| PKCE | missing for public clients, code verifier not enforced, downgraded flow |
| OIDC `nonce` | missing or not validated on ID token return |
| token audience and issuer | weak `aud` / `iss` checks, cross-client token reuse |
| account binding | callback binds attacker identity to victim session |
| scope handling | broader scopes granted than the user or client should receive |

## 3. QUICK TRIAGE

1. Map the full flow: authorize, callback, token exchange, logout.
2. Replay callback flows with altered `state`, `nonce`, and `redirect_uri`.
3. Compare SPA, mobile, and web clients for weaker validation.
4. Check whether one provider account can be rebound to another local account.

## 4. RELATED ROUTES

- CORS or cross-origin token exposure: [cors cross origin misconfiguration](../cors-cross-origin-misconfiguration/SKILL.md)
- XML federation or enterprise SSO: [saml sso assertion attacks](../saml-sso-assertion-attacks/SKILL.md)
- CSRF-heavy login or binding bugs: [csrf cross site request forgery](../csrf-cross-site-request-forgery/SKILL.md)
