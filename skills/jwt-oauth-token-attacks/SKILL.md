---
name: jwt-oauth-token-attacks
description: >-
  JWT and OAuth token attack playbook. Use when validating token trust, signing algorithms, key handling, claim abuse, bearer flows, and OAuth account-binding weaknesses.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整 JWT 结构解析·五种攻击（alg:none / RS256→HS256 / 弱密钥 / kid / jku·x5u）逐步利用·OAuth 各类流攻击（CSRF / redirect_uri / 隐式流 / scope / 令牌泄漏）细节见 `references/jwt_oauth_token_attacks_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 攻击面表 · 双 CHECKLIST）。具体重签命令、JWKS 托管、离线爆破等人工作业项按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **JWT 攻击的核心不是"改 payload"，而是"服务端信任了哪一段"**。三段（header/payload/signature）分别对应三种攻击面：**header 的 `alg`/`kid`/`jku`/`x5u`** → 算法混淆与密钥注入；**payload 的业务字段** → 越权改身份/角色/额度；**signature 的验证逻辑** → 密钥弱/不校验/可爆破。
> ② **标准验证顺序**：`codec.decode {"op":"jwt"}` 拆出三段 → 看 `alg` 与 `exp`/`nbf`/`iss`/`aud` 是否被服务端校验 → 按下表变形重签 → `repeater.send` 重放看服务端认不认。
> ③ **变形清单（逐个试，不是随机试）**：
>    - `alg:none`（去签名段，空签名）→ `codec.encode {"op":"jwt","alg":"none"}`
>    - `alg` 混淆（HS256/RS256 互换）→ 用公钥当 HMAC 密钥
>    - 弱密钥 → `codec.encode {"op":"jwt","secret":"secret"}` 试 `secret`/`password`/`123456`/`key`/`jwt`
>    - payload 改 `role`/`is_admin`/`user_id`/`amount` → 重签重放
>    - 删 `exp` / 改 `iat` 为未来 / `nbf` 绕过
>    - `kid` 指向本地文件或注入 SQL（`{'kid':'x'} union select ...`）
> ④ **判成功信号**：服务端返回 200 且**进入了本不该进的角色/数据**（不是只报"token 无效"）。仅签名校验失败 ≠ 漏洞。
> ⑤ **失败换维度**：JWT 验不过时换**维度**：① 换令牌来源（access / refresh / id_token / 前端 localStorage 里那个）② 看真正校验在后端还是网关（`browser.packetDetail` 看 401/403 从哪层出）③ 查是否有额外绑定（IP/UA/设备指纹）——有绑定则换维度而非继续改 token。
> ⑥ **令牌生命周期独立测**：登出/改密/刷新后旧令牌是否失效（`repeater.send` 带旧 token 重放）。
> ⑦ **离线字典爆破无 secbrowser 等价** → 标记为**人工作业项**，不在测试步骤中手敲工具。

# SKILL: JWT and OAuth 2.0 Token Attacks — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: Expert authentication token attacks. Covers JWT cryptographic attacks (alg:none, RS256→HS256, secret crack, kid/jku injection), OAuth flow attacks (CSRF, open redirect, token theft, implicit flow abuse), PKCE bypass, and token leakage via Referer/logs. This is critical for modern web applications.

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查（基于原文）

- **触发关键词**：`JWT cryptographic attacks`、`OAuth flow attacks`、`token trust`、`account-binding`
- **核心检测（secbrowser 视角）**：
  - 抓包取 token：`browser.packetList` / `packet.intercept.*` 拦截认证响应里的 JWT
  - 解码 / 重签：`codec.decode/encode {"op":"jwt"}`（见上「网页流执行适配」）
  - alg:none、RS256→HS256 混淆、弱密钥等验证逻辑在浏览器侧用 `codec` 重签后由 `repeater.send` 重放验证
  - 离线字典爆破密钥（原 `hashcat`/本地 `jwt_tool`）无 secbrowser 等价 → 标记为人工作业项（不在本 playbook 以命令行主测）
- **验证要点**：
  - Decode header + payload (base64 decode each part)
  - Test alg:none → remove signature entirely
  - If RS256: find public key → attempt RS256→HS256 confusion
  - Check for state parameter in authorization request
  - Test redirect_uri manipulation (open redirect, prefix match, path confusion)

## 0. RELATED ROUTING

Use this file for token-centric attacks and flow abuse. Also load:

- [oauth oidc misconfiguration](../oauth-oidc-misconfiguration/SKILL.md) for redirect URI, state, nonce, PKCE, and account-binding validation
- [cors cross origin misconfiguration](../cors-cross-origin-misconfiguration/SKILL.md) when browser-readable APIs or token leakage may exist cross-origin
- [saml sso assertion attacks](../saml-sso-assertion-attacks/SKILL.md) when the target uses enterprise SSO outside OAuth/OIDC

---

## 1. 攻击面速查表（FINGERPRINTING）

| 攻击面 | 改哪一段 | 关键变形 |
|---|---|---|
| alg:none | header | 去签名段、空签名 → `codec.encode {"op":"jwt","alg":"none"}` |
| RS256→HS256 | header | 用公钥 PEM 字节当 HMAC 密钥重签 |
| 弱密钥 | signature | 先试 `secret`/`password`/`123456`/`jwt`；离线字典爆破=人工作业项 |
| payload 越权 | payload | 改 `role`/`isAdmin`/`userId`/`amount` 后重签重放 |
| kid 注入 | header | SQL 注入 / 路径穿越（`../../../../dev/null`） |
| jku / x5u | header | 指向攻击者可控 JWKS（本地托管） |
| OAuth state | 流程 | 缺/不校验 state → CSRF 登录 |
| redirect_uri | 流程 | 开放重定向 / 前缀匹配 / 路径混淆 |
| scope / token 泄漏 | 流程 | scope 提权、Referer/日志漏 token |

> 完整结构解析、五种 JWT 攻击逐步利用、OAuth 各类流攻击（CSRF / redirect_uri / 隐式流 / scope / 令牌泄漏）细节与载荷 → `references/jwt_oauth_token_attacks_details.md`（需要时显式 Read）。

---

## 2. JWT 测试清单（TEST CHECKLIST）

```
□ Decode header + payload (base64 decode each part)
□ Identify algorithm: HS256/RS256/ES256/none
□ Modify payload fields (role, userId, isAdmin) → change signature too
□ Test alg:none → remove signature entirely
□ If RS256: find public key → attempt RS256→HS256 confusion
□ If HS256: 先用 `codec` 试常见弱密钥/已知密钥并通过 `repeater.send` 重放；离线字典爆破（原 `hashcat`/rockyou）无 secbrowser 等价 → 标记为人工作业项（不在本 playbook 以命令行主测）
□ Check kid parameter → try SQL injection + path traversal
□ Check jku/x5u header → redirect to attacker JWKS
□ Test token reuse after logout
□ Test expired token acceptance (exp claim)
□ Check for token in GET params (log leakage) vs header
```

---

## 3. OAUTH 测试清单（TEST CHECKLIST）

```
□ Check for state parameter in authorization request
□ Test redirect_uri manipulation (open redirect, prefix match, path confusion)
□ Can tokens be exchanged more than once?
□ Test scope escalation during token exchange
□ Implicit flow: check for token in Referer/history
□ PKCE: can code_challenge be bypassed or code_verifier be empty?
□ Check for authorization code reuse (code must be single-use)
□ Test account linking abuse: link OAuth to existing account with same email
□ Check OAuth provider confusion: use Apple ID to link where Google expected
```
