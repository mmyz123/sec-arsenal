---
name: api-auth-and-jwt-abuse
description: >-
  API authentication and JWT abuse playbook. Use when testing bearer tokens, API keys, claim trust, header spoofing, rate limits, and API auth boundary weaknesses.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整载荷/命令/利用细节见 `references/api-auth-and-jwt-abuse_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 指纹 · 测试清单 · 检测方法论 · 执行契约）。具体载荷/命令/利用步骤按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：按下述 ①–⑦ 步执行（secbrowser 唯一执行底座）。
> ① **怎么想（思路来源）**：API 认证的核心不是"token 怎么签"，而是「**服务端相信了客户端送来的什么**」。三层都要拆：① token 本身可信吗（签名/算法/过期/黑名单）② token 里的 **claims 可改吗**（角色、用户 ID、租户）③ **不需要 token 的地方呢**（匿名基线）。2026 年的实战重心有两大块：
> - **JWT 经典三件套**：算法混淆（`RS256`→`HS256` 用公钥当 HMAC 密钥）· `kid` 注入（路径穿越/SSRF/参数注入）· `jku`/`x5u` 指向自控密钥
> - **批量赋值 / 过度数据暴露（OWASP API3:2023 BOPLA，合并了 Mass Assignment + Excessive Data Exposure）**：接口直接绑客户端 JSON 到对象，`role`/`isAdmin`/`balance`/`price`/`ownerId`/`tenantId` 这类**服务端字段可被写入**；反过来对象返回时把 `passwordHash`、内部 ID、其他用户 PII 全吐出来。**这是 API 侧最高频且扫描器最易漏的一类**
>
> ② **怎么构造（变形清单）**：
> - JWT：`alg:none`（多数框架已默认拒，但**必须实测**）· RS256→HS256 混淆 · `kid` 改 `../../../../dev/null` 或 URL · `jku`/`x5u` 换自控地址（**只读自控，禁止打第三方**）· 删 `exp`/`iat` · 改 `iss`/`aud` · 改 `sub`/`role`/`user_id` · **同一 token 登出后仍可用**（无黑名单）
> - 匿名基线：把 `Authorization`/`Cookie` 整个去掉再打 → 仍返回数据 = 缺认证
> - 批量赋值（用**自己账号**做）：`{"email":"x@y.z","isAdmin":true}` · `role` · `verified` · `balance` / `credit` / `discount` / `price` · `ownerId` / `tenantId` / `orgId` · `status`（如把 `pending` 改 `paid`）· 嵌套变体 `{"user":{"role":"admin"}}` · 数组变体 `roles:["admin"]` · 大小写/命名变体 `is_admin`/`isAdmin`/`admin`/`isSuperUser`
> - 过度数据暴露：任意"我自己"的对象响应里找服务端字段 → 换别人的 id 再看（越权归 `idor-broken-object-authorization`，这里只做字段级暴露定性）
> - 覆盖：多角色账号对比（普通用户 vs 管理员 token 声明差异）
>
> ③ **怎么判成功/失败信号**：
> - 认证有效：改过 claims 的 token 被接受（`useBrowserSession:false` + 显式 `Authorization` 头）
> - 批量赋值生效：更新后**重新 GET 自己的对象**，看到 `role`/`balance`/`status` 变化 = 实锤（只看更新接口的 200 响应不算）
> - 过度数据暴露：响应里出现 `password_hash` / 内部 `owner_id` / 别人的 PII（**记录时脱敏**）
> - 失败信号：`401` 统一拒绝 → 算法类已被框架防住（**这是好设计，不要硬绕**）；更新被 422 拒绝且错误信息列出允许字段 → 说明有字段白名单，本类不成立
> - `codec.decode` 解 token 读 claims（不手搓 base64）
>
> ④ **失败换哪个维度**：① 换 token 形态（Access / ID / Refresh / 自定义 session token）② 换 claims 字段（从实际解出的 token 里挑，别猜字段名）③ 换接口类型（读接口 vs 写接口，写接口才有批量赋值）④ 换角色维度（同一接口对不同角色返回的字段是否不同 → 过度暴露的对照）⑤ 换认证通道（Cookie 会话 / API Key / Basic / OAuth bearer 各试一遍）
>
> ⑤ **具体 RPC 序列**：
> ```
> # 1) 定位认证头与 token 形态
> agent.reconSummary {"includeRecentPackets":10}
> packet.search {"query":"Authorization|Bearer|api[_-]?key|x-token"}
> repeater.send {"request":{"method":"GET","url":"<任一 API>"},"useBrowserSession":true,"includeBody":false}
> # 2) 解析 token（codec，不手搓）
> codec.decode {"op":"jwt","input":"<token>"}
> # 3) 匿名基线（去掉认证看是否仍返回数据）
> repeater.send {"request":{"method":"GET","url":"<API>"},"useBrowserSession":false,"includeBody":false,"match":"\{|data|items"}
> # 4) 改 claims 重放
> codec.encode {"op":"jwt","input":"<改过的 header/payload>"}     # 见 api.md 实际参数
> repeater.send {"request":{"method":"GET","url":"<API>","headers":{"Authorization":"Bearer <改后 token>"}},"useBrowserSession":false,"match":"role|admin|user_id"}
> # 5) 批量赋值：先看自己对象的完整响应（拿 schema）
> repeater.send {"request":{"method":"GET","url":"<我的资料接口>"},"useBrowserSession":true,"match":""[a-zA-Z_]+":"}
> # 6) 带特权字段写入（仅自己账号）
> repeater.send {"request":{"method":"PATCH","url":"<我的资料接口>","body":{"email":"<自己邮箱>","role":"admin","isAdmin":true}},"useBrowserSession":true}
> repeater.send {"request":{"method":"GET","url":"<我的资料接口>"},"useBrowserSession":true,"match":"role|isAdmin|balance|status"}   # 复验
> # 7) 变形批量
> intruder.run {"target":{"method":"PATCH","url":"<我的资料接口>"},"positions":{"role":"§"},"payloads":["admin","ADMIN","1",true,"["admin"]"],"mode":"sniper","onlyAnomalies":true}
> ```
>
> ⑥ **判定的硬门槛**：JWT 类必须有「**伪造/篡改后的 token 被接受**」的证据；批量赋值必须有「**重新 GET 确认特权字段真的被改掉**」的证据（只看 200 会误报）；过度数据暴露需指出**具体多余字段名**（不粘完整 PII）。
>
> ⑦ **红线**：**只用自己账号**做水平/垂直对比，**不碰他人数据**；不刷他人账号、不爆破 token；`jku`/`x5u`/`kid` 变形**只指向自控域名或无害值**，不扫第三方；token 变形**只改 claims 不断真实签名爆破**（签名字符爆破已在红线）；不在报告里粘贴完整 token（脱敏）。


**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查（基于原文）

- **触发关键词**：JWT、bearer token、header spoofing、rate limit（摘自 description / AI LOAD INSTRUCTION）
- **核心检测**：
> 具体载荷/命令/利用步骤见 `references/api-auth-and-jwt-abuse_details.md`（### 速查（基于原文））。
- **验证要点**：
  - Inspect alg, kid, jku, x5u
  - alg:none acceptance (unsigned token with trailing dot)
  - RS256 confusion (switch to HS256 using public key as secret)
  - weak secret (offline crack with targeted wordlists)

# SKILL: API Auth and JWT Abuse — Token Trust, Header Tricks, and Rate Limits

> **AI LOAD INSTRUCTION**: Use this skill when APIs rely on JWT, bearer tokens, API keys, or weak request identity signals. Focus on token trust boundaries, claim misuse, header spoofing, and rate-limit bypass.

## 1. TOKEN TRIAGE

Inspect:

- `alg`, `kid`, `jku`, `x5u`
- role, org, tenant, scope, or privilege claims
- issuer and audience mismatches
- reuse of mobile and web tokens across products

## 2. QUICK ATTACK PICKS

| Pattern | First Test |
|---|---|
| `alg:none` acceptance | unsigned token with trailing dot |
| RS256 confusion | switch to HS256 using public key as secret |
| `kid` lookup trust | path traversal or injection in `kid` |
| remote key fetch trust | attacker-controlled `jku` or `x5u` |
| weak secret | offline crack with targeted wordlists |

## 3. HIDDEN FIELDS AND BATCH ABUSE

### Mass assignment field picks

> 具体载荷/命令/利用步骤见 `references/api-auth-and-jwt-abuse_details.md`（### Mass assignment field picks）。

### Rate limit and batch abuse picks


> 具体载荷/命令/利用步骤见 `references/api-auth-and-jwt-abuse_details.md`（### Rate limit and batch abuse picks）。

GraphQL or JSON batch abuse candidates:

- arrays of login mutations
- bulk object fetches with varying IDs
- repeated password reset or verification calls in one request

## 4. RATE LIMIT BYPASS FAMILIES


> 具体载荷/命令/利用步骤见 `references/api-auth-and-jwt-abuse_details.md`（## 4. RATE LIMIT BYPASS FAMILIES）。

## 5. NEXT ROUTING

- For GraphQL batching and hidden parameters: [graphql and hidden parameters](../graphql-and-hidden-parameters/SKILL.md)
- For default credential and brute-force planning: [authentication bypass](../authbypass-authentication-flaws/SKILL.md)
- For full JWT and OAuth depth: [jwt oauth token attacks](../jwt-oauth-token-attacks/SKILL.md)
- For OAuth or OIDC configuration flaws in browser and SSO flows: [oauth oidc misconfiguration](../oauth-oidc-misconfiguration/SKILL.md)
- For credentialed browser reads and origin trust bugs: [cors cross origin misconfiguration](../cors-cross-origin-misconfiguration/SKILL.md)

