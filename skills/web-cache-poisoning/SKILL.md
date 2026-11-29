---
name: web-cache-poisoning
description: >-
  Web cache poisoning testing. Use when a response reflects unkeyed input
  (X-Forwarded-Host, User-Agent, Accept-Language, arbitrary headers/params) AND
  is cached by a CDN/reverse proxy. Poisoned responses are served to all users.
  Distinct from web-cache-deception (which targets authenticated user caches).
---

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。

> **本类 secbrowser 验证思路**：缓存投毒 =「**未参与 cache key 的输入**影响响应 + 响应被缓存」。① 先找未 keyed 输入：发 `X-Forwarded-Host: evil.com`/`Accept-Language: <x>`/`?something=` 看响应是否回显；同时看 `Cache-Control`/`Age`/`X-Cache` 头确认前面有缓存层。② 测：把未 keyed 输入换成 XSS payload → 用**第二身份**（无 cookie/不同 UA）`repeater.send` 同 URL 重取 → 命中缓存带回毒内容即成立（这是唯一硬信号）。③ cache key 混淆：`?a=1&b=2` 与 `?a=1` 是否同一 key、参数污染 `utm=` 类被忽略。④ 红线：只投**无害标记 payload**（如 `alert(1)` 自有 PoC 路径），**绝不投真实会话 Cookie 固定 / Set-Cookie 污染**，不污染生产登录页。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查
- 触发关键词：响应回显 `X-Forwarded-Host`/`Accept-Language`/`Origin`/任意头、`X-Cache`/`Age`/`Cache-Control: public`、CDN/反代前置
- 核心检测（未 keyed 输入 + 缓存命中双条件）：
```text
GET /  X-Forwarded-Host: a<svg/onload=alert(1)>    # 看是否回显
GET /  (second identity, no cookie)                # 命中缓存带回显=投毒
```
- 验证要点：
  - 枚举未 keyed 头/参数（Param Miner 思路：逐加 `X-*`/`?_=` 看响应差分）
  - 投毒后**换身份/无 cookie** 重取确认缓存命中带回毒内容
  - cache key 混淆：`?a=1` 与 `?a=1&b=2` 是否同 key
  - 区别于 web-cache-deception（那是污染**已登录用户**的缓存，本类污染**公共**缓存）

# SKILL: Web Cache Poisoning — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: Poisoning = unkeyed input influences a cached response. Two conditions: (1) some input not part of the cache key is reflected/stored, (2) the response is cached. Poisoned content is then served to all users fetching that URL. NOT the same as web-cache-deception (which targets authenticated-user caches).

## 1. CORE CONCEPT

CDN/反代用 **cache key**（通常只有 scheme+host+path+部分 query）决定命中。若响应受**未进 key 的输入**影响（某 header/param 被回显或影响重定向/内容），且响应被缓存：
```
攻击者投毒请求（带未 keyed XSS 输入） → 缓存层存下毒响应
受害者同 URL 正常请求           → 命中缓存，收到毒响应（无需交互）
```

## 2. DETECTION & PAYLOADS

### Find unkeyed input
```text
GET /  X-Forwarded-Host: a<svg/onload=alert(1)>.com   # 若 Location/页面回显该值
GET /  Accept-Language: <x>                            # 若内容随语言参数变化
```
枚举法：逐个追加非常规 header/param（`X-Original-URL`、`?_=`、`utm_`…），观察响应差分。

### Confirm poisoning (the only hard signal)
```text
# 1) poison with attacker identity
GET /  X-Forwarded-Host: evil<x>
# 2) refetch with SECOND identity (no cookie / different UA)
GET /                              # -> response contains evil<x> => poisoned
```

### Cache-key confusion
```text
/?a=1       vs  /?a=1&b=2     # same cache key? if so, b is unkeyed
```

## 3. TESTING CHECKLIST
```
□ 确认前置缓存层（X-Cache/Age/Cache-Control: public）
□ 枚举未 keyed 头/参数（响应差分法）
□ 未 keyed 输入换成 XSS/重定向 payload
□ 换身份（无 cookie/不同 UA）重取确认缓存命中带回毒内容
□ cache key 混淆（参数污染同 key）
□ 与 web-cache-deception 区分（公共缓存 vs 登录用户缓存）
```

> 判定硬门槛：**第二身份无 cookie 重取命中缓存带回毒内容**才构成投毒；仅「输入回显」不构成。红线：只投无害标记、**绝不投 Cookie 固定/Set-Cookie 污染**、不污染生产登录/支付页。
