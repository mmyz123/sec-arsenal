---
name: api-authorization-and-bola
description: >-
  API authorization and BOLA testing playbook. Use when APIs expose object identifiers, nested resources, hidden writable fields, or weak function-level authorization.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整载荷/命令/利用细节见 `references/api-authorization-and-bola_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 指纹 · 测试清单 · 检测方法论 · 执行契约）。具体载荷/命令/利用步骤按需 Read 该参考文件。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **API 越权的思路是"逐层剥鉴权"**：① 接口层有没有鉴权（未登录直接调）② 对象层有没有鉴权（拿到 ID 就能读他人）③ 字段级有没有过滤（列表接口是否把不该返回的字段带出）④ 方法级（GET 拦住了但 PUT/DELETE 没拦）。
> ② **先枚举接口再谈越权**：`browser.packetList` + `packet.search {"keyword":"/api/","scope":"request"}` 拿全量接口；`api-recon-and-docs` 补文档/隐藏接口；GraphQL 用 `graphql.introspect {"url":…}` 直接出类型与字段。
> ③ **匿名基线是必做第一步**：不带任何会话（`useBrowserSession:false`）打一遍全部接口，命中 200 的就是"未授权可达"——这是最高危且最易被漏的一类。
> ④ **多角色矩阵**：`idr.matrix {"url":…,"sessions":["A","B","C"]}` 一次看穿哪些角色能读哪些资源；账号不足时用 `browser.newTab {"cloneSessionFrom":…}` 复制会话造第二身份。
> ⑤ **字段级越权别只看状态码**：用 F6 `match` 只回命中片段，重点对比**不同角色下响应字段的差集**——多出来的 `mobile`/`idcard`/`balance` 就是泄露。
> ⑥ **判成功信号**：拿到**他人数据**或**本角色不该有的操作成功**（普通用户能 DELETE）。
> ⑦ **失败换维度**：接口试不通时换**维度**：换 HTTP 方法、换参数位置（path→query→body）、换版本路径（`/api/v1/` vs `/api/v2/` 老接口常常没防护）、换编码（数组包 ID）。
> ⑧ **只读验证红线**：越权只验证"能否读到"，**不得改删他人数据**（§0.2 红线 2）。

### 速查（基于原文）

- **触发关键词**：object IDs、BOLA、BFLA、mass assignment（摘自 description / AI LOAD INSTRUCTION）
- **核心检测**：
> 具体载荷/命令/利用步骤见 `references/api-authorization-and-bola_details.md`（### 速查（基于原文））。
- **验证要点**：
  - Create Account A and Account B; replay with Account B's token
  - Test sibling endpoints, nested endpoints, alternate HTTP verbs
  - object IDs in headers, cookies, GraphQL args, nested objects
  - parent check present, child resource check missing
  - admin docs revealing extra writable fields

# SKILL: API Authorization and BOLA — Object Access, Function Access, and Mass Assignment

> **AI LOAD INSTRUCTION**: Use this skill when an API exposes object IDs, nested resources, or role-sensitive functions and you need a focused authorization test path: BOLA, BFLA, method abuse, and hidden field control.

## 1. CORE TEST LOOP

1. Create Account A and Account B.
2. As Account A, capture create, read, update, and delete flows.
3. Replay with Account B's token.
4. Test sibling endpoints, nested endpoints, and alternate HTTP verbs.

## 2. TEST SURFACES

| Surface | Example |
|---|---|
| object read | `/api/v1/orders/123` |
| nested object | `/api/v1/users/1/invoices/9` |
| admin or internal function | `/api/v1/admin/users` |
| update path | `PUT`, `PATCH`, `DELETE` variants |
| hidden JSON fields | `role`, `org`, `verified`, `tier` |

## 3. QUICK PAYLOADS


> 具体载荷/命令/利用步骤见 `references/api-authorization-and-bola_details.md`（## 3. QUICK PAYLOADS）。

## 4. WHAT TESTERS MISS

- object IDs in headers, cookies, GraphQL args, and nested objects
- alternate methods sharing the same route but weaker authz
- parent check present, child resource check missing
- admin docs revealing extra writable fields

## 5. NEXT ROUTING

- For JWT or token-layer abuse: [api auth and jwt abuse](../api-auth-and-jwt-abuse/SKILL.md)
- For GraphQL and hidden parameter discovery: [graphql and hidden parameters](../graphql-and-hidden-parameters/SKILL.md)
- For broader IDOR patterns outside APIs: [idor broken object authorization](../idor-broken-object-authorization/SKILL.md)

