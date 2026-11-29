---
name: graphql-and-hidden-parameters
description: >-
  GraphQL and hidden parameter testing playbook. Use when exploring introspection, batching, undocumented fields, hidden parameters, schema abuse, and GraphQL authorization gaps.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整查询模板·利用步骤见 `references/graphql_and_hidden_parameters_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 指纹识别 · 测试清单 · 检测方法论）。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **思路：GraphQL 的特殊性在于"一个端点暴露整棵类型树"**——所以第一步是 introspection，把 schema 拉全，再逐字段想"这个字段本该给我看吗"，而不是像 REST 那样逐个接口试。
> ② **拉 schema**：`graphql.introspect {"url":…,"headers":…}` 直接返回 `{types,queries,mutations}`；**内网关闭 introspection 时**改试字段名猜测、`__schema{types{name}}` 残句、GraphiQL 界面暴露、`?query=` 直拼。
> ③ **构造查询**：`graphql.build {"operation":"query","type":"Query","fields":[…],"args":{…}}` 生成模板 → 交给 `repeater.send`。
> ④ **核心攻击面（按价值排序）**：
>    - **字段级越权**：mutation 里把 `userId`/`ownerId`/`tenantId` 改成他人的值 → 改他人数据；query 里请求本该受限的字段（`password`/`token`/`isAdmin`/`balance`）。
>    - **查询深度/复杂度攻击**：`{a{b{c{d{...}}}}}` 嵌套别名或重复字段做批量提取（**只提取一个样例字段证明可行，不批量拖数据**）。
>    - **Batch/别名绕过**：aliases + 一条 query 里塞多个改名查询，绕过按 query 计数的限流；用 `intruder.run` 或 `match.replace` 试。
>    - **类型混淆**：mutation 期望 String 传 Int、枚举传任意字符串、`null` 绕过必填。
>    - **注入下游**：参数最终落到 SQL/NoSQL/命令 → 转 `sqli`/`nosql`/`cmdi` 的 playbook。
> ⑤ **隐藏 REST 参数**：抓包时对照前端实际发送的参数名，`intruder.run` 带常见候选（`debug`、`test`、`admin`、`internal`、`_`、`__`）测"前端没暴露但后端认"的调试/内部参数。
> ⑥ **判成功信号**：**拿到或修改了不属于当前身份的字段**——用 `assert.check` 断言响应里出现了预期外字段（`assert.check {"actual":…,"expect":"password","op":"exists"}`）。
> ⑦ **失败换维度**：introspection 关闭时换**维度**：换接口路径（`/graphql`↔`/api/graphql`↔`/v1/graphql`）→ 换方法（GET 能带 query 参数）→ 换认证头（内网常见免鉴权）→ 看 `.map`/JS 里找 GraphQL schema 残留。
> ⑧ **红线**：只验证"能否读到/改到一条"，**不批量提取**（§0.2 红线 2）。


**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查（基于原文）
- 触发关键词：GraphQL introspection；hidden parameters（隐藏参数）；batching（批处理）；undocumented fields（未文档化字段）
- 核心检测：
```graphql
query { __typename }
query {
  __schema { types { name } }
}
```
- 验证要点：
  1. IDOR：`user(id: "victim")` 越权读取
  2. batching：数组式登录/对象批量操作
  3. hidden fields：类型定义中暴露 admin-only 字段
  4. nested authz gaps：关联对象的弱鉴权字段

# SKILL: GraphQL and Hidden Parameters — Introspection, Batching, and Undocumented Fields

> **AI LOAD INSTRUCTION**: Use this skill when GraphQL exists or when REST documentation suggests optional, deprecated, or undocumented fields. Focus on schema discovery, hidden parameter abuse, and batching as a force multiplier.

## 1. GRAPHQL FIRST PASS

> 完整 introspection 查询模板与受限时的后续探测步骤见 `references/graphql_and_hidden_parameters_details.md`（需要时显式 Read）。

## 2. HIGH-VALUE GRAPHQL TESTS

| Theme | Example |
|---|---|
| IDOR | `user(id: "victim")` |
| batching | array of login or object fetch operations |
| hidden fields | admin-only fields exposed in type definitions |
| nested authz gaps | related object fields with weaker checks |

## 3. HIDDEN PARAMETER DISCOVERY

Look for:

- fields present in admin docs but not public docs
- `additionalProperties` or permissive schemas
- frontend code using richer request bodies than visible UI controls
- mobile endpoints carrying role, org, feature-flag, or internal filter fields

## 4. NEXT ROUTING

- If hidden fields affect privilege: [api authorization and bola](../api-authorization-and-bola/SKILL.md)
- If GraphQL batching changes auth or rate behavior: [api auth and jwt abuse](../api-auth-and-jwt-abuse/SKILL.md)
- If endpoint discovery is incomplete: [api recon and docs](../api-recon-and-docs/SKILL.md)
