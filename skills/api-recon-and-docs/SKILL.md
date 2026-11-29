---
name: api-recon-and-docs
description: >-
  API reconnaissance and documentation review playbook. Use when discovering endpoints, schemas, versions, OpenAPI specs, hidden docs, and surface area for API testing.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整载荷/命令/利用细节见 `references/api-recon-and-docs_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 指纹 · 测试清单 · 检测方法论 · 执行契约）。具体载荷/命令/利用步骤按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **思路：接口清单不是"扫"出来的，是"看"出来的**。优先三条被动来源：浏览器实际发出的请求（最真实、含登录态隐藏接口）→ 前端 JS 里引用的路径常量 → 公开文档端点。主动枚举只作补充。
> ② **先抓再搜**：`browser.navigateAndCapture {"url":…,"waitMs":1500,"maxPackets":100}` 让页面产生流量 → `packet.search {"keyword":"/api","scope":"request"}` 直接在已捕获请求里搜路径前缀，比逐个翻包快得多。
> ③ **再从响应里挖**：`packet.search {"keyword":"/api","scope":"response"}` 搜 JS/JSON 响应里的接口引用；`source.search {"keyword":"/api"}` 在已捕获的源码响应里搜（`source.*` 走 HTTP 响应来源，非服务端源码）。
> ④ **文档端点批量探**：`intruder.run` 把 `/swagger.json`、`/openapi.json`、`/api-docs`、`/docs`、`/graphql`、`/actuator`、`/v2/api-docs`、`/openapi.yaml` 等作为路径列表跑一遍，看状态码矩阵判存活——**记得用 `useBrowserSession:true`，很多文档端点要登录**。
> ⑤ **技术栈与隐藏面**：`recon.fingerprint {"host":…,"deepScan":true}` 一次拿 server/technology/cms/jsLibs/waf；`whitebox.index {"repoPath":…,"lang":"php"}` + `whitebox.map {"request":{…}}` 在**有源码**时把 URL 直接映射到 handler 文件行与 SQL 执行点（§0.1 白盒联动）。
> ⑥ **GraphQL 端点**：`graphql.introspect {"url":…}` 直接出全部类型与字段，再 `graphql.build` 生成查询模板交给 `repeater.send`。
> ⑦ **判成功信号**：拿到**清单外的接口**（文档没写但代码里有）或**登录后才出现的接口**——后者尤其重要，匿名扫是看不见的。
> ⑧ **失败换维度**：找不到接口时换**维度**：换路径风格（`/api/v1` vs `/rest` vs `/gateway`）、换登录角色再抓一遍、看 SPA 路由懒加载的 chunk（`packet.search` 搜 `.js`）、看 `storage.list` 里的 token 指向哪个 baseURL。


**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查（基于原文）

- **触发关键词**：endpoints、OpenAPI/Swagger、version drift、hidden docs（摘自 description / AI LOAD INSTRUCTION）
- **核心检测**：
> 具体载荷/命令/利用步骤见 `references/api-recon-and-docs_details.md`（### 速查（基于原文））。
- **验证要点**：
  - JavaScript and client mining（`browser.navigateAndCapture` + `packet.search` / `source.search`，不手拼 `curl | grep`）
  - 技术栈/框架信号可直接 `recon.fingerprint {"host":"target","deepScan":false}` 拿结构化结论
  - Common documentation paths: /swagger.json, /openapi.json, /api-docs
  - Version and product drift: /api/v1/, /api/v2/, /legacy/
  - Extract optional/undocumented fields, deprecated endpoints
  - 上述文档/版本路径用 `intruder.run`（`lists` 给路径数组，`mode:"splice"` 或逐条）批量探，返回状态码矩阵判存活

# SKILL: API Recon and Docs — Endpoints, Schemas, and Version Surface

> **AI LOAD INSTRUCTION**: Use this skill first when the target is a REST, mobile, or GraphQL API and you need to enumerate endpoints, documentation, versions, and hidden surface area before exploitation.

## 1. PRIMARY GOALS

1. Discover all reachable API entrypoints.
2. Extract schemas, optional fields, and role differences.
3. Identify old versions, mobile paths, GraphQL endpoints, and undocumented parameters.

## 2. RECON CHECKLIST

### JavaScript and client mining


> 具体载荷/命令/利用步骤见 `references/api-recon-and-docs_details.md`（### JavaScript and client mining）。

### Common documentation and schema paths

> 具体载荷/命令/利用步骤见 `references/api-recon-and-docs_details.md`（### Common documentation and schema paths）。

### Version and product drift

> 具体载荷/命令/利用步骤见 `references/api-recon-and-docs_details.md`（### Version and product drift）。

## 3. WHAT TO EXTRACT FROM DOCS

- optional and undocumented fields
- admin-only request examples
- deprecated endpoints that may still be active
- schema hints like `additionalProperties: true`
- parameter names tied to filtering, sorting, IDs, roles, or tenancy

## 4. NEXT ROUTING

| Finding | Next Skill |
|---|---|
| object IDs everywhere | [api authorization and bola](../api-authorization-and-bola/SKILL.md) |
| JWT, OAuth, role claims | [api auth and jwt abuse](../api-auth-and-jwt-abuse/SKILL.md) |
| GraphQL or hidden fields | [graphql and hidden parameters](../graphql-and-hidden-parameters/SKILL.md) |
| strong auth boundary but suspicious business flow | [business logic vulnerabilities](../business-logic-vulnerabilities/SKILL.md) |

