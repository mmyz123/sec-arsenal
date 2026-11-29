---
name: idor-broken-object-authorization
description: >-
  IDOR and broken object authorization testing playbook. Use when requests expose object identifiers, tenant boundaries, writable fields, or missing object-level authorization checks.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整 A-B 测试方法、ID 类型、水平/垂直越权、方法级逃逸、BFLA、间接 IDOR、批量赋值、状态机滥用、ORM 过滤链等攻击细节见 `references/idor_details.md`；本文件只保留**可执行核心**（网页流适配 · 概念区分 · 对象 ID 位置 · 测试清单）。具体载荷/命令/利用步骤按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **先想清楚"越权轴"有几条**，再动手：资源 ID 可改（横向越权）/ 归属关系可改（BOLA，"这个订单是不是你的"）/ 角色边界可越（垂直越权）/ 租户边界可跨（多租户 `tenant_id`）。**四轴逐一走一遍，才算覆盖本类**。
> ② **构造顺序**：先抓真实请求找资源 ID（`browser.packetList` → `packet.search {"keyword":"id","scope":"request"}`），再 A/B 两账号各存一份会话（`session.save "A"` / `session.save "B"`），然后只改 ID 重放（`repeater.send {"useBrowserSession":true}`）。
> ③ **判成功信号**：改他人 ID 后 `status` 仍 200 且响应体含**他人独有数据字段**（姓名/手机号/订单号），即越权成立；返回 403/404 或脱敏为空 → 已防护。
> ④ **失败换维度**：别在一个 ID 上穷举。改**归属判定字段**（`user_id`/`owner_id`/隐藏表单里的 `memberId`）、改**HTTP 方法**（GET 拿到 403 就试 PUT/DELETE 看是否方法级校验缺失）、改**嵌套路径**（`/order/1` → `/order/1/refund`）、走**批量数组**（`ids:[…]` 一次插多个他人 ID）。
> ⑤ **多角色一次看清**：`idr.compare {"requests":[A,B,C]}` 或 `idr.matrix {"url":"/api/order/1","sessions":["A","B","C"]}` 一次比出谁越权；多账号用 `browser.newTab {"cloneSessionFrom":…}` 或 `session.save`/`session.load` 切换。
> ⑥ **证据**：`browser.tileTabs {"ids":["t1","t2"],"layout":"horizontal","capture":true}` 并排截图直接进报告。

# SKILL: IDOR / Broken Object Level Authorization — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: IDOR is the #1 bug bounty finding. This skill covers non-obvious IDOR surfaces, all attack vectors (not just URL params), A-B testing methodology, BOLA vs BFLA distinction, chaining IDOR to higher impact, and what testers repeatedly miss.

---

## 1. IDOR vs BOLA vs BFLA

| Term | Meaning | Impact |
|---|---|---|
| IDOR | Insecure Direct Object Reference | Read/modify other users' data |
| BOLA | Broken Object Level Authorization (OWASP API Top 10 A1) | Same as IDOR, API terminology |
| BFLA | Broken Function Level Authorization | Low-priv user accesses HIGH-PRIV functions (e.g., admin endpoints) |

**Key distinction**:
- BOLA = accessing **object** you shouldn't own (data belonging to other users)
- BFLA = accessing **function** you shouldn't be authorized for (admin CRUD operations, bulk actions, user management)

---

## 2. WHERE TO FIND OBJECT IDs（ALL LOCATIONS，别只盯 URL path）

Don't stop at URL path parameters — IDs appear in:

```
URL path:        GET /api/v1/users/1234/profile
URL query:       GET /orders?order_id=982
Request body:    {"userId": 1234, "action": "view"}
JSON fields:     {"resource": {"id": 5678, "type": "invoice"}}
Headers:         X-User-ID: 1234
                 X-Account-ID: 9999
Cookies:         user_id=1234; account=org_5678
GraphQL args:    query { user(id: "1234") { ... } }
Form fields:     <input name="documentId" value="5678">
WebSocket msgs:  {"event":"subscribe","channel_id":9999}
```

---

## 13. SYSTEMATIC IDOR TESTING — 8 CATEGORIES

| # | Category | Test Method |
|---|---|---|
| 1 | Direct ID reference | Change numeric/UUID ID in URL: `/api/users/123` → `/api/users/124` |
| 2 | Predictable UUID | If UUIDs are v1 (time-based), adjacent IDs are calculable |
| 3 | Batch/bulk operations | `/api/users/bulk?ids=123,456` — add other users' IDs |
| 4 | Export/download | Export endpoint leaks other users' data: `/export?user_id=*` |
| 5 | Linked object IDOR | Change `order.address_id` to another user's address |
| 6 | Resource replacement | Update own profile with another user's resource ID → overwrites |
| 7 | Write IDOR | PUT/PATCH/DELETE with other user's ID — modify/delete their data |
| 8 | Nested object | `/api/orgs/1/users/2` — change org ID to access other org's users |

---

## 12. QUICK IDOR CHECKLIST（执行前对照）

```
□ Create 2 accounts (UserA + UserB)
□ Map all API calls that contain object IDs (secbrowser: browser.packetList / recon.fingerprint)
□ Test all HTTP verbs on each endpoint
□ Test ID in all locations: path, body, header, query, cookie
□ Try sequential IDs (−1, +1 from your own)
□ Try UUIDs/GUIDs collected from your own account data
□ Test sub-resources (attachments, comments, transactions)
□ Test admin endpoints directly (BFLA)
□ Test POST/PUT body for extra fields (mass assignment)
□ Compare JSON response field count vs documented fields (hidden fields)
□ Test state/status field modification
```

---

## 测试清单（TEST CHECKLIST · 四轴覆盖）

- [ ] **横向越权**：A 的资源 ID 换成 B 的，B 会话重放，看是否读/改到 A 数据（§1/§13）
- [ ] **归属判定字段**：除资源 ID 外，改 `user_id`/`owner_id`/`memberId` 等隐藏归属字段
- [ ] **垂直越权 / BFLA**：直接打 admin 端点（`/api/v1/admin/**`、`/manage/**`、`/internal/**`）
- [ ] **多租户**：跨 `tenant_id` 访问他租户资源
- [ ] **HTTP 方法逃逸**：GET 被拦 → 试 POST/PUT/DELETE/PATCH（方法级校验缺失）
- [ ] **参数污染/类型混淆**：`id[]=…`、`id=a&id=b`、`{"id":"1234"}` vs `{"id":1234}`
- [ ] **间接 IDOR**：直接打子资源 ID（attachment/comment/transaction），绕过父端点校验
- [ ] **批量赋值**：注册/更新 body 追加 `role`/`isAdmin`/`verified` 等隐藏字段
- [ ] **状态机滥用**：直接 PUT 改 `status`（pending→delivered/refunded），或改他人订单状态
- [ ] **ORM 过滤链**：Django `password__startswith`、Prisma `include` 关系穿越、Ransack `q[...]`（参考 details §14）
- [ ] **证据**：`browser.tileTabs` 并排截图（A 拥有 / B 访问）进报告

> 具体载荷/命令/利用步骤见 `references/idor_details.md`（需要时显式 Read）。
