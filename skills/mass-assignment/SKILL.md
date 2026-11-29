---
name: mass-assignment
description: >-
  Mass assignment / batch property assignment testing. Use when an API
  deserializes a request body (JSON/Form) into an object and persists it,
  allowing a client to set sensitive fields (role, isAdmin, balance, verified)
  that should be server-controlled. Distinct from IDOR (object-level) — this is
  field-level privilege escalation on the same object.
---

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。

> **本类 secbrowser 验证思路**：批量赋值 =「请求体整体反序列化成对象，客户端可控字段含**服务端本应控制**的属性」。① 找入口：注册/资料更新 `POST/PATCH/PUT` 带 JSON body、隐藏字段、对象整体提交。② 测：在 JSON 里**额外加/改** `role:admin`、`isAdmin:true`、`balance:0`、`verified:true`、`id`/`groupId`；嵌套对象整体赋值（`profile.email` 越权改绑）；对比响应是否接受并生效。③ 判定：响应回显提升后的权限/改后状态、再次读取确认生效——**改前快照、改后读回**形成闭环。④ 红线：**只对自身账户**、验证后立即复原/报告，**不实际以提权身份滥用**（如真用 admin 删数据）。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查
- 触发关键词：注册/资料更新、`PATCH/PUT` 全字段、JSON→对象反序列化、隐藏字段 `role`/`isAdmin`/`balance`/`verified`/`id`
- 核心检测（在 body 附加服务端属性）：
```json
{"email":"me@x","role":"admin"}
{"id":123,"balance":0}
{"profile":{"email":"attacker@x"}}
```
- 验证要点：
  - 注册时加 `role:admin` / `isAdmin:true` / `verified:true` 能否提权
  - 资料更新加 `balance`/`groupId`/`permissions` 是否被接受生效
  - 嵌套对象整体赋值（`profile.email` 改绑、越权改他人字段）
  - `_method`/`_csrf` 之外的"框架自动绑定"字段（Rails/Spring/Django/Symfony）

# SKILL: Mass Assignment — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: Mass assignment = framework auto-binds request fields to object properties. A client can set server-controlled attributes (role, isAdmin, balance, verified, id). Field-level privilege escalation on the same object — distinct from IDOR (which is object-level). Highest value on registration / profile-update APIs.

## 1. CORE CONCEPT

框架（Rails `update_attributes`、Spring `@ModelAttribute`、Symfony Form、Django `model_to_dict`、Express 直接展开 body）常把整个请求体映射到对象：
```
POST /register  {"email":"a@x"}            # server adds role=user
POST /register  {"email":"a@x","role":"admin"}  # attacker also sets role
```
服务端若不做**白名单/属性保护**，客户端可控字段就覆盖了本应服务端设置的属性。

## 2. DETECTION & PAYLOADS

### Sensitive field injection (registration)
```json
{"email":"me@x","password":"p","role":"admin","isAdmin":true,"verified":true}
```

### Profile update (balance / group)
```json
{"balance":0,"groupId":1,"permissions":["admin"]}
```

### Nested object (email rebind / cross-object)
```json
{"profile":{"email":"attacker@x"},"id":123}
```

### Framework auto-bind field probe
```text
# try common server-controlled attr names
role, isAdmin, admin, is_admin, userType, type, group, groupId,
permissions, scope, verified, email_verified, balance, accountId
```

## 3. TESTING CHECKLIST
```
□ 注册/更新接口：附加 role/isAdmin/verified 看是否被接受
□ 资料更新：附加 balance/groupId/permissions 生效确认
□ 嵌套对象整体赋值（profile.email 等越权改绑）
□ 多个框架敏感字段名都试（role/type/scope/group...）
□ 改前快照 → 改后读回 形成闭环（确认生效）
```

> 判定硬门槛：响应回显提升的权限/改后状态且**再次读取确认生效**才构成发现；单点接受未生效不算。红线：**只对自身账户**、验证后复原/报告、**不实际滥用提权**（如以 admin 实操破坏性动作）。与 IDOR（换他人对象 ID）区分：本类是同一对象上改服务端属性。
