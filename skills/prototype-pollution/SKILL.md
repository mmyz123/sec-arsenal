---
name: prototype-pollution
description: >-
  Prototype pollution testing for JavaScript stacks. Use when user input is
  merged into objects (query parsers, JSON bodies, deep assign), when
  configuring libraries via untrusted keys, or when hunting RCE gadgets via
  polluted Object.prototype in Node or the browser.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整客户端探测、链式 gadget（EJS/Timelion/child_process）、工具、决策树见 `references/prototype_pollution_details.md`；本文件只保留**可执行核心**（网页流适配 · 机制 · 速查 · 服务端检测表）。具体载荷/命令/利用步骤按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **本质是"合并/递归赋值把 `__proto__` 写进了 Object.prototype"，所以要找"接收 JSON 并深合并/递归赋值"的接口**——常见于 Express 的 `lodash.merge`、`extend`、`deepmerge`、以及自研的 `for...in` 递归合并。
> ② **构造（无害探测）**：发 `{"__proto__":{"polluted":"yes"}}` 或 `{"constructor":{"prototype":{"polluted":"yes"}}}`，然后**找一个能读该属性的地方验证**——最好用一个后续会读到的业务字段（如新增用户后检查某处是否出现 `polluted`，或再发一次请求看响应里是否凭空多出该字段）。
> ③ **判成功信号**：**另一处独立的、你自己没传过的请求**的响应里出现了你注入的键 —— 这才叫污染成功；自己回显自己收到的 body 不算。
> ④ **副作用检测（危害证明）**：污染成功后若能影响鉴权/配置（`isAdmin`、`role`、`template`），用无害键名做一次对照即证明影响面，**不要真去改配置或提权**。
> ⑤ **失败换维度**：不生效时换**维度**：换合并方式（`__proto__` → `constructor.prototype` → 数组下标形式）→ 换 JSON 结构（嵌套数组/对象绕过 `__proto__` 过滤）→ 换参数名（很多框架只过滤顶层）→ 确认目标是否真的用了深合并库（`recon.fingerprint`）。
> ⑥ **红线**：污染键名用无害标记，**不得用于实际提权或改他人数据**。

> **执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

# SKILL: Prototype Pollution — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: Expert prototype pollution for client and server JS. Covers `__proto__` vs `constructor.prototype`, merge-sink detection, Express/qs-style black-box probes, and gadget chains (EJS, Timelion-class patterns, child_process/NODE_OPTIONS). Assumes you know object spread and prototype inheritance — focus is on **parser behavior** and **post-pollution sinks**.

中文路由提示：当存在深度合并、递归 assign、`JSON.parse` 后 `Object.assign`、或 URL 查询被转成嵌套对象时，优先怀疑 PP。

### 速查（基于原文）

- **触发关键词**：原型污染、__proto__、constructor.prototype、深度合并
- **核心检测**：
```json
{"__proto__":{"polluted":true}}
```
- **验证要点**：
  - `{"__proto__":{"parameterLimit":1}}` → 后续请求多参数被忽略
  - `{"__proto__":{"allowDots":true}}` → 嵌套键按点号展开生效
  - `{"__proto__":{"json spaces":" "}}` → JSON 序列化响应出现额外空格
  - `{"__proto__":{"status":510}}` → 某条响应状态码变为 510
  - 先发污染请求、再发干净请求观察是否持久（全局副作用）

## 0. QUICK START（无害种子载荷）

### Client-side first probes

```text
#__proto__[polluted]=1
#__proto__[polluted]=polluted
#constructor[prototype][polluted]=1
```

在可反射到 DOM 或框架路由的场景，配合 `alert(1)` / `console` 观察是否全局对象属性被污染。

```text
#__proto__[xxx]=alert(1)
```

### Server-side first probes（JSON / form）

```json
{"__proto__":{"polluted":true}}
```

```json
{"constructor":{"prototype":{"polluted":true}}}
```

发送后检查：后续无关响应是否带上异常头/状态码/JSON 空格，或应用逻辑是否读取到 `Object.prototype.polluted`（见 §3 探测表）。

### Quick boolean

若目标使用 `lodash.merge`、`deep-extend`、`hoek.applyToDefaults`、部分 `qs`/`query-string` 配置，**提高优先级**。

---

## 1. MECHANISM（机制）

**原型链**：访问 `obj.key` 时，若 `obj` 自有属性无 `key`，沿 `[[Prototype]]` 向上查，直至 `Object.prototype`。

**`__proto__`**：许多解析器把字面键 `__proto__` 当作「把下面属性接到原型上」的魔法键（`Object.prototype` 的历史可访问属性路径）。合并 `{ "__proto__": { "x": 1 } }` 可能等价于 `Object.prototype.x = 1`（视实现与修复版本而定）。

**`constructor.prototype`**：`constructor` 通常指向对象的构造函数；`constructor.prototype` 即该构造器的 `prototype` 对象。对普通对象默认连到 `Object.prototype`。路径如：

```json
{"constructor":{"prototype":{"polluted":1}}}
```

与 `__proto__` 不一定等价（过滤、JSON 解析、Bun/Node 差异），需**双线测试**。

**攻击本质**：不是「多传一个参数」，而是**在未隔离的合并算法**里，把可控键指向**原型对象**，使**全局**或**共享模板上下文**获得恶意属性，后续代码「正常」读取该属性即触发 gadget。

---

## 3. SERVER-SIDE DETECTION（Express / Node, black-box · 检测方法论表）

以下载荷假设 body 或 query 被 **qs** 或同类解析器**深度解析**进对象（或与 `body-parser` 组合）。观测**全局副作用**，而非仅当前接口返回值。

| Payload（JSON 示意） | 预期可观察信号 |
|----------------------|----------------|
| `{"__proto__":{"parameterLimit":1}}` | 后续请求中多参数被忽略或解析异常（`qs` 风格 `parameterLimit`） |
| `{"__proto__":{"ignoreQueryPrefix":true}}` | `??foo=bar` 类双问号前缀被接受或行为突变 |
| `{"__proto__":{"allowDots":true}}` | `?foo.bar=baz` 嵌套键按点号展开生效 |
| `{"__proto__":{"json spaces":" "}}` | JSON 序列化响应出现额外空格（`JSON.stringify` 受污染空格设置影响） |
| `{"__proto__":{"exposedHeaders":["foo"]}}` | CORS 响应出现 `foo` 相关头（若框架从原型读配置） |
| `{"__proto__":{"status":510}}` | 某条响应状态码变为 510 或异常码（应用从对象读 `status`） |

**操作要点**：先发污染请求，再发**干净**请求观察是否持久；连接池与 worker 生命周期会影响「是否全局可见」。

---

## 测试清单（TEST CHECKLIST）

- [ ] **定位合并点**：确认目标是否深合并（`lodash.merge`/`deep-extend`/`qs`/`body-parser`/自研 `for...in`），`recon.fingerprint`
- [ ] **双线探针**：`__proto__` 与 `constructor.prototype` 都试（§0 种子）
- [ ] **服务端检测表**（§3）逐行发，干净请求复测全局副作用
- [ ] **客户端探针**：fragment / DOM 属性注入（参考 details §2）
- [ ] **链式 gadget**：EJS `escapeFunction`、Timelion、NODE_OPTIONS（参考 details §4，仅检测不实际利用）
- [ ] **失败换维度**：数组下标形式 / 嵌套结构 / 换参数名 / 换合并库
- [ ] **红线**：无害标记键名，不实际提权、不改他人数据

> 具体客户端探测、链式 gadget、工具与决策树见 `references/prototype_pollution_details.md`（需要时显式 Read）。

---

## Related routing

- 输入路由与多类注入并列入口 → [Injection Testing Router](../injection-checking/SKILL.md)。
- 模板执行链（非 PP）→ [SSTI](../ssti-server-side-template-injection/SKILL.md)。
- 不安全反序列化（非 JS 原型）→ [Deserialization](../deserialization-insecure/SKILL.md)。
