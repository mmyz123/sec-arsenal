---
name: nosql-injection
description: >-
  NoSQL injection playbook. Use when attacker-controlled input reaches NoSQL
  query logic — MongoDB operators, JSON/array request bodies, $where/JavaScript
  expressions, or auth filters — enabling operator injection, authentication
  bypass, boolean-time-based blind extraction, and JS injection.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整首轮载荷族·各操作符注入细节·`$where`/JS 盲注·盲注推理·其他引擎思路·过滤绕过·报告对齐口径见 `references/nosql_injection_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 指纹与绕过参考表 · 测试清单）。具体 JSON/表单载荷、布尔/时间盲注样本、Polyglot 试探按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **只在"数据层是 MongoDB/CouchDB 等文档库、且参数被直接当 JSON 查询"时成立**。先用 `recon.fingerprint` + `browser.packetDetail` 看 `Content-Type: application/json` + 请求体形如对象，**若参数是表单字符串且后端是 SQL，多半不是本类**。
> ② **构造（JSON 注入是主战场，参数型是次战场）**：
>    - **认证绕过**：`{"user":"admin","password":{"$ne":null}}` → 看是否以 admin 登录成功（最可靠的判定）；
>    - **数据外泄**：`{"$gt":""}`、`{"$regex":".*"}`、`{"$exists":true}`；
>    - **操作符注入（参数型）**：`user[$ne]=x`、`username[$regex]=^a`（PHP 数组参数解析）；
>    - **注入注释阻断**：`admin'--`、`admin' #`（若后端拼接了字符串再解析）。
> ③ **判成功信号**：用 `assert.check {"actual":…,"expect":"登录成功的特征(跳转到个人中心/返回用户对象)","op":"contains"}` —— **真的进了登录态或拿到了本不该拿的数据**，不是仅 200。
> ④ **盲注（无回显）**：用 F5 `diff.autoBaseline {"request":…,"samples":5,"compareWith":注入后的请求}` 抑制时间/随机数噪声，只报真正偏离的行；布尔盲注用 `intruder.run` 对比长度/状态差异。
> ⑤ **失败换维度**：不生效时换**维度**：换操作符（`$ne`→`$gt`→`$regex`）→ 换注入位置（数组下标 / 嵌套对象 / 参数名本身）→ 换 Content-Type（`application/x-www-form-urlencoded` 的解析路径不同）→ 确认是否走了 ORM 强类型校验。
> ⑥ **红线**：只验证"能否绕过/能否读到一条"，**不枚举数据库、不 dump**。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。**仅检测/验证漏洞存在，严禁拖库、读取具体数据、写删操作。**

### 速查（基于原文）

- **触发关键词**：登录/查询接口收 JSON 或数组参数、URL 含 `[]` 括号语法、后端用 MongoDB/CouchDB/Redis/Elasticsearch、过滤条件像 `find({field: req.body.x})`
- **核心检测**：
```text
{"username": {"$gt": ""}, "password": {"$gt": ""}}
?username[$ne]=&password[$ne]=
{"$where": "this.username == 'admin'"}
```
- **验证要点**：
  - 先用 `{"$gt":""}` / `{"$ne":""}` 观察是否返回更多记录或越权登录（布尔信号）
  - 同参数发 `A` 与取反 `B` 两次，比对响应体/状态码/长度差异判断盲注
  - `$where` / `mapReduce` 处测 JS 注入（布尔盲 + JS 死循环时间盲）
  - 所有参数类型都测：JSON 体、表单 `field[$op]=`、URL 查询、HTTP 头

# SKILL: NoSQL Injection — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: NoSQL 注入聚焦「查询逻辑操作符/JS 表达式」被用户输入劫持。主流目标是 MongoDB（操作符 `$gt/$ne/$regex/$where`），其余 NoSQL（CouchDB/Redis/Elasticsearch/Cassandra）思路相近。本 playbook 只做**检测与验证**，输出对齐 `sec-report`。如仅需首轮确认可疑 sink，直接在本 playbook 完成，不另走 payload router。

---

## 1. 指纹与绕过参考表（FINGERPRINTING）

### 行为差异信号（Detection）

| 信号 | 含义 |
|---|---|
| `{"$gt":""}` 返回比正常值更多/不同记录 | 操作符注入命中 |
| 登录用 `{"$gt":""}` 成功、用 `{"$lt":""}` 失败 | 认证绕过（布尔信号） |
| 同参数 `A` vs 取反 `B` 响应体/长度不同 | 布尔盲注 |
| `$where` 里 JS 死循环使响应明显变慢 | 时间盲注（JS 执行） |
| 500 / 报错含 `MongoError`/`$where`/`BSON` | 解释器暴露，确认 NoSQL |
| 正则 `{"$regex":"^x"}` 与 `^y` 结果不同 | 正则盲注可用 |

### 常用操作符（Operator Injection）

| 操作符 | 作用 | 典型利用 |
|---|---|---|
| `$gt` | 大于 | `{"password":{"$gt":""}}` 全匹配 |
| `$ne` | 不等于 | `{"username":{"$ne":""}}` |
| `$lt` / `$lte` | 小于 | 构造取反对，做布尔盲 |
| `$in` / `$nin` | 属于集合 | `{"username":{"$in":["admin","root"]}}` |
| `$regex` | 正则匹配 | `{"username":{"$regex":"^a"}}` 逐字符盲猜 |
| `$exists` | 字段存在 | `{"secret":{"$exists":true}}` 探字段 |
| `$or` / `$and` | 逻辑或/与 | 拼接条件、绕过单字段约束 |

### 其他 NoSQL 引擎

| 引擎 | 特征 / 可利用点 |
|---|---|
| **CouchDB** | `_all_docs`、视图 MapReduce 中 JS；JSON 体注入，关注 `_find` / 视图参数 |
| **Redis** | 命令注入（若用户输入拼进 `EVAL`/`redis-cli`）；关注 Lua 脚本与 `KEYS` 通配 |
| **Elasticsearch** | Query DSL 中 `script` / `regexp` / `wildcard`；老版本 `groovy` 脚本注入（CVE-2015-1427） |
| **Cassandra** | CQL 拼接注入；关注 `ALLOW FILTERING` 与用户输入列名（标识符不可参数化） |

### 过滤绕过

| 过滤 | 绕过 |
|---|---|
| `$` 前缀被拦 | 用表单 `field[$gt]=`；或 JSON 内嵌套对象 `{"username":{"$gt":""}}`（部分 WAF 只拦裸 `$gt`） |
| 操作符关键字 | 大小写无效（Mongo 区分大小写）；尝试 `field[$gt]` 方括号形式绕过关键字检测 |
| 引号被转义 | 用 `$regex` / `$gt:""` 免引号；`$exists` 免值 |
| 字段名固定白名单 | 改测未被白名单覆盖的字段（如 `_id`、`role`、`isAdmin`） |
| 报错回显关闭 | 转布尔盲 / `$regex` 盲；不依赖错误消息 |
| 速率/WAF 限制 | 经 `sec-toolbox` 路由并启用限速退避；保持小样本、低频率 |

> 完整首轮载荷族、各操作符注入细节、`$where`/JS 盲注、盲注推理、其他引擎思路、Polyglot 试探、报告对齐口径 → `references/nosql_injection_details.md`（需要时显式 Read）。

---

## 2. 测试清单（CHECKLIST · 落库前逐项对照）

- [ ] 同一参数发 `{"$gt":""}` vs `{"$lt":""}` 响应是否不同（认证/过滤绕过）
- [ ] 表单 `field[$op]=` 写法是否同样命中（覆盖非 JSON 入口）
- [ ] 是否对所有参数类型（JSON/表单/URL/头）测过
- [ ] `$where` / JS 处是否测布尔盲 + 时间盲
- [ ] 字段探测（`$exists`）是否暴露结构信息
- [ ] 逃逸过滤（操作符前缀/引号/白名单）是否验证
- [ ] 报告含挖掘过程 + 复现步骤 + 信号证据，未含任何数据外带
- [ ] 经 `sec-toolbox` 限速（若自动化），未触发 WAF 封禁
