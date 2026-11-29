---
name: http-parameter-pollution
description: >-
  HTTP Parameter Pollution (HPP): duplicate query/body keys parsed differently by servers, proxies, WAFs, and app frameworks. Use when filters and application layers disagree on which value wins, enabling bypass, SSRF second URL, logic abuse, or CSRF token confusion.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整 HPP 载荷构造、攻击场景链、工具与决策树见 `references/http_parameter_pollution_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 指纹矩阵 · 测试清单）。具体载荷/命令/利用步骤按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **思路：给同一参数传两个值，看后端"取哪一个"与"安全校验逻辑取哪一个"是否不一致**。真正的危害不在"取哪个"，而在**WAF/业务校验用了一个、实际执行用了另一个**。
> ② **构造矩阵（三种分隔都要试，不同框架解析不同）**：`?a=1&a=2`（重复键）、`?a[]=1&a[]=2`（数组）、`?a=1;a=2`（分号）、JSON 重复键 `{"a":1,"a":2}`、`?a=1&a[]=2`（混搭）。用 `repeater.send` 的 `headers` 数组形式或对象式 `{"a":["1","2"]}` 发多值。
> ③ **判成功信号**：后端取**后一个/数组/全并**，而**校验层只看前一个** → 绕过成立（典型：价格校验读 `price`，实际扣费用 `price[]`）。
> ④ **顺带测的**：取值不一致可能造成**业务逻辑错误**——如 `role=user&role=admin` 取到了高权限那一个（这同时是垂直越权，转 `api-authorization-and-bola`）。
> ⑤ **失败换维度**：解析方式试不出来时换**维度**：换框架特征（PHP/Java/Node/Go 行为不同）→ 换参数编码（`%00` 截断）→ 用 `browser.packetList` 看真实请求里前端本来怎么发的（同源后端可能只读其中一个）。
> ⑥ **合规**：只用无害参数与自有账号，不改他人数据。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查（基于原文）
- 触发关键词：duplicate query/body keys；WAF 与后端解析不一致；filters 与 application layers 解析分歧；内部 HTTP 客户端重建查询串
- 核心检测：
```http
GET /api?q=safe&q=evil HTTP/1.1
```
- 验证要点：
  - 用基线 `a=1&a=2` 区分前端栈（CDN/WAF）与源站（语言/框架）解析差异
  - 同时发送两种顺序 `a=1&a=2` 与 `a=2&a=1`（部分解析器顺序敏感）
  - JSON 场景测试重复键与 Content-Type 混淆
  - 对照 §1 矩阵确认 first/last/join/array 假设后再设计场景链

# SKILL: HTTP Parameter Pollution (HPP)

> **AI LOAD INSTRUCTION**: Model the **full request path**: browser → CDN/WAF → reverse proxy → app framework → business code. Duplicate keys (`a=1&a=2`) are not an error at HTTP level; each hop may pick first, last, join, or array-ify. Test HPP when WAF and app disagree, or when internal HTTP clients rebuild query strings. 中文路由：同一参数名出现多次、或 WAF/后端技术栈不一致时，按 Section 1 矩阵选「先/后/合并」假设，再设计场景链。

## 0. QUICK START

**Hypothesis**: the **security check** reads one occurrence of a parameter while the **action** reads another.

### First-pass payloads

```text
id=1&id=2
id=1&id=1%20OR%201=1
url=https://legit.example&id=https://evil.example
amount=1&amount=9999
csrf=TOKEN_A&csrf=TOKEN_B
user=alice&user=admin
```

### Body variants (repeat for POST)

```text
application/x-www-form-urlencoded
id=1&id=2

multipart/form-data
------boundary
Content-Disposition: form-data; name="id"
1
------boundary
Content-Disposition: form-data; name="id"
2
```

### Quick methodology
1. Fingerprint **front** stack (CDN/WAF) vs **origin** (language/framework) using baseline `a=1&a=2`.
2. Send **both** orders: `a=1&a=2` and `a=2&a=1` (some parsers are order-sensitive).
3. If JSON: test **duplicate keys** and Content-Type confusion (see reference §2).

---

## 1. SERVER BEHAVIOR MATRIX（指纹：用基线 `a=1&a=2` 实测，下表仅为常见默认）

Typical defaults — **always confirm**; middleware and custom parsers override these.

| Technology | Behavior | Example: `a=1&a=2` |
|---|---|---|
| PHP / Apache (`$_GET`) | Last occurrence | `a=2` |
| ASP.NET / IIS | Often comma-joined (all) | `a=1,2` |
| JSP / Tomcat (servlet param) | First occurrence | `a=1` |
| Python / Django (`QueryDict`) | Last occurrence | `a=2` |
| Python / Flask (`request.args`) | First occurrence | `a=1` |
| Node.js / Express (`req.query`) | Array of values | `a=['1','2']` (shape may vary by parser version) |
| Perl / CGI | First occurrence | `a=1` |
| Ruby / Rack (Rack::Utils) | Last occurrence | `a=2` |
| Go `net/http` (`ParseQuery`) | First occurrence | `a=1` |

**Why it matters**: a WAF on **IIS** might see `1,2` while PHP backend receives `2` only — or the reverse if a proxy normalizes.

---

## 2. 测试清单（TEST CHECKLIST）

- [ ] **基线分栈**：`a=1&a=2` 分别看 CDN/WAF 响应与源站响应，确认 front/origin 各自取 first/last/join/array
- [ ] **顺序反测**：`a=1&a=2` 与 `a=2&a=1` 都发，确认顺序敏感
- [ ] **数组形态**：`a[]=1&a[]=2`、`user[role]=user&user[role]=admin` 试框架数组解析
- [ ] **JSON 重复键 + Content-Type 混淆**：`{"test":"user","test":"admin"}`
- [ ] **WAF 绕过**（参考 §3.1）：校验读前值、执行读后值 → `id=1&id=1 UNION SELECT …`
- [ ] **SSRF 二次 URL**（参考 §3.2）：`url=safe&url=http://169.254.169.254/`
- [ ] **CSRF token 混淆**（参考 §3.3）：双 `csrf=` 使两个解析器各取一个
- [ ] **业务逻辑数值**（参考 §3.4）：`amount=1&amount=5000` / `price=9.99&price=0.01`，必要时结合 race condition
- [ ] **越权顺带**：`role=user&role=admin` 取到高权限 → 转 `api-authorization-and-bola`
- [ ] **合规**：仅用无害参数与自有账号，不改他人数据

> 具体载荷/命令/利用步骤见 `references/http_parameter_pollution_details.md`（需要时显式 Read）。
