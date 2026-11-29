---
name: expression-language-injection
description: >-
  Expression Language injection playbook. Use when Java EL, SpEL, OGNL, or MVEL expressions may evaluate attacker-controlled input in Spring, Struts2, Confluence, or similar frameworks.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整 载荷构造·工具链细节见 `references/expression_language_injection_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 指纹识别 · 测试清单 · 检测方法论 · 防御）。具体 SpEL/OGNL/Java EL 载荷按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **先判技术栈再谈载荷**：EL 注入主要是 **Spring/Java EE**（`${}`、`#{ }`、SpEL）；OGNL 是 **Struts2**（`%{}`、`${}`）；同类还有 **Java EL**、**FreeMarker**、**Velocity**、**Thymeleaf**、**JS 表达式注入**（`${7*7}` 出现在前端模板时是客户端 EL）。**不确定栈就别乱试**——先用 `recon.fingerprint {"deepScan":true}` 看框架。
> ② **构造（探测型最稳）**：注入纯算术表达式 `${7*7}`、`#{7*7}`、`%{7*7}`（按引擎选），**看响应是否出现计算结果 `49`**——出现即证明表达式被求值，比直接测 RCE 安全得多。
> ③ **再升到 RCE 探测**：OGNL 用 `%{Runtime.getRuntime().exec('…')}`、EL 用嵌套 `${''.__class__}` 链，**只执行无害命令**（`echo 唯一标记`、`id`），命令输出走 `webhook.start/list` 接收。
> ④ **判成功信号**：出现求值结果（`49`）、类名回显、或无害命令的回调命中——三者任一即可定级。
> ⑤ **失败换维度**：不生效时换**维度**：换注入位置（参数名 vs 参数值 vs Header vs Cookie）→ 换模板引擎（页面渲染处 vs API 参数）→ 换语法（`${}` / `#{}` / `%{}`）→ 看是否被 OGNL 沙箱/全局防护拦住。
> ⑥ **红线**：只跑无害命令确认，**不下载文件、不反弹 shell**。


> **执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

# SKILL: Expression Language Injection — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: Expert EL injection techniques covering SpEL (Spring), OGNL (Struts2), and Java EL (JSP/JSF). Distinct from SSTI — EL injection targets expression evaluators in Java frameworks, not template engines. Covers sandbox bypass, `_memberAccess` manipulation, actuator abuse, and real-world CVE chains。

### 速查（基于原文）

- **触发关键词**：SpEL、OGNL、Java EL、EL 注入
- **核心检测**：
```text
${7*7}  → 49 = SpEL, OGNL, or Java EL
%{7*7}  → 49 = OGNL (Struts2)
```
- **验证要点**：
  - Input reflected 且 `${7*7}` 返回 49 → 确认 EL 求值
  - `${7*7}`=49 且 `%{7*7}`=字面 → SpEL 或 Java EL
  - `${7*7}`=字面 且 `%{7*7}`=49 → OGNL (Struts2)
  - 错误含 `SpelEvaluationException` / `ognl.OgnlException` / `javax.el.ELException` 定位引擎
  - 被沙箱拦截 → 反射绕过 / 清除 `_memberAccess`

## 0. RELATED ROUTING

- [ssti-server-side-template-injection](../ssti-server-side-template-injection/SKILL.md) for template engines (Jinja2, FreeMarker, Twig) — different attack surface
- [jndi-injection](../jndi-injection/SKILL.md) when EL evaluation leads to JNDI lookup

**Key distinction**: SSTI targets template rendering engines; EL injection targets expression evaluators embedded in Java frameworks. They share detection probes (`${7*7}`) but diverge in exploitation.

---

## 1. DETECTION — POLYGLOT PROBES


```text
${7*7}              → 49 = SpEL, OGNL, or Java EL
#{7*7}              → 49 = SpEL (alternative syntax) or JSF EL
%{7*7}              → 49 = OGNL (Struts2)
${T(java.lang.Math).random()}  → random float = SpEL confirmed
%{#context}         → object dump = OGNL confirmed
```

### Disambiguation

| Response to `${7*7}` | Response to `%{7*7}` | Engine |
|---|---|---|
| 49 | literal `%{7*7}` | SpEL or Java EL |
| literal `${7*7}` | 49 | OGNL (Struts2) |
| 49 | 49 | Both may be active |

---

## 2. SpEL (SPRING EXPRESSION LANGUAGE)

### Where SpEL Appears

- `@Value("${...}")` annotations
- Spring Security expressions (`@PreAuthorize`)
- Spring Cloud Gateway route predicates and filters
- Thymeleaf `th:text="${...}"` (when combined with `__${...}__` preprocessing)
- Spring Data `@Query` with SpEL

> 具体 SpEL 载荷（Runtime.exec / Output Capture / ProcessBuilder / Spring Cloud Gateway CVE-2022-22947 / Sandbox 绕过）见 `references/expression_language_injection_details.md`（需要时显式 Read）。

---

## 3. OGNL (OBJECT-GRAPH NAVIGATION LANGUAGE)

### Where OGNL Appears

- Apache Struts2 — primary OGNL consumer
- Confluence Server — uses OGNL in certain request paths
- Any Java app using `ognl.Ognl.getValue()` or `ognl.Ognl.setValue()`

> 具体 OGNL 载荷（Basic RCE / `_memberAccess` 沙箱绕过 / OgnlUtil 黑名单清除 / Confluence CVE-2021-26084）见 `references/expression_language_injection_details.md`（需要时显式 Read）。

### Key Struts2 CVEs

| CVE | Vector | Payload Location |
|---|---|---|
| S2-045 (CVE-2017-5638) | Content-Type header | `%{...}` in Content-Type |
| S2-046 (CVE-2017-5638) | Multipart filename | OGNL in upload filename |
| S2-016 (CVE-2013-2251) | `redirect:` / `redirectAction:` prefix | URL parameter |
| S2-048 (CVE-2017-9791) | Struts Showcase | ActionMessage with OGNL |
| S2-057 (CVE-2018-11776) | Namespace OGNL | URL path |

---

## 4. Java EL (JSP / JSF)

### Where Java EL Appears

- JSP pages: `${expression}` and `#{expression}`
- JSF (JavaServer Faces): value and method bindings
- Custom tag libraries

> 具体 Java EL 载荷（Runtime.exec / pageContext / 反射绕过）见 `references/expression_language_injection_details.md`（需要时显式 Read）。

---

## 5. DETECTION METHODOLOGY

```
Input reflected and ${7*7} returns 49?
├── Java application?
│   ├── Struts2? → Try %{...} OGNL payloads
│   │   └── Check Content-Type injection (S2-045)
│   ├── Spring? → Try T(java.lang.Runtime) SpEL
│   │   └── Check /actuator/gateway (Spring Cloud Gateway)
│   ├── Confluence? → Try OGNL via action parameters
│   └── JSP/JSF? → Try Java EL payloads
│
├── Error messages reveal framework?
│   ├── "ognl.OgnlException" → OGNL
│   ├── "SpelEvaluationException" → SpEL
│   └── "javax.el.ELException" → Java EL
│
└── Blocked by sandbox?
    ├── OGNL: clear _memberAccess / excludedClasses
    ├── SpEL: reflection bypass for SimpleEvaluationContext
    └── Try alternative exec methods (ProcessBuilder, ScriptEngine)
```

---

## 6. QUICK REFERENCE

> 完整速查载荷（`${7*7}` 之外的 RCE / CVE 利用串）见 `references/expression_language_injection_details.md`（需要时显式 Read）。

---
