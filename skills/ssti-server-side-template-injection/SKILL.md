---
name: ssti-server-side-template-injection
description: >-
  SSTI playbook. Use when template expressions, server-side rendering, preview features, or templating engines may evaluate attacker-controlled content.
---
> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整各引擎 RCE 链、沙箱绕过、盲打技巧与 CVE 利用见 `references/ssti_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 指纹识别 · 检测 · 路径树）。具体载荷/命令/利用步骤按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：按下述 ①–⑦ 步执行（secbrowser 唯一执行底座）。
> ① **怎么想（思路来源）**：SSTI 的价值在于**服务端把用户输入当模板编译** → 一步到 RCE，所以判据必须严格（很多"疑似"其实是前端渲染或纯字符串回显）。入口常见于：邮件/通知/报表模板 · 用户自定义字段被拼进模板 · PDF/图片生成（`{{}}`、`${}`、`<%= %>`、`#{ }` 四大语法家族）· 错误页/主题/国际化文案被拼接 · 低代码/报表/BI 平台的公式字段 · 邮件合并模板。
>
> ② **怎么构造（变形清单）**：
> - 先做**纯算术**探针（不碰对象图，最安全）：`{{7*7}}`（Jinja2/Twig/Thymeleaf/Elixir）· `${7*7}`（Java EL / FreeMarker / Spring）· `<%= 7*7 %>`（ERB/ASP）· `#{7*7}`（Ruby / 某些 Java 引擎）· `{7*7}`（Twig）
> - **强特征（确认跨过求值边界）**：`{{7*'7'}}` → `7777777`（Jinja2 确认）· `${"a".concat("b")}`（Java EL）· `{{"".__class__}}`（Python 系 Jinja2）· `{{config}}`（Flask 泄漏配置）
> - 引擎指纹（决定后续 RCE 语法）：错误回显里的框架名 · 回显形态差异（`49` vs `7777777` vs 报错）
> - **确认后如何安全定性**：只证明"能求值"（算出 49/7777777 即可），**不要真去执行命令**。若必须证明 RCE，用无害标记（`id`、`echo <唯一标记>`）且仅在授权的测试环境
> - 变形批量：四种语法家族 + 三种求值探针做字典一次跑齐
>
> ③ **怎么判成功/失败信号**：
> - 成功：响应中 `{{7*7}}` 变成 `49`（或 `7777777`、`ab`）——**这一条就是铁证**
> - 判"是否服务端"：关闭浏览器 JS 后用 `repeater.send` 直发（不经前端渲染）仍出 `49` → 排除 XSS/前端模板
> - 失败信号：原样回显 `{{7*7}}` → 未编译；`500` + 模板语法报错 → 进了模板但语法家族不对，换下一族
> - `match` 预过滤：只关心是否出现 `49` / `7777777`，用 `match` 避免整包刷屏
>
> ④ **失败换哪个维度**：① 换语法家族（Jinja2→EL→ERB→Ruby）② 换模板上下文（找能拼接用户输入的模板位，不只是表单字段）③ 换注入位置（HTTP 头？User-Agent？Referer？Cookie 值也常被拼进模板）④ 换输出通道（PDF/邮件生成是盲打，用 OOB 或生成结果里的特征判）⑤ 换判定手段（回显不通转带外，看是否外连）
>
> ⑤ **具体 RPC 序列**：
> ```
> # 1) 定位模板注入位：业务里"用户输入会被拼进文档/邮件/报表"的地方
> packet.search {"query":"template|report|export|preview|email|notify"}
> # 2) 四族语法一次铺开（单个接口）
> repeater.send {"request":{"method":"POST","url":"<接口>","body":{"content":"{{7*7}}"}},"match":"49|7777777"}
> # 3) 变形字典批量
> intruder.run {"target":{"url":"<接口>","method":"POST"},"positions":{"content":"§"},
>   "payloads":["{{7*7}}","{{7*'7'}}","${7*7}",'${"a".concat("b")}',"<%= 7*7 %>","#{7*7}","{{config}}","{{''.__class__}}"],
>   "mode":"sniper","onlyAnomalies":true}
> # 4) 确认是服务端而非前端：直发重放（不经浏览器）
> repeater.send {"request":{...,"body":{"content":"{{7*7}}"}},"useBrowserSession":true}
> # 5) 盲打型（PDF/报表生成无回显）：用引擎指纹报错或 OOB 判
> webhook.start {"port":0}
> repeater.send {"request":{...,"body":{"content":"{{config.__class__}}"}},"match":"class|Error|Exception"}
> ```
>
> ⑥ **判定的硬门槛**：必须是**服务端求值**——`{{7*7}}` → `49` 且**经 `repeater.send` 直发复现**（排除前端模板引擎）。回显里出现 `49` 但直发不复现 = 前端渲染，归 XSS 不归 SSTI。
>
> ⑦ **红线**：确认求值即停，**不执行系统命令**做证明（除非授权环境且仅 `echo` 唯一标记）；不读取 `config.SECRET`、不读环境变量与密钥文件；不写文件、不落地 webshell；不构造反弹 shell。RCE 定性靠"已获得服务端求值能力"+"错误信息佐证引擎"，不靠真执行。


**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

# SKILL: Server-Side Template Injection (SSTI) — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: Expert SSTI techniques. Covers polyglot detection probes, engine fingerprinting, Jinja2/FreeMarker/Twig/ERB RCE chains, client-side Angular SSTI, and bypass techniques. Base models often miss sandbox escape MRO chains and non-Jinja2 engines. For PHP CMS template eval, Jira SSTI, Confluence OGNL, and Spring Cloud Gateway SpEL, load the companion [SCENARIOS.md](./SCENARIOS.md)。

### 速查（基于原文）

- **触发关键词**：SSTI、服务端模板注入、模板表达式、服务端渲染、preview 功能
- **核心检测**：
  ```
  {{7*7}}        → IF returns 49 → Jinja2 or Twig
  ${7*7}         → IF returns 49 → FreeMarker, Velocity, or Java EL
  ```
- **验证要点**：
  - 先发 polyglot probe 区分 SSTI 与 XSS：看**数学是否在服务端被求值**
  - `{{7*'7'}}` → `7777777` 是 Jinja2，`49` 是 Twig（区分引擎）
  - 盲注用 boolean / time / OOB / error-based（§14）
  - 确认引擎后按 §3–§9 对应 RCE 链利用；Flask debug PIN 见 §15

## 0. RELATED ROUTING

Before using full engine-specific exploitation, you can first load:

- 先直接使用本文件开头的 polyglot probe sequence 做低噪声指纹判断
- [expression-language-injection](../expression-language-injection/SKILL.md) when `${7*7}` or `%{7*7}` resolves in Java (SpEL/OGNL) — different attack surface from template engines

### Extended Scenarios

Also load [SCENARIOS.md](./SCENARIOS.md) when you need:
- Maccms 8.x PHP template `eval` — `{if-A:phpinfo()}{endif-A}` in `vod-search`, base64 bypass for webshell write
- Jira CVE-2019-11581 — "Contact Administrators" form → Velocity template injection → command output in admin email
- Spring Cloud Gateway SpEL (CVE-2022-22947) — actuator route injection with `StreamUtils.copyToByteArray` for output capture
- Struts2 OGNL S2-045 (CVE-2017-5638) — Content-Type header OGNL injection with `_memberAccess` / `OgnlUtil` blacklist clear
- Confluence OGNL CVE-2021-26084 — `createpage-entervariables.action` with `\u0027` unicode bypass
- SSTI vs EL injection disambiguation guide
- Additional template engines: ASP.NET Razor, Elixir EEx, PHP Smarty/Latte/Blade, JS Pug/Handlebars/Nunjucks/EJS/Lodash + universal detection + blind SSTI + Flask PIN calculation

**SCENARIOS.md reference (§7–§11):** For expanded payloads and engine-specific notes on Razor, EEx/LEEx/HEEx, PHP stacks, JavaScript template engines, the universal polyglot probe, mathematical fingerprinting, blind SSTI (boolean / time / OOB), and Flask debug PIN prerequisites, see [SCENARIOS.md](./SCENARIOS.md). This skill keeps a short checklist in §13–§15.

### Universal detection & blind SSTI (pointer)

Use the polyglot payload and math probes in §1 and §13 first; when you need fuller blind-test patterns and per-engine examples (including non-Python stacks), follow [SCENARIOS.md](./SCENARIOS.md) §11 and cross-check §14 here for technique names (boolean, time, OOB, error-based).

---

## 1. DETECTION — POLYGLOT PROBE SEQUENCE

First test: distinguish SSTI from XSS. Send these probes and check if **math is evaluated** server-side:

```
{{7*7}}        → IF returns 49 (not {{7*7}}) → Jinja2 or Twig
${7*7}         → IF returns 49 → FreeMarker, Velocity, or Java EL
#{7*7}         → Ruby (ERB interpolation in strings)
<#assign x=7*7>${x}  → FreeMarker
@{7*7}         → Thymeleaf
*{7*7}         → Thymeleaf SpEL (*{...})
```

**Jinja2 vs Twig disambiguation**:
```
{{7*'7'}}
→ 7777777  = Jinja2 (Python string multiplication)
→ 49       = Twig (PHP numeric)
```

**Safe detection probe** (no math, just boolean):
```
{{''.__class__}}   → class 'str' = Python/Jinja2
```

---

## 2. ENGINE-TO-LANGUAGE MAPPING

| Template Engine | Language | Framework |
|---|---|---|
| Jinja2 | Python | Flask, FastAPI |
| Django Templates | Python | Django |
| Mako | Python | Pyramid |
| Twig | PHP | Symfony, Laravel |
| Smarty | PHP | Various |
| FreeMarker | Java | Spring MVC |
| Velocity | Java | Various Java |
| Pebble | Java | Various Java |
| Thymeleaf | Java | Spring Boot |
| ERB | Ruby | Rails |
| Slim / Haml | Ruby | Rails |
| Jade / Pug | Node.js | Express |
| Handlebars | Node.js | Express |
| Tornado | Python | Tornado |

Identifying language from errors → then narrow to template engine.
## 11. SSTI → FULL RCE PATH

```
SSTI detected → identify engine
├── Jinja2 → config.__globals__['os'].popen() 
│           OR subclass traversal for Popen
├── FreeMarker → freemarker.template.utility.Execute?new()
├── Twig → _self.env.registerUndefinedFilterCallback('exec')
├── Velocity → java.lang.Runtime.exec()
├── ERB → <%= `cmd` %>
├── Thymeleaf → T(java.lang.Runtime).getRuntime().exec()
└── Angular CSTI → constructor.constructor('payload')()
```
> 具体 SSTI 载荷 / 命令 / 利用步骤见 `references/ssti_details.md`（需要时显式 Read）。
