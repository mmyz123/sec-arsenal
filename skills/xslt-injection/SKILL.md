---
name: xslt-injection
description: >-
  XSLT injection testing: processor fingerprinting, XXE and document() SSRF, EXSLT write primitives, PHP/Java/.NET extension RCE surfaces. Use when user-controlled XSLT/stylesheet input or transform endpoints are in scope.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整 XSLT 载荷（指纹/XXE/document()/EXSLT/PHP/Java/.NET 各处理器利用节 §1–§7）见 `references/xslt-injection_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 指纹表 · 决策树 · 工具链 · 测试清单）。具体载荷/命令/利用步骤按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **先判有没有 XSLT 处理入口**：接收 XML/SVG 的接口、富文本导入、报表模板、Office 文档转换、SVG 上传。**没有这类处理就别测**，别硬凑。
> ② **构造**：提交恶意 XSLT（`<?xml-stylesheet type="text/xsl" href="..."?>` + `<xsl:include>`/`<xsl:document href="file:///etc/passwd">`/`<xsl:value-of select="document('…')">`），变体走参数、`file:` 协议、Base64 编码、外带实体。
> ③ **判成功信号**：响应里出现**被读文件的内容特征**或外带请求命中（`webhook.start` → `webhook.list`），不是"响应变长了"。
> ④ **失败换维度**：不生效时换**维度**：换 XML 入口（换另一个接受 XML 的接口）→ 换协议（`http://` vs `file://` vs `jar:`）→ 看是否禁用了外部实体（`ACCESS_EXTERNAL*`）→ 试 `xsl:import`/`xsl:include` 变体。
> ⑤ **SSRF 与 XXE 联动**：XSLT 能读文件也能发请求，**若能外带 URL 则本质是 SSRF**，按 `ssrf-server-side-request-forgery` 的判定口径落库。


> **执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

# SKILL: XSLT Injection — Testing Playbook

> **AI LOAD INSTRUCTION**: XSLT injection occurs when **attacker-influenced XSLT** is compiled/executed server-side. Map the **processor family** first (Java/.NET/PHP/libxslt). Then chain **document()**, **external entities**, **EXSLT**, or **embedded script/extension functions** per platform. **Authorized testing only**; many payloads are destructive. 中文路由：若输入为通用 XML 解析且未必走 XSLT，交叉加载 `xxe-xml-external-entity`；若关注 `document(http:…)` 出网，交叉加载 `ssrf-server-side-request-forgery`。

### 速查（基于原文）

- **触发关键词**：XSLT 注入、document()、XXE、EXSLT
- **核心检测**：无害探针样式表见 `references/xslt-injection_details.md`（注入 `xsl:value-of select="'marker'"` 观察输出是否变化）
- **验证要点**：
  - 找 sinks：参数名 `xslt`/`stylesheet`/`transform`/`template`、SOAP 样式表、报表生成器
  - 探测反射：注入 `xsl:value-of select="'marker'"` 观察输出是否变化
  - 指纹 processor 家族（Java/.NET/PHP/libxslt，§1）
  - 按家族升级：document()/XXE（§2–3）、EXSLT 写（§4）、PHP（§5）、Java（§6）、.NET（§7）

## 0. QUICK START

1. **Find sinks**: parameters named `xslt`, `stylesheet`, `transform`, `template`, SOAP stylesheets, report generators, XML→HTML converters.
2. **Probe reflection**: inject unique namespace or `xsl:value-of select="'marker'"` — if output changes, execution likely.
3. **Fingerprint** processor (§1).
4. **Escalate** by family: **document()** / **XXE** (§2–3), **EXSLT write** (§4), **PHP** (§5), **Java** (§6), **.NET** (§7).

> 上述各步的探针/利用载荷代码见 `references/xslt-injection_details.md`（需要时显式 Read）。

---

## 1. VENDOR DETECTION（指纹表）

**Typical fingerprints** (examples, not exhaustive):

| Signal | Possible engine |
|--------|------------------|
| `Apache Software Foundation` / Xalan markers | Xalan (Java) |
| `Saxonica` / Saxon URI hints | Saxon |
| `libxslt` / GNOME stack | libxslt (C, often via PHP, nginx modules, etc.) |
| Microsoft URLs / MSXML strings | MSXML / .NET XSLT stack |

Use results to select §5–§7 paths.指纹载荷（`system-property()` 读取）见 `references/xslt-injection_details.md`。

---

## 2–7. 各处理器利用节（载荷）

- **§2 EXTERNAL ENTITY (XXE VIA XSLT)** — DTD 实体读文件；硬化解析器禁外部 DTD 时不证明其他向量失效
- **§3 FILE READ VIA `document()`** — 本地文件 / Windows / SSRF 出带；inline 不回显时结合 error/timing
- **§4 FILE WRITE VIA EXSLT (`exslt:document`)** — 任意文件写，常经 webroot/cron 升 RCE
- **§5 RCE VIA PHP (`php:function`)** — `readfile`/`scandir`/危险 `assert`/`file_put_contents`/`preg_replace /e`（仅古董）
- **§6 RCE VIA JAVA (SAXON / XALAN EXTENSIONS)** — `java.lang.Runtime` 扩展函数；扩展禁用时转 document()/SSRF
- **§7 RCE VIA .NET (`msxsl:script`)** — C# 脚本块；默认安全配置常禁用

> 上述 §2–§7 全部载荷与注释见 `references/xslt-injection_details.md`（需要时显式 Read）。

---

## 8. DECISION TREE

```text
                    User influences XSLT or XML transform?
                                    |
                                   NO --> stop (out of scope)
                                    |
                                   YES
                                    |
                    +---------------+---------------+
                    |                               |
             output reflects                       no reflection
             injected logic?                    try blind channels
                    |                               |
                    v                               v
            system-property()                 errors, OOB, timing
            fingerprint vendor                      |
                    |                               |
        +-----------+-----------+                   |
        |           |           |                   |
      libxslt     Java        .NET              document()
        |           |           |                   |
    document()   Saxon/Xalan  msxsl:script?      SSRF/file
    EXSLT write  extensions?      |                   |
        |           |           C# Process         EXSLT?
        v           v           v                   v
    file R/W     rt/exec      cmd.exe /c         map evidence
```

---

## Payloads All The Things (PAT) Note

The **PayloadsAllTheThings** project documents many injection classes; for **XSLT**, maintainer notes indicate **no dedicated maintained tool** section comparable to SQLi/XSS toolchains — exploitation is **processor- and configuration-specific**, driven by proxy/manual payloads and custom scripts. Plan time for **local lab reproduction** with the same engine/version as the target when possible.

---

## Tooling (practical)

| Category | Examples |
|----------|----------|
| Proxy / manual | secbrowser, OWASP ZAP — replay stylesheet payloads, observe responses and errors |
| XML/XSLT lab | Match **exact** processor (PHP libxslt, Java Saxon version, .NET framework) in a VM |
| Out-of-band | Collaborator / private callback server for `document('http://…')` |

No single universal scanner replaces **version-specific** behavior validation.

---

## Related

- **xxe-xml-external-entity** — DTD/entity hardening, generic XML parsers (`../xxe-xml-external-entity/SKILL.md`).
- **ssrf-server-side-request-forgery** — when `document(http:…)` or entity URLs cause server fetches (`../ssrf-server-side-request-forgery/SKILL.md`).

---

> 具体载荷/命令/利用步骤见 `references/xslt-injection_details.md`（需要时显式 Read）。
