---
name: csv-formula-injection
description: >-
  CSV/spreadsheet formula injection (DDE, Excel/LibreOffice, Google Sheets IMPORT*). Use when exports, imports, or user fields feed spreadsheets or reporting tools.
---

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **思路：危险不在"文件里写了公式"，而在"用户可控字段原样写进 CSV/Excel 并被打开"**。所以关键是找到**用户可控输入 → 导出/报表 → 有人用 Excel 打开**这条链。
> ② **构造（提交阶段）**：在会进入导出文件的字段里提交公式前缀——`=cmd|' /C calc'!A0`、`+1+1`、`-1+1`、`@SUM(1+1)*cmd|' /C calc'!A0`、`=HYPERLINK("http://evil","点击")`、`=DDE("…")`，以及 `	`/`
` 制表符前缀绕过简单过滤。
> ③ **CSV 引号转义绕过**：若导出层做了引号包裹，尝试 `""` 双写、`"`+公式+`"`、`;`/换行分隔（`
`）把公式推到新行。
> ④ **验证路径**：提交 → 触发导出（`browser.uploadFile`+`repeater.send` 落库，或 `repeater.send` 走导出接口）→ **用 Excel 打开下载的文件**才是真判定。secbrowser 只能证明"文件里含公式"，**不能证明公式被执行**——报告里应如实写"导出文件包含可执行公式，需人工用 Excel/LibreOffice 打开确认影响"，或标注为待人工验证。
> ⑤ **判成功信号**：**导出的 CSV/Excel 单元格内容以 `=`/`+`/`-`/`@` 开头且等于我提交的值**（`packet.search {"keyword":"=cmd","scope":"response"}` 只能对同步返回的场景用；导出多为下载文件，用 `packet.export` 落地后查）。
> ⑥ **失败换维度**：不生效时换**维度**：换导出格式（CSV↔Excel↔PDF）→ 换字段（某个被过滤但另一个没被过滤）→ 换导入链路（若站点支持"导入 CSV"则公式在导入时执行，危害更大）→ 换前缀变形（大小写 `=CMD`、全角 `＝`、前导空格）。
> ⑦ **只写无害公式**（`=1+1`）验证落地即可，**不要提交真执行命令的公式**（§0.2 零破坏原则）；确认落库后清理测试数据。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查（基于原文）
- 触发关键词：导出 CSV / 报表进电子表格；用户字段喂表格软件；DDE / 公式注入；云表格 IMPORT* 函数
- 核心检测：
```csv
name,value
test,=1+1
test,+1+1
```
- 验证要点：
  - 梳理任何会输出 CSV/XLSX/制表符的 sink（后台导出、审计日志、用户列表、账单报表）
  - 追踪用户可控字段（资料、工单标题、交易备注、标签、ZIP 内文件名）
  - 先注入良性算术 `=1+1`、`+1+1` 探测是否求值，再按规则升级
  - 在目标软件（Excel/LibreOffice/Google Sheets）中打开以确认是否计算/弹警告/DDE 提示

# SKILL: CSV Formula Injection

> **AI LOAD INSTRUCTION**: This skill covers formula/DDE-style injection in CSV and spreadsheet contexts, obfuscation, cloud-sheet primitives, and safe testing methodology. Use only where **explicitly authorized**; payloads that invoke local commands or remote fetches are **impactful**—prefer lab targets and document consent. Do not target end users without program rules allowing client-side execution tests.

## 0. QUICK START

Characters that may trigger formula evaluation when a cell is opened in Excel, LibreOffice Calc, or similar (often only if the cell is interpreted as a formula):

```text
=
+
-
@
```

Test cells may look like:

```csv
name,value
test,=1+1
test,+1+1
test,-1+1
test,@SUM(1+1)
```

**中文路由提示**：导出 CSV、后台报表、用户资料进表格时优先测这些前缀字符。

> §1 DDE 注入载荷（`DDE()`/`cmd|...`/`powershell` 链）· §2 混淆（噪声/空格分散/`rundll32`）· §3 Google Sheets `IMPORT*` 外联函数 · §5 防御代码层 —— 见 `references/csv_formula_injection_details.md`（需要时显式 Read）。

---

## 4. TESTING METHODOLOGY（核心方法论）

1. **Map sinks** — Any feature that emits **CSV, XLSX, or tab-separated** output: admin exports, audit logs, user rosters, billing reports, search results.
2. **Trace user-controlled fields** — Profile fields, ticket titles, transaction memos, tags, filenames in ZIP exports—any column that echoes stored input.
3. **Inject formula prefixes** — Start with benign arithmetic (`=1+1`, `+1+1`) to detect evaluation; escalate only per rules.
4. **Open in target software** — Match victim workflow: Excel desktop, LibreOffice, Google Sheets import, locale-specific decimal separators.
5. **Evidence** — Screenshot/capture whether the cell shows a calculated result, a security warning, or DDE prompt; note product version.

**中文**：重点找「用户输入 → 导出 → 用表格软件打开」的链路。

**防御要点（核心）**：导出层对前导 `= + - @` 加单引号 `'` 或制表符 `\t` 前缀强制文本；剥离 Unicode 同形字符；RFC 4180 引号转义。详细防御代码层见 details。与业务导出、报表、API 导出参数联动分析时可结合 injection、business-logic、API 安全相关技能。
