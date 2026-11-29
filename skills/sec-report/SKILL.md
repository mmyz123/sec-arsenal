---
name: "sec-report"
description: "漏洞报告生成器（v3.4）。**含漏洞评级能力**：按内置评级矩阵（综合 CVSS v3.1 / GB/T 30279-2020 / OWASP Top 10 2025 及各 SRC 案例：SRC-A、SRC-B、SRC-C、SRC-D、SRC-E、SRC-F、SRC-G）给每条已验证 finding 定级（严重/高危/中危/低危/无影响），输出 `severity` + `severity_reason`（引用具体条款）+ CVSS 参照；用户指定某 SRC 标准时以其为准覆盖默认矩阵。评级矩阵全文见 `references/rating-matrix.md`（含 5 大分类约 50 种漏洞类型的评级明细 + 不收录情形 + 技术/业务双维度定级方法论 + 定级操作流程）。报告完整列出工作流传入的所有已验证 finding（Web 走第一部分·网页测试 secbrowser-agent；软件/移动端 走第二部分·软件测试、由 secdroid 底座驱动），每条含详细的【挖掘过程】与【复现过程】（含真实 PoC）。双场景覆盖：Web 用 endpoint/method/parameter；软件/移动端 用 component/comp_type/exported/intent_filter/provider_uri/deeplink/cve。能力：基于根因去重、覆盖率声明（负空间+溯源）、增强 finding schema（CWE/OWASP/端点/组件/参数/根因/挖掘过程/复现/评级）。**仅输出 Markdown（.md）报告，不生成 JSON/CSV/SARIF/docx 等任何其他格式产物**。仅作报告终点，不重复检测或预测，token 友好。"
status: active
version: "v3.4"
date: "2026-09-13T15:30:00.000Z"
---
**执行契约（照 sec-workflow 执行）**：本 skill 在 `sec-workflow` 统一编排下加载（路由索引见其 §3.2 / `references/skill-registry.md`）。本 skill 不重复路由/合规/防幻觉规则——相关纪律以 `sec-workflow`「安全测试准则」与「§4 防幻觉」为准。**其中的命令/载荷/工具调用块均须原样使用，禁止擅自改动 flag/参数/工具**（确需调整须先对照 sec-workflow §3.3）。涉及落库 finding 时须对照对应专项 playbook 的 checklist / CWE·OWASP 口径，输出对齐 `sec-report` schema。


# 漏洞报告生成 Skill


## 0. 触发
用户要求生成漏洞报告 / 输出漏洞文档 / 汇总挖掘成果时调用。

## 1. 输入契约（来自工作流，不重复挖掘）
本 skill 是**报告终点**，不重新做检测或漏洞预测。输入 = `sec-workflow` 已检测并验证的 findings（Web/服务端 走第一部分·网页测试 `secbrowser-agent`；软件/移动端 走第二部分·软件测试、由 `secdroid` 底座驱动）：
- 每个 finding 含：`类型 / 影响资产 / 挖掘过程(如何定位) / 复现步骤(含真实请求包) / 复现结果 / 修复建议`
- **接收门禁**：每条 finding 须带真实 PoC（Web=请求包/回显；软件/移动端=Intent 模板/抓包片段/run-as 拉到的私有文件/源码:行号）且已对照专项 playbook 口径验证；缺挖掘过程/复现步骤/PoC → 先向来源 skill 索要，不臆造、不重复挖掘。
- **本 skill 负责定级**：按 §2 评级矩阵给每条 finding 定级（严重/高危/中危/低危/无影响），输出 `severity` + `severity_reason` + `cvss`。**只对已真实验证、可复现的 finding 定级**；未验证的标 `needs-verification` 且不定级。命中"不予收录"情形仍**写入报告**，等级记「无影响/不收录」并写明原因。

### 1.1 增强 finding schema（建议字段，全部落在 .md 报告内）
| 字段 | 含义 | 示例 |
|---|---|---|
| `id` | 编号 V-01… | V-01 |
| `title` | 漏洞名 | 登录处 SQL 注入 |
| `type` | 漏洞类 | SQL Injection |
| `cwe` | CWE（支持 CWE-89 / cwe:89 / 89） | CWE-89 |
| `owasp` | OWASP 分类 | A05:2025 |
| `endpoint` | 端点（DAST 用逻辑位置锚定） | /login |
| `method` | 请求方法 | POST |
| `parameter` | 触发参数 | username |
| `root_cause` | 根因（去重与修复依据） | 未参数化 |
| `severity` | **漏洞等级**（本 skill 定级：严重/高危/中危/低危/无影响；未验证则 `needs-verification`） | 高危 |
| `severity_reason` | **定级依据**（引用 §2 具体的类型/要点/维度条款，一句说清为何该级） | 越权可读订单但字段<3、需登录态 → 按 §2.1「普通越权=中危」，业务维度敏感字段<3 |
| `cvss` | CVSS v3.1 基础分（可合理给出则给；给不出写 `未评分` + 原因） | 6.5 |
| `rating_source` | 评级来源（`默认矩阵` / 用户指定的 SRC 名） | 默认矩阵 |
| `mining_process` | 挖掘过程（如何发现：入口/观察/猜测/逐步验证定位，越详细越好） | 从登录接口发现报错回显→构造 `'` 触发 500→布尔盲注逐步确认 |
| `reproduction` / `poc` | 复现步骤/关键请求包 | … |
| `impact` / `remediation` | 影响/修复 | … |
| `acceptance_note` | 收录性评估（仅标注各 SRC 收/不收倾向与原因，**不影响是否列出**） | 多数 SRC 收 SQL 注入；预发布域名需证明影响线上 |
| `status` | confirmed / excluded / needs-account | confirmed |

### 1.2 软件 / 移动端增强 schema（sec-workflow 软件测试工作流 / secdroid 驱动用）
Web 报告用 §1.1 的 endpoint/method/parameter；**软件/移动端（安卓 App / APK）** 额外/替换下列字段（落在同份 .md 内）：
| 字段 | 含义 | 示例 |
|---|---|---|
| `component` | 安卓组件全限定名 | com.x.ExportedActivity |
| `comp_type` | Activity/Service/Receiver/Provider/WebView/DeepLink/Storage/Crypto/Network/Privacy | ContentProvider |
| `exported` | 组件是否 exported | true |
| `permission` | 组件保护权限（null=无保护） | null |
| `intent_filter` | 触发 action / data scheme | android.intent.action.VIEW, demo:// |
| `provider_uri` | content:// URI | content://com.x.db/secret |
| `deeplink` | deeplink scheme | demo://host/path |
| `verify_method` | 动态验证手段（intent/frida/run-as/ui_crawl/static） | frida |
| `cve` | 关联 CVE（match_cve 命中，仅作信息） | CVE-2021-0341 |
| `evidence` | 源码:行号 / 抓包 / 私有文件样本 | MainActivity.java:42 |
| `mining_process` | 如何发现该组件/暴露面（静态反编译→导出分析→动态验证） | 反编译定位 exported Activity→无权限→构造 Intent 调起 |

> 软件/移动端资产以**包名**标识（如 `com.secdroid.testvuln`），APK 一律视为已授权测试目标，可直接收录。软件/移动端 finding 同样按 §2 矩阵定级。

## 2. 漏洞评级（本 skill 核心能力）

**评级矩阵全文见 [`references/rating-matrix.md`](references/rating-matrix.md)** —— 含五级总览、5 大分类约 50 种漏洞类型的评级明细表、不予收录情形、技术×业务双维度定级方法论、定级操作流程与示例。**定级时必读该文件**，不得凭记忆给级。

### 2.1 五级速览

| 等级 | CVSS v3.1 | 典型口径 |
|---|---|---|
| **严重** | 9.0 ~ 10.0 | 获取系统/服务器/客户端权限；RCE/WebShell；SQL 注入取系统权限；核心 DB 或 ≥10万条敏感信息泄露；任意账号登录/资金消费；远程 DoS |
| **高危** | 7.0 ~ 8.9 | 绕过认证访问后台/弱口令；非核心 DB SQL 注入；≥1万条敏感信息泄露；重要页面存储型 XSS；敏感越权；可回显 SSRF；任意文件读取；源码/密钥泄露；服务器端 DoS |
| **中危** | 4.0 ~ 6.9 | 需交互的存储型 XSS；重要操作 CSRF；普通越权；普通信息泄露；验证码/邮件绕过；刷积分类利益逻辑；部分回显 SSRF；Android 组件权限漏洞 |
| **低危** | 0.1 ~ 3.9 | 反射型 XSS（含 DOM-XSS）；Self-XSS；需构造参数的 CSRF；URL 跳转；短信轰炸；轻微信息泄露；客户端本地 SQL 注入；难以利用的注入点；边缘越权 |
| **无影响/不收录** | 0.0 | 功能 Bug/乱码/样式；无法复现；纯猜测；扫描器未人工验证；无敏感操作 CSRF/CORS/点击劫持；内网 IP/域名/绝对路径泄露；仅报版本号/端口/无 HTTPS；邮箱轰炸；非登录页跳转；无回显 SSRF |

### 2.2 定级流程（逐步执行，每步留证据）

1. **验证前置**：无真实 PoC/未复现 → 标 `needs-verification`，**不定级**。
2. **定类型**：对照 `rating-matrix.md` §2 匹配漏洞类型（按"实际可达危害"归类，不按名称）。
3. **取建议级 + 核对定级要点**：拿基线等级，逐条核对升降级因素。
4. **套技术维度**（交互要求 / 攻击媒介 / 前置条件 / 防御能力）。
5. **套业务维度**（损失金额 / 影响条目 / 敏感字段数 / 资产重要性）——**数据量取已验证到的实际量级，不外推夸大**。
6. **查不收录情形**：命中 → 定「无影响/不收录」并写明原因（**仍写入报告**）。
7. **CVSS 交叉校验**：定出的等级应与 CVSS 区间自洽；明显矛盾时复核而非硬套。
8. **输出**：`severity` + `severity_reason`（引用具体条款）+ `cvss` + `rating_source`。

### 2.3 用户指定 SRC 时的覆盖规则

- **用户指定某 SRC 标准**（如 SRC-A / SRC-B / SRC-C / SRC-D / SRC-F）→ **以该 SRC 官方口径为准**，覆盖默认矩阵；`rating_source` 标该 SRC 名，报告开头注明"按 &lt;SRC&gt; 标准定级"。
- 用户未指定 → 用 `rating-matrix.md` 的默认矩阵，`rating_source` 标 `默认矩阵`。
- 本机参考标准文件在 `<USERPROFILE>\Desktop\网安\`（SRC-A / SRC-B / SRC-C / SRC-D）；桌面另有 `漏洞评级对照表.xlsx`（本矩阵来源）。

### 2.4 评级红线

- **不得为凑级而夸大影响**：数据量/权限/影响面一律取已验证事实。
- **不得因等级低而不写**：所有已验证 finding 全部写入报告，等级只是标注。
- **不得跳过矩阵凭印象定级**：`severity_reason` 必须能对应到矩阵里的具体条款。
- **未验证不给级**：宁可标 `needs-verification`，也不给一个没有 PoC 支撑的等级。

## 3. 收录性评估（仅标注，不影响是否列出、不影响定级）
> **所有已验证 finding 一律完整写入报告**，不因不收录而丢弃。
> 每条 finding 除 `severity` 外，另附 `acceptance_note`（收录性评估），写明**按各 SRC 标准可能被收 / 不被收的倾向与原因**（如：反射 XSS 多数 SRC 危害低；预发布域名需证明影响线上；需用户交互的客户端风险上限多为中危）。该字段**只作提示，不改变 finding 是否被列出**。

| 常见评估倾向（仅标注用，不用于过滤） | 说明 |
|---|---|
| 多数 SRC 收录 | 有真实影响、可复现的服务端/客户端漏洞 |
| 可能不收 | 反射 XSS、纯理论无复现、需用户特定交互的客户端风险、测试/预发布环境（未证影响线上） |
| 范围外 | 越界、超出授权资产、通用框架公开漏洞无归属证明 |
| 信息参考 | DoS 类、纯功能 bug —— 列出但不作为主交付 |

> 收录口径以**用户指定的 SRC 标准**为准；未指定时按常识标注倾向，并注明"以平台最终审核为准"。

## 3.1 基于根因去重
多 agent / 多轮扫描易把"同一漏洞"在不同端点/参数上报多次。报告前**先按根因去重**，避免虚高计数：
- **判为同一漏洞**：相同 `root_cause` + 相同 `endpoint`/`component` + 相同 `type` + 同一修复可解决。只保留一条，合并出现的参数/编号。
- **不算重复**：不同端点（/login vs /search）、不同参数（name vs comment）、不同根因（存储型 vs 反射型 XSS）、不同认证态 → 各自成条。
- 依赖型 CVE：相同 CVE + 相同包/生态才算重复。
- 不确定时**倾向不算重复**（宁多勿并）。
- 去重默认开启，仅作用于报告内计数，不改变复核结论。**去重后若原有等级不同，取并集后按最高影响等级定级**（同一根因的危害按最严重路径计）。

## 4. 覆盖率声明「负空间」
"零漏洞"只有在"知道测了什么"时才有意义。报告必须含 coverage 段，且**带溯源**：
- `tested`：已测且无问题（agent 自报 + 机器可观测，如技能携带/请求记录）
- `not_tested`：主动排除（超范围/需账号/不在授权内）
- `gaps`：想测没测到（受限/中断/未触达）
- `complete`：是否跑完（受预算/范围截断 → false，并明确标注"结果不代表全量覆盖"）
- 原则：**agent 自报的"测过且干净"与机器观测（跑了哪些技能/请求数/是否中断）分开记**；两者矛盾时以机器观测为准，缺口如实写。一个"带 sql_injection 技能却零 SQLi 发现"必须出现在 gaps 而非假装全覆盖。
- **`hypotheses`（假设探索轨迹，2026-10-04 新增）**：输入方 `sec-workflow` §1.2 维护的 `tmp/逻辑漏洞预判.md`，每条假设须在报告中留痕——
  - 格式 `H-XX | 假设 | 来源(A特征匹配/B业务语义) | 状态(已证实/已排除/需账号/无效/已暂弃) | 结论`。
  - **`来源 B`（业务语义推理）的假设单独成段列出**，这是报告价值最高的部分：它证明测的是「这个业务的真问题」而非「工具能扫的那几类」。每份报告至少应能看出对每个高价值资产做了什么业务层面的推测。
  - 已排除的假设**也要写**（尤其通道 B）：写「排除了 XX 猜想，因为 YY」比只列阳性更能说明覆盖深度，也是「未测 ≠ 无漏洞」的正面表达。
  - **`table_external`（表外假设尝试）**：`sec-workflow` §3.5 要求每个高价值资产≥1 条 playbook 之外的假设，报告须记录尝试了哪条、结论如何；若确无表外方向，写明「无表外方向，理由：…」而非静默省略。**这一项缺失即视为报告不完整**（对应 §5 报告门禁第 4 项）。

## 5. 报告结构（输出 Markdown，首行即执行摘要）
```markdown
# 漏洞报告：<目标名称>

> 定级标准：默认评级矩阵（综合 CVSS v3.1 / GB/T 30279-2020 / OWASP Top 10 2025 及各 SRC 案例）
> （用户指定 SRC 时改为"按 <SRC> 标准定级"）

## 零、执行摘要（给老板/审核一眼看完）
- 目标 / 扫描器 / 时间
- 发现总数：共 N 条（有效 N 条 / 信息参考 M 条）
- **等级分布：严重 X / 高危 X / 中危 X / 低危 X / 无影响 X**
- 结论一句：是否存在可复现的高影响漏洞 / 整体风险概述 / 是否完整覆盖
- 说明：所有 finding 按发现顺序完整列出，等级为标注（不改变是否列出）

## 一、漏洞清单（全部发现，按发现顺序，不按等级重排）
- [V-01][高危] 漏洞名 — https://... （CWE-89 / A05:2025）— 一句话影响
- [V-02][中危] 漏洞名 — ...
- [V-03][无影响] 漏洞名 — ...（信息参考类标 [参考]）

## 二、漏洞挖掘与复现详情（每条一段，顺序同清单）
### V-01 <漏洞名> 【高危】
- **漏洞等级**：高危  ｜  **CVSS v3.1**：8.1  ｜  **评级来源**：默认矩阵
- **定级依据**：<引用 §2 类型 + 定级要点 + §4 技术/业务维度，说明为何该级>
- 漏洞类型 / 影响资产 / CWE / OWASP / 根因
- **挖掘过程（如何发现）**：
  1. 入口与初始观察（在哪个页面/接口/组件发现异常信号）
  2. 假设与试探（构造了什么、观察到什么回显/差异）
  3. 逐步验证定位（如何确认是真实漏洞而非误报，含关键中间请求/响应）
  4. 影响面确认（波及哪些端点/参数/账号/数据）
- **复现步骤（逐步可重放）**：
  1. 前置条件（登录态/特定账号/网络位置）
  2. 操作路径（位置/参数/逐步动作/预期结果）
  3. 关键请求包/PoC（用 safe_fence 包裹防逃逸）
- 复现结果（关键回显 1-2 句）/ 影响评估 / 收录性评估（acceptance_note）/ 修复建议（含根因）

## 三、覆盖率声明（负空间）
- 已测且无问题：…
- 主动排除：…
- 覆盖缺口：…
- 完整性：complete=true/false（false 时明确"非全量结论"）

## 四、假设探索轨迹
> 来自 `tmp/逻辑漏洞预判.md`。通道 B（业务语义推理）部分单独成段——它证明测的是「这个业务的真问题」而非「工具能扫的那几类」。

| 编号 | 假设 | 来源 | 状态 | 结论 |
|---|---|---|---|---|
| H-01 | … | B（业务语义） | 已证实 | … |
| H-02 | … | B（业务语义） | 已排除 | 排除原因：… |
| H-03 | … | A（特征匹配） | 已排除 | … |

- 表外假设尝试（playbook 之外）：H-XX … / 或「无表外方向，理由：…」
- **已排除的假设也须列出**：写「排除了 XX 猜想，因为 YY」比只列阳性更能说明覆盖深度。
```

> **safe_fence**：PoC 含自身 ``` 时，用比内容最长反引号串多一个的围栏包裹，避免撑破 Markdown（借鉴 STRIX）。

### 5.1 软件 / 移动端报告结构（替换 §5 的 endpoint 锚定）
软件/移动端报告沿用 §5 骨架，区别：
- 「漏洞清单」每条用 **component**（非 endpoint）锚定 + **带等级**：`[V-01][高危] WebView JSBridge 任意代码执行 — com.x.WebViewActivity (CWE-79/A05:2025)`
- 「挖掘与复现详情」增加 `组件 / 导出态(exported+permission) / 触发方式(intent/deeplink/provider_uri) / 动态验证手段(verify_method)`：
  - 静态：源码 `文件:行号` 证据
  - 动态：Intent 模板 / frida 脚本要点 / `run-as` 拉到的私有文件 / 抓包片段（均用 safe_fence 包裹）
  - **挖掘过程**写明：反编译/导出分析/动态验证如何逐步定位暴露面
- 单点发现表列：`等级 | 类型 | 组件(comp_type) | 导出/权限 | 证据 | 收录倾向`（等级按 §2 矩阵对移动端/客户端类型定级）
- 单独「已知 CVE 关联」段（仅信息，不定级）：`CVE-2021-0341 : okhttp 3.10.0 : https://nvd.nist.gov/vuln/detail/CVE-2021-0341`
- 覆盖率段 `verify_method` 标注 静态/动态；动态未验证项单列并标「需真机+adb+frida+mitmproxy」

## 6. 与其他 skill 联动（单一真相源 = sec-workflow §3）
报告终点，路由以 `sec-workflow` §3 为准：编排→`sec-workflow`；检测+验证→`secbrowser-agent`（Web/服务端）或 `sec-workflow` 软件测试工作流（软件/移动端，由 `secdroid` 底座驱动）；工具类→`sec-toolbox`；指纹→`sec-fingerprint`；资产清单→`sec-recon`；专项漏洞类由 §3.2 加载对应 playbook 结论回传。**纪律**：未加载对应 playbook 且未真实验证的 finding 不收；本 skill 按 §2 矩阵定级（未验证者标 `needs-verification` 不给级），收录性另以 `acceptance_note` 标注。软件/移动端项以 `sec-workflow` 软件测试工作流（第二部分，secdroid 驱动）的 findings 为唯一来源，不重复调 SecDroid 底座。

> 业务逻辑类一律用 `business-logic-vulnerabilities`（canonical）；`business-logic-vuln` 同名重复，禁用。

## 7. 防幻觉强制规则（总则见 sec-workflow §6）
仅记录真实复现的 finding（未验证/纯理论不入有效清单）；复现须含真实请求包/回显，不编造状态码/响应/Cookie；不确定注明"待平台审核"；覆盖率缺口如实写，不把"未测"伪装"测过且干净"；挖掘过程/复现过程须基于真实操作，不臆造步骤。**评级同样防幻觉**：`severity_reason` 必须对应 `rating-matrix.md` 的具体条款；数据量/权限/影响面取已验证事实，不得为凑级夸大；未验证 finding 不给级。

## 8. 输出路径
桌面：
- Web/服务端：`<USERPROFILE>\Desktop\{域名}_漏洞测试报告_{YYYY-MM-DD}.md`
- 软件/移动端：`<USERPROFILE>\Desktop\{包名}_漏洞测试报告_{YYYY-MM-DD}.md`（如 `com.secdroid.testvuln_漏洞测试报告_2026-09-07.md`）
- 同目标多次测试追加同一 `.md`、编号递增；跨场景（同域名的 Web+App）用各自命名避免覆盖。

## 9. 与 sec-workflow 软件测试工作流（secdroid 驱动）的交接（软件/移动端专项入口）
- **输入来源**：`sec-workflow` 软件测试工作流（第二部分）阶段 2–4（由 `secdroid` 底座驱动，编排见 `sec-workflow` 第二部分）的 `findings` / `attack_paths` / `ai_summarize.next_steps` + `match_cve` 结果（按 `sec-workflow` 第二部分 §2.6 报告交接契约整理）。
- **不重复检测**：sec-report 只把输入落成 Markdown，不调 SecDroid 底座、不做漏洞预测；缺复现/真实 PoC 的 finding 退回 sec-workflow 软件测试工作流（secdroid 驱动）补全。
- **去重口径**：按 `root_cause` + `component`(安卓) 或 `endpoint`(Web) + `type` 去重；同组件多入口（多个 intent_filter/deeplink/provider_uri）合并一条、列全触发面。
- **收录性标注**：默认按 §3 标注倾向；用户指定 SRC 时注明以该标准为准。**定级**按 §2 矩阵；移动端/客户端类漏洞用 `rating-matrix.md` §2.3 的口径。
- **负空间**：`verify_method` 区分静态/动态；动态未验证项进 `gaps`，标"非全量结论"。
- **CVE 段**：`match_cve` 命中条目逐条写入「已知 CVE 关联」，附 NVD 链接与组件/版本（仅信息）。
- **输出命名**：软件/移动端用 `{包名}_漏洞测试报告_{YYYY-MM-DD}.md`（见 §8）。
