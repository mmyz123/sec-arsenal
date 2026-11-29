---
name: vulbox-report
description: 在漏洞盒子（vulbox.com）漏洞提交页自动填写漏洞报告表单，并遵循「AI 能动就全动、需要人操作就停下问、用户不会就截图读图教」的协作分工。当用户提到 漏洞盒子、vulbox、提交漏洞、填写/新建漏洞报告、把报告填进漏洞盒子、management/submit 提交页、撰写/润色漏洞报告、去 AI 化（让报告像真人白帽子写的）、以及需要在报告中插入 cmd/浏览器/BurpSuite/DevTools 证据截图时使用。覆盖字段：项目名称、厂商（远程搜索 AntSelect）、漏洞类型级联、地区级联、漏洞分类单选、漏洞等级单选、协议复选、漏洞标题、域名、复现步骤与修复建议富文本（含截图插图）。**正确的提交入口是 draftBox → 提交新漏洞 → 选对应厂商（非公益SRC 通用页）**，详见 references/process_and_rating.md §0.5；**报告正文写法与证据图规范见 references/report_body_rules.md**；**去 AI 化写作约束（通用，跨平台）见 references/writing_style_deai.md**。依赖 secbrowser-agent 提供浏览器基础能力（RPC/导航/填表/DOM/截图/上传），依赖 VulnShot 做终端/窗口截图与标注。**填写完成后必须自动点「预存」把报告存入草稿箱，但仍不提交。**
---

**执行契约（照 sec-workflow 执行）**：本 skill 在 `sec-workflow` 统一编排下加载（路由索引见其 §3.2）。不重复路由/合规/防幻觉规则——授权与合规红线以 `sec-workflow`「安全测试准则」章节为准，防幻觉以其 §4 为准。**其中的命令/脚本/参数块均须原样使用，禁止擅自改动选择器、字段与值**（确需调整须先对照 sec-workflow §3.3）。涉及落库 finding 时输出对齐 `sec-report` §1.1 schema。

# 漏洞盒子报告填写 Skill

把已确认的漏洞报告**自动填写**进漏洞盒子的提交表单，填完后**自动「预存」存入草稿箱**。**只填写保存、不提交**——提交动作必须由用户显式确认后另行执行。

## 速查（本页 = 路由层；细节按需 Read references/）

- **触发**：漏洞盒子提交页（`user.vulbox.com/management/submit/<任务ID>`）、填写/新建漏洞报告
- **依赖**：`secbrowser-agent`（RPC 地址、`Invoke-SecAgent` 封装、启动、`agent.setEconomy` 均见该 skill，本 skill 不重复）；`VulnShot`（底层截图+标注工具）
- **核心调用（原样使用）**
  - 三级级联：`browser.fill {"selector":"#register_bug_type","value":["Web漏洞","XSS","存储型XSS"]}`
  - 远程搜索厂商：`browser.select {"selector":"#register_bug_firm_name input","value":"漏洞盒子"}`
  - 单选：`browser.radio {"selector":"#register_bug_level input[value=\"3\"]","value":"3"}`
  - 复选：`browser.check {"selector":"#register_protocol","checked":true}`
  - 富文本样式：**一律 `execCommand`**（标题 `formatBlock` / 加粗 / 斜体 / 下划线 / 删除线 / 字号 `fontSize` / 字体 `fontName` / 颜色 `foreColor` / 背景色 `hiliteColor` / 链接 `createLink` / 对齐 `justify*` / 有序无序 `insert*List` / 引用 `blockquote` / 代码 `pre` / 分割线 `insertHorizontalRule`；表格走 `insertHTML`）——**禁止点工具栏菜单/按钮**（内部选区与外部不同步，会清空内容或把样式加到错的段落上）
  - 富文本补样式（站点 CSS 坑）：`li` 加内联 `list-style-type`（否则列表无序号/圆点）、`table` 加内联 `width:100%` + `td` 边框（否则只有 55px 宽且无边框）
  - 截图插图：点图片按钮 → `browser.uploadFile {"selector":"input[type=file][accept*=\"image\"]","filePath":"C:/a.png"}`
  - **存草稿（收尾必做）**：**`python scripts/vb.py save` → `python scripts/vb.py draftbox`**（内置「预存」文本精确匹配点击 + toast 轮询 + 草稿卡片复核；禁用 `p.submit-view > button.ant-btn` first-match 选择器——页面变体会把「提交漏洞」排前面，2026-09-26 事故）
  - **整份报告本地成稿后一键填充**：**`python scripts/vbreport.py init|lint|fill --case <案例目录>`**——本地 `report.md` 是唯一真相源（frontmatter 六字段 + `## 复现步骤`/`## 修复建议` 两栏 Markdown，图片必须 `![说明](images/x.png)` 独立成行并配同名 `.verify.json`）；`lint` 全过才 `fill`，`fill` 走完 7 步后**只「预存」、不提交**，任一步失败即停，修完整条重跑即可幂等更新同一条草稿
- **校验要点**：① 只认 `ok:true`，不信 `actual` 回显；② 级联回读 `.ant-cascader-picker-label`；③ AntSelect 回读 `.ant-select-selection-selected-value`；④ 富文本回读 `.w-e-text` 的 `innerHTML`；⑤ 插图回读 `img` 的 `naturalWidth>0`（>0 才算真落图）；⑥ 样式回读 `getComputedStyle` 佐证（删除线→`line-through`、引用→灰底 + 8px 左边框、列表→`list-style-type` 非 `none`）
- **中文参数**：PowerShell 调 RPC 时中文一律写 JSON `\uXXXX` 转义（raw 中文字面量会偶发编码抖动，实测翻车过 `actual` 退化成关键字本身）
- **入口务必正确**：走 §0.5 draftBox 流程选厂商，**不要**直接 navigate 到公益SRC 通用页
- **协作分工（全程遵守）**：CLI/脚本/截图/标注 = Agent 全自动；浏览器登录、BurpSuite/DevTools/GUI 工具操作 = 用户动手（Agent 停下说明 + 等「继续」）；用户不会 = Agent 截图读图教他做；**用户只操作界面，截图/标注/脱敏/上传全归 Agent**
- **漏洞等级不得凭感觉填**：来源优先级 = **用户当场给的规则 ＞ 目标厂商官方标准 ＞ 默认评级矩阵**（= `sec-report` 的 `references/rating-matrix.md`，本 skill 不复制、只引用）。正常流程直接采用 `sec-report` 已定的 `severity`。**定为「无影响/不收录」→ 一律不提交**；定为「严重」而 value=4 disabled 时**停下问**，不擅自改高危
- **证据图**：复现图必须**同时含输入与输出**；**必须直接输原生命令、禁止 .py/.ps1 脚本包装**；取证在默认目录（不暴露工作区路径）、不写 `title`、单窗单截；标注**只留红框=关键证据**、**输入行不打码**（仅他人 PII 打码）。**工具怎么调见 `VulnShot`（它只管底层能力，规则在本 skill）**；浏览器侧证据（DevTools 源代码 / Network 请求响应）由用户截图提供，Agent 不伪造 PowerShell「复现指引」图——步骤写进正文即可。
- **证据图 ≥3 张时**：整轮上传用 `scripts/bake_images.py`（勿手工逐张循环）；出图后**先 `verify.py --out` 读小 JSON 验收，再抽样看 1 张图** —— 不要逐张 Read 进上下文（详见 `references/multi_image_and_gating.md`）
- **交付前跑程序化门控（2026-09-20 新增）**：出图后、进报告前，按需跑 `verify.py --strict` / `verify.py --prove-immutable`（证明标注区外源像素未改）/ `integrity_gate.py <证据目录>`（完整性）/ `compliance_gate.py <证据目录>`（合规）/ `redact_assert.py --source .. --annotated ..`（脱敏不漏不滥）/ `report_validate.py <report.json> --evidence-dir <目录>`（报告-证据一致）。**门控不过 = 证据不可用，改完重跑**。命令与参数见 `VulnShot`；规则与选用说明见 `references/report_body_rules.md` §0.8.8 F
- **多图交付可选**：`compose.py`（拼成一张，`--layout vertical|horizontal|grid`）/ `batch_render.py`（多图单进程批量渲染）；**合成不替代"每步就近配图"**（详见 `references/report_body_rules.md` §0.8.8 G）
- **去 AI 化**：撰写/润色任何平台报告前必读并自动套用——第一人称叙事、长短句不规则、具体参数/版本/报错写实、危害不夸大、修复落地、诚实留余地；**两关测试：打印成纸能看懂 + 别人照做能复现**

## 0. 前置

1. 确认 SecBrowser-Agent 在运行并探活（照 `secbrowser-agent` 的启动与调用封装；非交互会话拉不起来时请用户在桌面手动启动）。
2. 开局先开经济开关：`agent.setEconomy {enabled:true, maxBodyLen:512, stripBase64:true}`（截图自动落盘、不回 base64）。
3. `browser.navigate` 到提交页，**轮询就绪**再动：`browser.eval {"script":"!!document.getElementById(\"register_bug_title\")"}` 为 `true` 再继续（页面未就绪时 `browser.select` 返回 `NO_ELEMENT` 且**无 `ok` 字段**）。
4. 报告正文（标题/复现步骤/影响/修复建议）来自 `sec-report` 产出的已确认结论，本 skill 只负责把它搬进表单，**不臆造内容**。

## 按需参考（Read 这些文件）

| 文件 | 何时读 | 内容 |
|---|---|---|
| `references/process_and_rating.md` | **进提交界面前 / 填等级前 / 全程** | §0.5 正确入口流程（draftBox → 选厂商，含暂停/登录中止点）、§0.6 协作分工与人机交界（三类任务、卡住即停模板、截图读图教学）、§0.7 定级规则（来源优先级、等级→表单值映射、无影响不提交硬规则、回报格式） |
| `references/report_body_rules.md` | **写简述/复现步骤/修复建议前；做证据图前** | §0.8 正文写法（字段结构映射、编号分步、落地修复建议、填写禁忌、各平台附加要求、合规前置）、§0.8.8 证据图取证与标注规范（A 含输入与输出、B 原生命令不脚本包装、C 目录与窗口纪律、D 标注规范、E 交付要求、**F 交付前程序化门控**、**G 多图交付路径**） |
| `references/vulnshot_workflow.md` | **做证据图前** | 用 VulnShot 产出报告证据的**应用层流程**：§1 端到端流程（doctor→probe→annotate→verify→门控）、§2 采集工具选用（cmd vs PowerShell）、§3 开窗/截窗流程、§4 PS 窗口调用顺序、§5 反模式（工具参数见 `VulnShot`） |
| `references/quick_terminal.md` | **终端截图类证据默认先读** | 终端证据极简路径：三步出证（bat→截图→pipeline）+ 标注速查表 + probe 行号用法 |
| `references/spawn_evidence_pipeline.md` | **做 adb/CLI 命令类证据图前** | -SpawnWindow→wt -M→标注→回填→预存全流程硬规则（2026-09-26 实战固化，可复用脚本路径在内；含环境 precheck 规则 8、报告 `<pre>` 与画面一致性核对规则 9、中性路径与成品固定目录规则 10、单张重试与 OCR 缓存失效说明） |
| **`scripts/vb.py`** | **操作 vulbox 草稿时默认用它，不要再手写 RPC 脚本** | 一条 CLI 固化填报全流程：`fields`（一键回读全部字段）/`field`（按 kind 填 text/cascader/select/radio/check）/`dump`/`write`/`bake`（多图占位烘焙，未知 src 过滤+张数校验+去重）/`save`（文本精确匹配预存+toast 轮询）/`reload-check`（服务端重载权威校验）/`draftbox`（草稿箱 API 复核卡片）/`annotate`（OCR→窄框标注→门控）/`replace-img`（按 `--index N` 或 `--oldsrc 子串` 一键换单张图，复用 bake 上传+去重，默认预存不提交；`--no-save` 跳过预存、`--reload --url` 换完服务端重载校验）/`status`。本地标签页视图可能脏，**核数以 reload-check/draftbox 为准**。首传插图=compose HTML 带 `<p>PH_N</p>` 占位→write→bake（§6.3.1 推荐路径） |
| **`scripts/vbreport.py`** | **要把整份本地报告（report.md + 证据图）一次性填进草稿时** | 「本地编辑 → 脚本填充」CLI：`init`（生成 report.md 骨架 + images/）/ `lint`（10 项门控：frontmatter 六字段、§0.8【类型】标题、level、bug_type 结构**与页面真实级联选项树比对**、两栏正文、图片仅限 images/ 相对路径、`.verify.json` 全 ok=true；只读不写浏览器，`--require-page` 把 SKIP 视为 FAIL）/ `fill`（7 步：lint→进页+复检→逐字段回读→write→`bake --map manifest.json`→save+draftbox+reload-check→回执，**终点=预存、永不提交**，失败即停、整条重跑幂等更新同一草稿 id）/ `replace-img`（委托 `vb.replace_img`，与 `vb.py replace-img` 行为完全一致；`--case` 对单张换图非必需）。内部复用 `vb.py`（`import vb`，不内联 RPC/编辑器逻辑） |
| `references/annotation_templates.md` | **写 annotations JSON 时** | 各漏洞类型（SQLi/XSS/IDOR/InfoLeak/Upload）标注 JSON 模板 + 终端/浏览器通用范式 |
| `references/writing_style_deai.md` | **撰写/润色任何平台报告前（自动套用）** | §0.9 去 AI 化全文：总红线、行文风格、分章节约束、禁用词清单、人类细节、AI 味 12 表现、改写速用卡、提交前自检（通用，不含平台专属规则） |
| `references/form_mechanics.md` | **实际动手填表时** | §1/§1.1 字段全图（公益SRC 通用页 vs ISRC 专属任务页差异）、§2 文本、§3 级联、§4 AntSelect、§5 单选复选、§6 富文本机制（定位/execCommand/13 类样式/src 回填法）、§7 端到端 SOP + §7.1 存草稿 + §7.2 改草稿 |
| `references/pitfalls_and_security.md` | **排查异常时 / 每次任务开始** | §8 陷阱清单（40+ 条实测踩坑）、§9 安全约束 |
| `references/multi_image_and_gating.md` | **证据图 ≥3 张时必读** | 多图批处理（`scripts/bake_images.py`，一次进程跑完整轮）、**完整门控链**（`verify --strict/--prove-immutable` → `integrity_gate` → `compliance_gate` → `redact_assert` → `report_validate`）、**多图合并**（`compose` / `batch_render`）、`--out` 落盘避乱码、OCR JSON 只取所需 bbox、标注一次做对三条硬规矩、Android 环境前置检查 |

> **改动纪律**：references 里的选择器、`execCommand` 参数、RPC 调用均**实测跑通过的原样内容**，除现场探测确认页面已变更外不得擅改；改后须在对应行附近标日期与结论。

## 与其他 skill 的边界

| 事项 | 归属 |
|---|---|
| 浏览器 RPC / 导航 / 填表 / DOM / 截图 / 上传的**基础能力**与调用封装 | `secbrowser-agent` |
| **终端/窗口截图 + 标注（probe/annotate/verify/capture/control_ps）** | `VulnShot`（纯底层，无规则） |
| **程序化门控工具**（`verify --strict/--prove-immutable`、`integrity_gate`、`compliance_gate`、`redact`/`redact_assert`、`report_validate`、`compose`、`batch_render`）——**能力** | `VulnShot` |
| **证据图该怎么截、怎么标、什么不能做**（规则层，含门控的**选用与通过标准**） | **本 skill §0.8.8**（F 门控 / G 多图） |
| **端到端取证流程 / 工具选用（cmd vs PowerShell）/ 开窗截窗流程** | **本 skill `references/vulnshot_workflow.md`** |
| 各漏洞类型标注 JSON 模板 / 终端证据极简路径 | 本 skill `references/annotation_templates.md` / `quick_terminal.md` |
| 漏洞**评级矩阵**（单一真相源） | `sec-report` 的 `references/rating-matrix.md` |
| 漏洞**报告写作风格**（去 AI 化，通用） | 本 skill `references/writing_style_deai.md` |
| CNVD/CNNVD 通用漏洞报送表单 | `cnnvd-cve-report-generator` |
| 统一编排 / 路由 / 合规红线 / 防幻觉 | `sec-workflow` |
