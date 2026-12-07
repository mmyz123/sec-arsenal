# 门禁判据注册表（E / S / CR 三段逐项语义）

> **为什么单独一份**：这三段的判据文字此前在 `SKILL.md` §5.0、`references/ledger_notes.md`、
> `references/ledger_schema.json` 三处各维护一份——同一判据手工维护两遍以上必然漂移（本项目
> 已在「测试计数」「检查项编号」「工件数据」上各踩一次，C12/C13/C14/C15 就是为此存在的）。
> 现分工固定：**`SKILL.md` 只留跑法与红线**（执行时必读）；**本文件是逐项语义的给人版全表**；
> **`ledger_schema.json` 是契约版**（字段/枚举/编号，机检 C14 守卫）；**`ledger_notes.md` 是
> S/CR 段的编号权威表**（C14 守卫）。真相源永远是代码（`verify_ledger.py` / `ledgerlib.py` /
> `cross_round.py` 实际报出的编号）。

## 1 E 段（Markdown 兼容路径 · `scripts/verify_ledger.py`）

> **状态：已退役（判定仍保留）**。目录存在 `ledger.json` 时 E 段判定由 S 段等价覆盖（`verify_parity.py` 逐项证明 E ⊆ S），`verify_ledger` 默认把这些条目收起、避免同一缺陷报两遍；`--legacy-e` 展回全量。**无 `ledger.json` 的旧台账仍走本段**——退役的是「双段同报」，不是「这条防线」。下列判据语义不变，仍是 Markdown 路径的唯一把关者。

校验 E0–E26 + E3b 共 28 项：E0 标题层级/段识别 · 三文件齐备 · 资产清单↔coverage 段一对一（E2：缺段=段级检查被静默跳过；coverage 段 host ∉ 清单行 → WARN；对一对一只核「资产」行）· **行类型（E2）：可选「行类型」列标 资产/集群/维度，缺省=资产——集群行标 [x] 判 FAIL（批量结论不得计入单台覆盖：无矩阵格/证据指纹/专属假设），维度行可 [x] 但不计入资产计数，无该列 WARN 提示**· 写端点「他人」列必测 · **SAFE/VIOLATED 必须带完整可重放证据指纹**（须含 `sha256/reqhash:<≥6hex>` 或 curl 块，与 evidence_recheck D0 口径统一，裸 `req#N` 判 FAIL） · 未测四态不得写成 SAFE · 未测原因段与矩阵一致（**E6 格↔因粒度对齐：含未测格的对象行须在原因段有对应条目；E3b 第三态/无写面声明行「行名即原因」自带指纹，豁免不重复索要**）· **CP5 表外条目质量门禁（推理链因果连接词 WARN + 表外真伪启发：只含通用漏洞类名、无资产特有业务对象的条目 WARN「疑似路线图已覆盖项误标表外」；来源 `表外` 才触发，`业务直觉` 属通道 B 不参与）** · `not_tested` reason 非空 · **E9 高价值资产通道 B<3 硬 FAIL，且 B 按假设 URL 归属逐资产统计（过程强控）；B 语义启发：A 式特征匹配（参数像/自增/可猜测）缺业务因果 → WARN「特征匹配仅算通道 A，不充数」** · **E11 资产序列/状态机段非空（CP4：token 重用/先删后读只长在序列里）；执行启发：段非空但单行且无 req#/curl → WARN「只画未测」** · **E12 [x] 资产须有「能力升级轮回访」行（防勘探能力升级后枚举静默过时）** · **E13 台账 req#N ↔ evidence 导出交叉核验（.txt/.json 均纳入；孤儿指纹=编造/串轮/张冠李戴；且**导出 hash 一致性**——台账 hash 既不命中导出 `reqHash` 也不命中 `respSha256` → FAIL，治「只跑 verify_ledger 时手编 hash 裸奔」；**无导出时按资产状态分级**——清单含 `[x]` 资产 → FAIL（完成态声明的指纹必须可对账，治上游 `evidence.export` path 不落盘暴露的「零对账证据标测透」盲区；须从响应体 items 自行落盘），非 `[x]` → WARN、零 req# 引用不凭空索要）** · **E14 资产靶子行为基线五要素落盘（WAF 形态/限流阈值/错误页/登录门控/两路基线，§4.1 过程强控机检化；关键词口径，限流阈值仍须人工确认为实测值）** · **E15 未测占比上限（类维度 `not_tested`+`blocked` > 适用类全集 1/3、高价值 > 1/4，或矩阵维度未测格 > **可判定格** 1/2 → `[x]` 资产 FAIL、非 `[x]` WARN；**矩阵维度把「角色不适用」空白剔出分母**（固定五角色列里该行无独立可测面的留空，非「未测」）；**类维度与矩阵维度同口径豁免**——未测条目**全部带实质归因**（矩阵维度：blocked/not_tested/out_of_scope/限流暂弃/写面三态声明；类维度：reason 须有实质，即 ≥8 字自解释 / 括号理由 / 证据指纹，**`reason:需凭证` 这类空壳归因不豁免**）+ 至少一条已测（零已测类不豁免——未开工≠结构性不可达）→ **免比例判定**：占比超限系目标结构性不可达的属性而非自查懈怠；**该豁免仅限非 `[x]` 资产**：`[x]` 是「测透」完成态声明，结构性未测过半仍不得标 `[x]`（覆盖幻觉防线，最高只能标 `[~]` 未深入）；裸「未测」或零已判定格不豁免；少记账防线：条目 <3 WARN、零条目 `[x]` FAIL、`universe<4` 免比例判定但显式提示）** · **E16 授权越界（host 不在清单「授权范围」行内：`[x]` FAIL、`[ ]` WARN；子域匹配严格 exact/点号真子域，防 `notcorp.example.com`/`corp.example.com.evil.com` 越界）** · **E17 CP6 系统性横向类段（缺段或行数 <4）** · **E18 CP7 第二身份证据（「他人」列 VIOLATED 无 abTest → FAIL）** · **E19 写端点指纹复用（同指纹多格引用方法互斥 FAIL；写端点格未声明方法 / 同指纹 ≥4 格引用 WARN）** · **E20 findings.md 结论闭环（指纹严格形态 + findings 引用 `req#` ⊆ coverage 引用 `req#` + VIOLATED 格↔finding 闭环；VIOLATED 只数矩阵格，防骨架说明行假 FAIL）** · **E21 类台账 playbook 名 ∈ 真实 playbook 集（不在集内 WARN；三段取第二段、两段取首段，纯 ASCII 标识符才核）** · **E22 清单「级别」列 ↔ coverage 段头 `[tier]` 一致（不一致 WARN）** · **E23 工具产出的候选须回浏览器复验（§3.1 双轨分工的机器防线：工具阳性=候选，终判权在浏览器）——判据为行级形态：①「工具产出候选」= 同一行出现 CLI 工具名（词边界）且有未被否定的阳性标记（命中/疑似/发现/检出/可注入…；「未跑 sqlmap」「sqlmap 未发现注入点」不算）②「已复验」= 资产段内存在浏览器取证 `req#N`（工具自身产出不含 req#；段级而非行级——工具说明常在备注行、`req#` 在矩阵格）。`sqlmap --curl` 的 curl 块**能过 E4 严格指纹门禁**，故须另设本项拦截「工具阳性直接落库」；`[x]` FAIL / 非 `[x]` WARN** · **E24 CP5「已证实/部分证实」须带可追溯落点（结论可被第三方复核）——四条通路：①状态文内 `F-NNN` 引用且该 finding 真实存在；②「假设」列挂的假设 id 已被某 finding 的「关联假设」列引用（CP5 与假设是同一形态的两个载体，假设列是连接位）；③状态文内 `req#N` 可重放号（证据级落点，不必是 finding）；④严格指纹（`req#N` 与 `sha256/reqhash` 同现）或 curl 块。**只判可追溯性，不判「是不是漏洞」**——CP5 的「已证实」含加固/低危/观测事实（nginx 版本泄露、token 存 localStorage…），这类本就不该被要求产生 finding，绑死 finding 会对真实台账产生结构性 FAIL；与 harvest_cp5 的「已落 finding」门槛**分层**（本项=可复核性，harvest=路线图升级资格）。`[x]` FAIL / 非 `[x]` WARN** · **E25 类台账「已测」须带可复核证据锚点**：`tested` 是「该类已测」的记账声明，且**直接计入未测占比的分母**（`universe = tested + not_tested`）——声明无从复核则分母被撑大、未测占比被压低，E15 算得再准也是算一份自述数字（记账层的「测过=安全」幻觉）。判据与 S27 对假设「已排除」**同一原语**（`req#N` / 严格指纹 `req#N`+`sha256|reqhash` 同现 / curl 块）；只写「已排除（理由）」算不出是哪次请求得出的结论。`not_tested` 不在此判（归因由 E8 的 reason 管）。每资产聚合一条。`[x]` FAIL / 非 `[x]` WARN** · **完成度门禁按资产状态分级**（E7/E11/E14/E15/E16/E17/E25：`[x]` FAIL、`[~]/[!]/[R]/[T]` WARN、`[ ]` 静默——治「认证后不可达资产结构性恒为 `[~]`，门禁零触发」） · **E26 族扫冒充逐台深测**：从探针/证据导出（sec_todo 一层 `*.json` + `probe/` 子目录，`ledgerlib.probe_url_pairs` 唯一读取实现，通用证据导出与 probe/*.json 探针导出两形态都认）反算「≥5 台 host 路径集合完全相同且 ≤12 条路径」的族扫簇（`ledgerlib.family_clusters`，阈值 `FAMILY_MIN_HOSTS=5`/`FAMILY_MAX_PATHS=12`，与 S38/覆盖分层反算 `coverage_layers.py` 三处共用同一原语）；簇内 host 出现在**单台 `[x]` 资产行** → FAIL——族扫结论对整族有效（同构族的批量反证合法），但它**不是逐台深测**（无单台矩阵格/本机指纹/专属假设），应在清单以「集群」行聚合（行类型=集群，最高 `[~]`）或各给本机专属矩阵与可重放指纹；有簇但无单台 [x] 落簇内 → PASS；无探针导出 → 判据不可达，显式 WARN「未判 ≠ 通过」（不凭空判 FAIL，[x] 证据落盘由 E13 单管）。**不依赖 coverage.md，故不进 COVERAGE_REQUIRED_CHECKS** · `[x]` 门禁凭证齐全。退出码 1 = 有 FAIL，须回补后才能标 `[x]`。

## 2 S 段（结构化路径 · `scripts/ledgerlib.py` 的 `validate`）

**S 段（结构化台账 · 台账反转 ②）**：当 `<sec_todo>/ledger.json` 存在时，额外跑 `ledgerlib` 的 **S1–S40 不变量**（结构/状态枚举/已判定格指纹/写端点三态/未测承接/类台账 playbook/授权范围/覆盖率上限/靶子行为基线/系统性横向类/序列/CP5 表外条目质量/预判凭证·通道 B/能力升级轮回访/证据交叉核验/第二身份证据/写端点格方法/findings 结论闭环/假设命中率闭环/**共享面簇**/**种子包「该有而没写」**/**假设质量（URL 域·近重复·理由下限）**/**工具候选复验**/**CP5 结论落点**/**假设结论⇄测试动作对等**/**类台账「已测」须可复核**/**finding 分类坐标（CWE + CVSS 向量，裸分数判 FAIL；语义层：类型↔CWE 不属同一漏洞族、向量算分与严重度档位跨两档 → WARN）**/**复测五态（未复测/未修复/部分修复/已修复/已复现，不可混 + 声称复测须带锚点 + 无该列却在状态列写复测结论即 WARN）**/**ASVS 章节覆盖（按章计数 + 零覆盖须以 not_tested 交代，不判全集差集）**/**WSTG 类目覆盖（同一机制的另一根标准轴，12 类目；类台账全无 playbook 名即「覆盖率不可算」WARN）****S38 族扫冒充逐台深测**（与 E26 同判据，原语 `ledgerlib.family_clusters`）：簇内 host 以单台 [x] 标完成且未挂任何结构化簇（成员未继承）→ FAIL；与 S20 互补——S20 管「同簇须声明+成员继承」，S38 管「批量探针不得冒充逐台深测」）与 **S0 渲染漂移守卫**（**四份派生制品**——coverage.md / 资产待办清单.md / 逻辑漏洞预判.md / findings.md——都必须等于 `render(ledger.json)`，手改即与真相源脱节）。无 `ledger.json` 的目录仍走上述 Markdown 兼容路径（**迁移期不留门禁真空**）；迁移用 `python scripts/ledgerlib.py import <dir>`。

> S 段逐条语义的**编号权威表**在 `references/ledger_notes.md`（表内一行一项，C14 核对它
> 与代码报出的编号集合一致）。本节的清单是「有哪些类」的速览，语义细节以 notes 表为准。

## 3 跨轮段（CR · `scripts/cross_round.py`）

**跨轮段（CR0–CR6）**：同一资产在先后两轮台账里的结论互斥 / 未测项静默消失——单账门禁（E/S）只看本轮，于是两轮**都带合法指纹、都能过 E4/S3 的相反结论**没有任何一处能发现（旧轮 `SAFE(无枚举 oracle) req#41`、新轮 `VIOLATED`，报告引用哪边全凭记忆）。**CR1–CR6 默认不跑**（每轮随时跑的检查不该扫历史目录），须 `verify_ledger.py <dir> --auto-prev`（自动扫 `sec_todo` 根下更早台账）或 `--prev-dir D`（跨批次复测时显式指定，可多次）开启；也可单独跑 `python scripts/cross_round.py <dir>`。**CR0 是「未开启」的主动出口**：默认路径虽不跑 CR1–CR6，但必须声明这件事——否则「多轮目标忘加参数」与「首测无历史」输出等价（零 CR 行 + FAIL 0，读起来像「跨轮跑过且没问题」）。四个分支穷尽：无 `ledger.json` → 不适用 · 无更早同级台账 → 首测 · 有更早但与本轮无共同 host → 无从对照 · 有共同 host → WARN「CR1–CR6 未判（不是无问题）」并点名台账。豁免方式是真跑跨轮段，不是关提示。**对齐键只有两个**：URL 路径（矩阵 `obj` / 假设 `URL` 里抽，须具体——通配 `*{}%` 与过短 `/api` 不作键）与 playbook 名（类台账；只有中文类名时跳过，改名不可判）。四类信号：**CR1 对象级互斥**（同路径旧 SAFE 新 VIOLATED）· **CR2 类级互斥**（同 playbook 旧「已排除」新「已证实」）· **CR3 上轮未测项静默消失**（本轮既非 tested 也无 not_tested——未测被遗忘而非测掉）· **CR4 假「无历史基线」声明**（存在更早同 host 台账却自称首测，复测待办从零重建、可继承的历史结论整批丢弃）。互斥类的**豁免**：本轮存在**单个文本单元**（一条矩阵行含证据 / 一条 revisit / 一条类台账条目 / 一条假设）同时含指向旧轮的词（上轮/前轮/原判/复判/修正/翻转/推翻…）与该路径 → 视为已交代改判依据；单元粒度而非全资产文本（放宽到全资产会让「别处写了『上轮』」豁免掉所有冲突，实测口径宽一分即静默归零）。分级：CR1/CR2 `[x]` FAIL / 其余已入账 WARN；CR3/CR4 恒 WARN（不阻塞交付，提示承接缺失）。**CR5 finding 跨轮重复/回归**：对齐键 = `host` + URL 路径 + **稳定类标**（有 CWE 用 CWE 编号集合，否则「类型」列严格归一全等；不做关键词族归类——两个措辞不同的类是不是同一个洞要人判，机器猜一次就误报一次；无路径信号的 finding 不作键，宁可漏判）。上轮记为 `已修复/部分修复`、本轮又出现却未记 `已复现` → **FAIL**（回归未被记账，旧洞会活过审计）；其余重复 → WARN 并给重复率（重复键 / 本轮 finding 总数）——重复率是管理指标（同一 finding 连续两轮出现 = 修复流程未闭环），不该阻断交付。**上轮没有复测态**（无 `复测` 列/该列为空）时 `prev_states & {已修复,部分修复}` 恒为空集——判据**不可达**而非「判过没问题」，故单独 WARN 说「回归判据不可用」。**CR6 未测项补齐率**：单元是**矩阵格**（不是行，一格测过就把整行记「已补齐」会让补齐率虚高）+ 类台账未测 playbook；只出读数（PASS 带补齐率/仍未测/不再出现），唯一 WARN 是「上轮未测项本轮不再出现」——0% 补齐不告警（需凭证的格在无登录授权下永远补不上，做成 WARN 就是修不掉的结构性噪声）。

> CR 段同样以 `references/ledger_notes.md` 的 CR 表为编号权威。**默认不跑**：每轮随时跑的
> 检查不该扫历史目录；复测轮必须显式开。

## 4 脚本与测试套件能力索引

> `SKILL.md` 的引用表只留「一句话能力 + 何时读」；每个脚本/文件的完整能力边界、准入条件与不可删的约束集中在这一节。改脚本前按文件名查这里。

### `references/route-triggers.md`

**E 列 44 个可测实体的「目标特征 → 调哪个 playbook」触发条件表**（含三表使用顺序）

### `references/logic_vuln.md`

网页侧：§0 业务形态路线图（26 种形态）+ **§0.5 技术类联想起点** + 31 类明细

### `references/mobile_logic_vuln.md`

安卓侧：§0 攻击面形态路线图（26 种形态）+ M 类明细（M-01~22）

### `references/android_playbook.md`

安卓调用手册：secdroid 函数签名 / 调用代码 / 环境踩坑 / 故障兜底

### `references/skill-registry.md`

全量 skill 分层映射 + 去重结论 + 协同交接矩阵

### `references/ledger_schema.json`

**台账字段契约**（矩阵格/五态/CP5质量判据/无写面声明/类台账/报告映射的机器可读定义）

### `references/gate_registry.md`

**门禁判据注册表**（E 段 E0–E26+E3b 逐项语义；S1–S40 / CR0–CR6 段级总览——S/CR 的逐项契约在 `references/ledger_schema.json` 的 `s_checks` / `cr_checks`；含分级口径与豁免出口）；`SKILL.md` §5.0 只留跑法与红线，判据正文以此为准

### `references/ledger_notes.md`

台账落盘细则与历史踩坑（§5.0 详细版，从 SKILL.md 下沉以降 token）

### `references/acceptance_checklist.md`

**交付前对抗验收清单**（真实靶子失真排查：证据漂移/WAF丢包/限流退避/认证态/headless/#17根因）

### `references/field_findings.md`

**实战反馈闭环**（每次实战新踩的坑/新漏洞形态/新业务模式沉淀，定期合并进 §2 联想表与对应 playbook）

### `references/asvs_map.json + references/wstg_map.json`

**外部标准映射**：playbook → ASVS 章（V1–V14）/ WSTG 类目（INFO–APIT）。S31/S32 据此算「按标准还差哪些」；WSTG 侧的 `blackbox_na` 为空（黑盒即其设计场景，零覆盖即真缺口）

### `references/asset_onboarding.md`

**新资产类型一键注册模板**（新增资产类型时，统一生成 E 列行 + route-triggers 段 + skill-registry 映射 + ledger_schema 字段，避免四处手改触发 C6）

### `scripts/verify_ledger.py`

台账校验器（E0–E26 + E3b，共 28 项），防假证据/状态逃逸/漏测写端点/CP5 凑数/预判零校验/未测占比超限/授权越界/CP6-CP7 空转/写端点指纹复用/结论文件逃逸/playbook 名漂移/级别不一致/CP5 结论无落点/类台账「已测」无锚点；结构化台账在场时 **E 段判定自动收起**（已由 S 段等价覆盖，`verify_parity` 证 E ⊆ S；`--legacy-e` 展回全量，无 `ledger.json` 的旧台账仍走 E 段）；支持 `--quick` 快速模式（结构存在性 + E3b/E4/E5/E9/E10/E13，含假证据拦截；结论不得作交付门禁）

### `scripts/evidence_recheck.py`

**证据漂移复核**（D0 形态/D1 孤儿指纹/D2 hash 漂移/D3 张冠李戴/**D4 导出自洽 + 跨导出撞号**/**D5 空转与重复写**），与 secbrowser 导出交叉比对；支持 `--evidence <文件\|目录>`

### `scripts/verify_report.py`

**报告↔台账闭环校验**（R0–R6：对象级 finding 三方核对/覆盖率摘要数字/五态分档/findings 快照量级+对象级/报告指纹命中导出）

### `scripts/init_ledger.py`

台账骨架生成器（资产清单+coverage+预判+findings 四文件，内嵌门禁占位与格式示例；`--mobile` 安卓流生成移动端预判+组件粒度 coverage）

### `scripts/carry_forward.py`

增量复测继承器（三文件+移动端预判继承+证据导出继承+`复测待办.md` 生成+`--diff` 假复测轮告警）

### `scripts/cross_round.py`

**跨轮结论一致性**（CR0–CR6）：同 host 在先后两轮台账里结论互斥（对象级 SAFE⇄VIOLATED / 类级 已排除⇄已证实）/ 上轮未测项静默消失 / 假「无历史基线」声明 / **finding 跨轮重复·回归**（对齐键 = host + URL 路径 + 稳定类标；上轮记「已修复」本轮又出现却未记「已复现」→ FAIL，其余重复给重复率 WARN；上轮**无复测态**时明说「回归判据不可用」，不静默降级成普通重复）/ **未测项补齐率**（按矩阵格计：补齐率/仍未测/不再出现三个数；唯一 WARN 是「上轮未测项本轮不再出现」——未测不能靠不提消失）。对齐键只有 URL 路径与 playbook 名（实测校准：obj 全文归一、类名归一、假设 URL 列三种更直觉的对齐方式都被真实台账否决）。默认不跑，须 `--auto-prev` 或 `--prev-dir` 开启

### `scripts/export_sarif.py`

**SARIF 2.1.0 导出**（`ledger.json` → `findings.sarif`）：最小集 = `rules` + `results[].ruleId/level/message/locations/partialFingerprints/properties`。真价值是**稳定去重键**（`secWorkflowFinding/v1` = host+路径+类型，跨轮不变）与**按规则**的门禁（不是按自由文本），外加一条硬约束让 CWE/CVSS 必须结构化（S29）。`level` 只把「严重/高」给 `error`（把「中」升 error 会让 CI 恒红＝没有门禁）。**`--baseline <上轮 sarif>` 给每条结果打 `baselineState`（new/unchanged/updated）并统计 `fixed`**——没有基线，接 CI 第一天全量 findings 一起红，团队第一反应就是关掉扫描（门禁等于不存在）；`--fail-on-new` 只在出现基线外的新问题时退出 1。基线**不可读时不兜底**（直接失败：兜「全 unchanged」= 门禁静默失效，兜「全 new」= 第一天全红）。`rules[].properties.tags` 含 `security`（GitHub code scanning 靠它归类安全告警）。`--check` 只校验不重生成

### `scripts/gate_drill.py`

**门禁故障注入演练**（D1–D11）：往真实台账**副本**里注入已知缺陷（删类台账锚点/抹 CP5 落点/删 VIOLATED 指纹/手改派生制品/孤儿 req#/悬空 finding 假设/CWE 形态/CVSS 裸分数/复测态越界…），核对对应检查**真能报出来**。判据是「信号内容变化」（多数判据按 WARN 分级、多条按资产聚合一条，只比 FAIL 条数会漏判）。`SKIP` = 该台账无「原本合格」的样本可破坏（对本来就不合格的条目注入证明不了任何事）

### `scripts/gen_report.py`

报告草稿聚合器（范围/覆盖率摘要/未覆盖面/假设清单+质量度量/五态分档/**结构化 finding（读 `ledger.json`，含 CWE/CVSS 向量/复测）**+未成文矩阵候选；`--sec-report` 产出对接输入；网页+移动端预判双文件聚合）。**§5 优先读 `ledger.json` 的 findings**——CWE/CVSS/复测只存在于字段里，只解析 Markdown 会让「台账 11 条带 CWE、报告 0 条」静默发生；无 `ledger.json` 时回退 Markdown 路径

### `scripts/test_verify_ledger.py`

**校验器常驻注入测试**（105 项双向用例：违规必报 + 合法必放行，另含 `--quick` 快速模式 6 项 + E17 类型分派/E19 指纹复用/E13 hash 一致/E20 findings/E21 playbook/E22 级别一致补充用例 + N68/N69/N90/N91 声明行豁免与词表守卫用例；**用例走进程内调用**（`verify_ledger.run_checks` + `render_report`，与命令行共用同一渲染实现，单次全跑 6s 量级；开头有「进程内 vs 子进程判决逐字节一致」哨兵，**不要删**——它是「快不是少判换来的」唯一证据））

### `scripts/test_evidence_recheck.py`

**证据漂移复核注入测试**（18 项：D0 裸 req#/D2 hash 漂移与双基准/D4 导出自洽/跨导出撞号/curl 形态/**D5 重复写分级 + 变体空转 + 404 护栏 + 可用性**）

### `scripts/test_carry_forward.py`

**继承器注入测试**（17 项：继承标注/证据继承/复测去重/假复测告警/窄表继承/**部分证实子面继承（S35 出口）**）

### `scripts/test_cross_round.py`

**跨轮一致性注入测试**（30 项：对象级/类级互斥·分级·通配与过短路径守卫·同轮自相矛盾豁免·**翻转说明的单元粒度**（同单元豁免、跨单元仍报）·未测消失·假首测·无共同 host 静默·obj 改名靠路径对齐 + CR5 finding 重复率/回归未记账 FAIL/类标不同不配对/无路径不作键/上轮无复测态明说不可用 + CR6 未测项消失 WARN·补齐率读数·通配对象不作单元）

### `scripts/test_export_sarif.py`

**SARIF 导出注入测试**（26 项：ruleId↔rules↔ruleIndex 三方一致·level 映射边界（中→warning 不升 error）·**指纹跨轮稳定且含类型**·CWE/CVSS 只认结构化与向量·复测态值域·`validate` 正反例·空 findings 仍合法·**baselineState 三态与 fixed 计数**·基线不可读不兜底（CLI 退 1）·`tags` 含 security）

### `scripts/test_gen_report.py`

**报告聚合器注入测试**（27 项：通道度量/类台账统计/未测原因分档（需凭证·不可达·红线·结构性N/A·空白互不混桶）/端到端/表头驱动列位/五态括号变体/**读 ledger.json 出 §5.1 且矩阵候选按 req# 去重**/无 ledger.json 回退 Markdown）

### `scripts/test_verify_report.py`

**报告闭环校验注入测试**（19 项：对象级三方核对/快照占位行/否定语境/模板形态/覆盖率摘要行）

### `scripts/test_init_ledger.py`

**脚手架自愈测试**（11 项：网页/移动端骨架生成即 0 FAIL、幂等不覆盖、快照骨架、授权范围行+优先级列、移动端 [x] 后 E14/E17 安卓流分派）

### `scripts/test_anchor_hint.py`

**锚点提示器回归测试**（20 项：锚点抽取形态（`req#N`/严格指纹，裸响应码与裸哈希不算）·只列 `tested` 且无锚点的条目·CP5 表外条目「已证实」无可追溯落点同等列入（S26/E24 同源）·`not_tested` 不列·假设「类」等值匹配给候选·**共享 token（`logic_vuln`）不作类标识**（否则一个 `req#` 会被灌给三条类）·无候选时 loose 线索标注「未按类匹配」·**只读（跑完 ledger.json 逐字节不变）**·无台账退 2）

### `scripts/test_verify_consistency.py`

**C 段判据回归测试**（主用例 24 项：C1–C24 各一个**隔离注入**用例——复制本 skill 到临时目录，用 `SEC_WF_ROOT`/`SEC_WF_SKILLS_ROOT`/`SEC_WF_API_MD`/`SEC_WF_EXPERTS_ROOT` 把 ROOT 指向副本、外部依赖指向伪造目录，注入最小故障后跑副本里的校验器，断言**目标判据段**出现 FAIL/WARN（**每条用例只跑自己的目标判据** `--only C<N>`）。**为什么必须单建**：C16 只扫 `ledger_schema.json` 的 E/S/CR 三表，C 段自己在注册表之外 → C16 管不到 C 段，C 段判据此前全靠「跑一遍看到 PASS」，而 PASS 同时兼容「判据正常·数据干净」与「判据写坏·前提永不成立」。另有元判据：基线 FAIL 0（保证「注入后新增报出」可归因）·**单跑==全跑等价哨兵**（`--only` 省时，但「快」不能是「少判」换来的——用一条**跨界**注入证明过滤不改变目标段结论，且该注入必须真能惊动别的判据，否则等价平凡成立）·**扫描表生效且可显式失效**·C 段判据全覆盖（24/24，防本套件自己有覆盖盲区）·无重复用例编号；**另有 15 条补充出口与元判据单计，实跑 38/38**）

### `scripts/render_routes.py`

**不变量路由表生成器**（真相源 = 五个资产模板里的不变量定义行）：把 `web/cloud/mobile_special/infra_services/generic` 的 `I-xxx 描述 (CWE) → playbook` 渲染成 `_index.md` 的「§不变量 → playbook 路由总表」，支持 `--write` 写回 / `--check` 比对。改不变量路由**只改模板再渲染**，不要手改总表（手改会被 C20 判 FAIL）

### `scripts/verify_consistency.py`

**本 skill 自身一致性核验**（C1–C24）：skill 名拼写·已禁用名活引用·子文件与引用文件存在性·声明数 vs 实际·§引用存在性·四环一致性·secbrowser 规划中能力不写成可用·secbrowser 方法引用存在性·专家 prompt playbook 引用·实战反馈闭环非空·reason 枚举一致（**锚在形态上**：§5.1 段落内 `` `token`(说明) `` 的反引号记号即枚举项——锚在措辞上会被行文改写打断，守卫自己成了漂移源）·**推荐枚举值可归类（§5.1 承诺「写出来的直接可归类」须兑现——此前 9 个推荐值有 8 个落 `unknown`，门禁把「照文档做」判成违规）**·**机检清单自身守卫（文档声明数须等于脚本实际报出编号）**·**测试计数一致（文档声明的用例数须等于脚本自身实际条目数——**全部十个套件**按三类形态抽取：`CASES` 列表 / `case()`+`checks` / `check()` 调用数）**·**机检注册表一致（`ledger_schema.json` 的 machine_checks/s_checks 须等于脚本实际报出的 E/S 编号集合）**·**工件数据一致（`range_pikachu.json` 等数据文件的实际条目数须等于文档声明，如「N 模块 / M 类」）**·**判据覆盖完整（每条注册判据 E/S/CR 至少被一个测试断言或 `gate_drill` 注入期望引用——「有夹具证明它会报」是判据可信度的唯一证据；只数用例条数、不数覆盖了哪些编号，会漏掉「已进注册表却从未被证明会报」的判据）**·**代码块内裸写的 playbook 名存在性（反引号内的同名串由 C1 管；资产模板把「不变量 → playbook」映射写在 ``` 代码块里、不带反引号，是 C1 正则的盲区——实测 5 个模板文件 29 处写成 `auth-bypass-…` 而真实目录是 `authbypass-…`，agent 照模板加载必然失败且失败是静默的）**。**检查点机检兑现（C23）：§1.1b 每个 CPn 段声明的「机检：X」编号必须真在 `ledger_schema.json` 注册表里（指向不存在的判据 → FAIL）；未声明机检的 CPn 必须在 `references/checkpoints.md` 对应段写明「不可机检」及原因（否则 WARN）——防「改行文时删掉一句『机检：E17』」，该检查点静默退回纯纪律，而 E17 照跑、无任何输出暴露；锚点失效时单报「锚点失效」而非内容漂移（两者修法不同）**·**`--only C13,C22` 只跑指定判据**（判据分发表驱动；回归套件靠它把 25 次全量运行压成单判据运行，本脚本仍 1.4s 级）；`--list-checks` 打印实际清单与每条判据的执行体

### `references/known_vuln_range.md`

**效果度量方法论**：已知漏洞注入靶场（pikachu）真值表用法、召回率/精确率判据、与 E 门禁的分工边界

### `references/range_pikachu.json`

**靶场真值表**（39 模块 / 15 类：漏洞类型·位置·关键参数·期望证据形态），公开已知答案的注入靶场

### `scripts/score_range.py`

**效果度量器**：靶场真值 ↔ findings 比对，输出召回率/精确率/逐类覆盖/漏检清单（基名精确匹配，防跨模块子串假命中）；退出码 1 = 有漏检

### `scripts/hyp_hitrate.py`

**假设命中率读数器**（第 ⑤ 条效果度量）：从「假设」这一等实体读三个数——①**命中率** = confirmed/已终结假设（未测/open 不入分母，防「少测」当「测得准」）②**未归因命中**（findings 的「关联假设」留空/`—` → 「哪条假设该有而没写」的入口）③**类别维度**（`--range` 时：真值表哪类连假设都没写过）；`--merge-stats` 累积进 `references/roadmap_hitrate.json` 供路线图自我演进（类别键**剥括号注后归一**、**终结 <3 条不出百分比**）

### `scripts/anchor_hint.py`

**类台账锚点回填提示器**（`--host` 过滤 / `--json` / `--limit`）：对 S28 报出的「`tested` 但无可重放锚点」类台账条目，列出**本台账里现成**的候选锚点（同资产假设状态文、findings 指纹），人工核对后照抄进 `result` 段。**只提示不判、不写入**（S28 结论不因运行本器改变）；**绝不做跨类继承**——类名只按**表面归一后的等值**匹配，`class_name_index` 还把同一资产内出现 ≥2 次的 token（`logic_vuln` 这类路线图文件名）排除出类标识集，否则一个 `req#` 会被灌给该资产全部同类条目；等值匹配不到时降级为 loose 线索并**明确标注「未按类匹配」**。候选只表示「该编号在本台账出现过」，能否支撑这一类结论仍须人判（某编号可能是首页请求——S27 第三支治的正是这个）

### `scripts/harvest_cp5.py`

**CP5 表外条目回流汇总器**（路线图自我演进的第二条数据源）：递归扫全部台账的 CP5「模板外对象/流」段 + 通道为「表外」的假设 → 按归一键统计 → **状态=已证实/部分证实 且已落 finding**（形态在目标侧真产出了可报告的问题）者列为「新形态候选」（应升级为路线图表行），已证实但无 finding 承接者列「待复现（多为方法论坑，不进路线图）」；复现台账数只作**置信度加分**（排序靠前）不作门槛；`--write` 落盘 `references/roadmap_candidates.md`

### `references/roadmap_candidates.md`

**路线图新形态候选清单**（由 `harvest_cp5.py --write` 生成，勿手改正文；**客户主机名在写入端已脱敏为 `{target}`**，规则见 `redaction_policy.json`；合并动作走 `field_findings.md` 纪律）

### `scripts/render_view.py`

**台账分级视图**（`--view brief` 决策用 / `full` 全量）：brief 出「资产 × 假设/命中/未测/未终结/部分证实子面」概览 + 每条形带结论态与 finding；结论态由 `classify_hyp_outcome` 现场算、**不落字段**。`--budget <KB>` 超预算按「未终结 > 部分证实 > 未测 > 命中 > 已终结」确定性折叠明细尾部（概览表与「需处理」段永不折叠），**折叠清单打到 stderr**。**只读不写**——写入与审计一律以 `ledger.json` 为准，禁止用 brief 回写

### `scripts/test_render_view.py`

**台账视图折叠回归测试**（19 项：不可折叠区（极小预算下概览表与「需处理」段仍在）·优先级按语义（keep=1 留未终结、keep=2 留部分证实子面，不是「折了就通过」）·确定性（两次调用逐字节相同、输入顺序不改变折哪些）·折叠清单带假设 id·预算单调与「预算≥全量不折叠」·空状态语义·`--host` 不参与折叠·CLI 折叠走 stderr 且全折叠须显式标记·`--view full` 与 ledger 等价·只读不回写·缺 `ledger.json` 退出 2）

### `scripts/redaction.py`

**客户资产脱敏原语**（写入端 `harvest_cp5` 与校验端 C22 共用的**唯一实现**）：`classify_host` 把域名分五档——`client`（客户根域的子域，唯一该换的）/ `root`（根域单独出现＝「尾缀不算授权」的反例，不动）/ `public`（白名单公网站点）/ `negative`（反例域名，优先级最高）/ `reserved`（`example.*` 等）/ `unknown`（策略表未登记）。`redact_hosts` 只换 `client`，并切掉 `%2F` 编码尾巴再判（否则 `?service=%2F%2F<域名>` 会被读成 `2F<域名>`，既躲白名单又把客户域脱敏切错位）。`python redaction.py <host>...` 逐条打印分档，用来核对策略表

### `references/redaction_policy.json`

**客户资产脱敏策略**（C22 的输入）：`client_root_domains` 只存根域（判 `*.客户域` 子域 FAIL）、`allowed_public_domains` 是文档合法引用白名单、`negative_examples` 保留「越界域名长什么样」的教学反例。**清单须从台账授权范围反推**，漏一个根域＝该客户的子域既不被写入端换掉也不被校验端判 FAIL

### `scripts/ledgerlib.py`

**账本原语单一真相源 + 结构化台账模型**（台账反转 ②）：状态词表/写端点识别/无写面与第三态声明/严格指纹/req# 展开/**假设结论态分类器**集中于此，`verify_ledger` 直接 import（消除同判定多处各写一遍）；并提供 `ledger.json` 模型、校验（**S1–S40 不变量**：结构/状态枚举/已判定格指纹/写端点三态/未测承接/playbook/授权范围/覆盖率上限/基线/系统性横向类/序列/CP5 质量/预判凭证/轮回访/证据交叉/第二身份/写方法/findings 闭环/假设命中率闭环/**共享面簇**/**种子包「该有而没写」**/**假设质量（URL 域·近重复·理由下限）**/**工具候选复验**/**CP5 结论落点**/**假设结论⇄测试动作对等**）与渲染（`validate` / `render` / `import` 子命令）

### `scripts/import_ledger.py`

**Markdown 台账 → `ledger.json` 迁移引导器**（现有 `资产待办清单.md`+`coverage.md` 一次性转结构化；转换后 coverage.md 改由 `ledgerlib.render_coverage()` 生成）。**唯一**允许用正则从散文猜语义的地方（职责就是把旧格式读进来，之后下游全走结构化字段）

### `scripts/draft_hyps.py`

**假设草稿生成器**（第 ⑧ 条 · S21 的「默认不漏」版）：把 `references/hyp_seeds.json` 按**与 S21 同源的路由**（`ledgerlib.draft_routed_seeds`，级别门禁读 `tiers`——有意不门禁的种子也进草稿）摊成每资产一张草稿预判表——agent 从「**审阅删除**」开始而不是空白页写作；「类型」列取种子别名（原样导入即自覆盖 S21 通道①）。**永不静默覆盖**手写预判文件（`--force` 显式放行）

### `scripts/test_ledgerlib.py`

**结构化台账注入测试**（249 项：S1–S40 不变量正反例 + 假设六态结论态分类的形态守卫（`未验证`/`未命中`/`部分证实`/`不可测` 不得互相吞并）+ 终结态可信度判据（**refuted 须可重放锚点 `req#N`/严格指纹；not_tested·untestable 须归因**，S27 前两支；**refuted 的「类」须在类台账有同名 `tested:` 条目**，S27 第三支）+ 来源表十值枚举与缺失门禁 + 假设 URL/去重/理由门禁（S22/S23/S24）+ 链式整链终结（缺口 J）+ 渲染往返语义稳定 + 渲染保真度——渲染出的四份派生制品喂给 legacy `verify_ledger` 必须 FAIL 0）

### `scripts/test_import_ledger.py`

**迁移器专属注入测试**（26 项：两处原文各存各字段的保真 / 单元格裸 `\|` 不甩偏角色列 / 授权 token 只抽域形态 / `## 未证实` 段分离 / findings 表不入 preamble / **共享面簇段清单级摘出与往返保真** / import→render→legacy FAIL 0 / 往返幂等 / **表头驱动取列（9 列来源表+轮次+链）** / URL 列主机信号的形态守卫（包名非主机、清单外主机为 stray）/ 脚手架行跳过 / 9 列「链」落字段 / 继承轮次标记往返 / **asset 方言（行级归属）：`结论/判定`→status、`证据/归因/依据`→evidence、`资产`列归属（短标签/尾注解析、维度集群行归 None、轮次段头不作归属来源）/ 行格数≠表头列数须显式报）

### `scripts/test_hyp_metrics.py`

**效果度量家族注入测试**（32 项：类别归并的剥括号注 / 别名归族 / **不做子串等价**（假命中根因）/ 最小样本阈值不出百分比 / 表外回流三档判据（**候选=已落 finding，非多台账复现**）/ **来源表维度累计与 `(未记)` 缺口量化** / **不可测口径（untestable 不进命中率分母、by_class 单列）** / `merge_stats` 跨轮累积 / 真值表真相源模块数与类数 / **CP5 结论可追溯落点四通路**（F-NNN 直引 / 假设列继承已落地假设 / req# 可重放号 / 严格指纹或 curl 块）+ 悬空 finding 不算落点 + 多义 req# 不判归属 + **E24↔S26 两路径同判据** + E 侧状态列按表头名定位 + **写入端脱敏边界**（`redact_hosts` 只换客户**子域**，根域/`{host}` 占位符/公开站点/`notcorp.example.com` 一律不动））

### `scripts/verify_parity.py`

**E 段 ↔ S 段覆盖对等证明**（台账反转退役前置判据）：逐条证明「E 段每条 FAIL/WARN 都被某 S 不变量同强度覆盖（E ⊆ S）」+ 确认结构性消失项（E0/E2/E22）在有 `ledger.json` 时确不再触发 + **PARITY_MAP 键集合须等于源码实际报出的 E 编号**（新增 E 检查漏登记映射即报错）；`--selftest` 对抗验证（把承担者改坏须变红，防恒定真结论）
