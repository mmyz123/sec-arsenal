# 实战反馈闭环（sec-workflow §6 复盘沉淀的统一沉淀地）

> 本文件是 **P1-⑥ 实战反馈闭环** 的落地载体。工作流本身（SKILL.md + playbook）无法在单次会话里自我进化，
> 但每次实战都会踩到新坑、发现新漏洞形态、摸到新业务模式。**这些沉淀若不外置，下次还得重新踩**。
> 本文件把跨轮实战积累统一收口，定期合并进 §2 联想表与对应 playbook，让方法论自我进化。

## 何时写

D 阶段收尾（§6 复盘沉淀）时，凡出现以下任一，立即追加一条：

- **新漏洞形态**：目标出现了 §2 路线图 / L-xx / M-xx 没覆盖的业务玩法（如某行业特有的"分销三级返利 + 提现免审"）。
- **新业务模式**：摸到了此前没想过的资产类型 / 功能面（如某 SRC 把鉴权放在边缘函数而非应用层）。
- **新踩的坑**：工具/环境/靶子行为类的坑（WAF 新型指纹、secbrowser 新限制、限速新形态）。
- **假设质量复盘**：哪条通道 B 假设命中了、哪条漏了——反推 §2 联想表哪里该补。

## 条目格式

```
### <YYYY-MM-DD> <目标/类> <一句话主题>

- 类型: 新形态 | 新业务模式 | 坑 | 假设复盘
- 场景: 复现条件（哪个目标/哪个资产/哪个端点）
- 内容: 具体描述（业务因果链，不是占位）
- 落点: 该合并进 §2 哪张表 / 哪个 playbook / 哪个 skill 的什么章节
- 状态: 已合并 | 待合并
```

## 合并纪律（防"记了不并"）

- 每积累 3–5 条，把 `已合并` 状态的条目**实际改到** §2 联想表或对应 playbook，并在本文件标 `已合并` + 合并位置。
- **禁止把本文件当垃圾桶**：只记"可复用"的，临时告警/一次性发现不记。
- 合并进 playbook 时走其自身 PR/编辑流程，不要直接改别家 skill 的内部结构（只加假设种子 / 触发特征）。

## 与四环一致性的关系

- 本文件**不进四环**（不是 playbook、不进 §3.2 E 列），故 `verify_consistency.py` C6 不校验它。
- 但**经由本文件合并出去的内容若动了 §3.2 E 列 / route-triggers / skill-registry / ledger_schema**，则须重跑 `verify_consistency.py` 确认四环仍一致。

---

## 实战条目

### 2026-10-14 校验器自身 手编假指纹穿过 E4/E10/E13/D0/D1 全链

- 类型: 坑
- 场景: sec-workflow 门禁体系回归测试构造对抗夹具时发现——手写一段 `req#999` + 编造的 12 位 hash 放进矩阵格，E4（假证据）/E10（指纹存在性）/E13（孤儿指纹对账）/D0（形态）/D1（孤儿）**全部 PASS**。
- 内容: 根因是五个校验器各自为政：E4 只查格内有 `req#\d+` 或 `sha256:` 字样（宽松 regex），从不核对哈希是否真实存在于 evidence 导出；E13 对账时若目录内没有证据导出文件就跳过。手编指纹满足所有宽松形态检查 → 假证据合法入账。修复：E4/D0 统一**严格指纹口径**（`req#N + sha256/reqhash:<≥6hex>` 或完整 curl 块），裸 req#N 无 hash 判 FAIL（不可重放）、裸 hash 无 req# 判 FAIL（不可追溯）；回归测试 N28 固化两种不合格形态。
- 落点: `verify_ledger.py` E4 + `evidence_recheck.py` D0 + `ledger_schema.json` evidence_gate._strict_note；测试 `test_verify_ledger.py` N28
- 状态: 已合并

### 2026-10-14 校验器自身 非证据文件污染 E13 对账源（api_dump.json 事件）

- 类型: 坑
- 场景: 同一轮对抗测试——sec_todo 目录里放一个含 `req#123` 字样的 `api_dump.json`（开发自记的接口 dump，不是 evidence 导出），E13 把它当证据源求并集，台账引用的 req# 全部"命中"，孤儿指纹检查静默 PASS。
- 内容: E13 原实现 glob 目录内全部 .txt/.json，无法区分"evidence 导出"与"碰巧含 req#N 的普通文件"。修复：**证据源白名单**——只信①命名含 evidence/export/证据 的文件，或②内容结构是导出的文件（json 含 items/evidences/records 非空数组或 fpLine 字段；txt 非空行多数含 req#/curl）；其余文件一律忽略并在输出中列名（可见即可审）。BOM 文件按 utf-8-sig 读。
- 落点: `verify_ledger.py` E13 + `evidence_recheck.py` load_evidence + `ledger_schema.json` evidence_gate.rules；测试 N31
- 状态: 已合并

### 2026-10-14 校验器自身 箭头格式类台账统计静默消失

- 类型: 坑
- 场景: 历史真实台账（src 系列）类台账段全部用 `类→playbook→结果` 箭头格式书写，而解析器只认竖线 `类|playbook|结果`——解析出 0 条，覆盖率摘要里类台账统计整段消失，**无任何告警**。
- 内容: 格式漂移的可怕之处不是报错而是静默：agent 看到"类台账 0 条"会以为该类台账没建，而不是解析失败。修复：解析层**容错**（箭头/竖线都认，verdict 一律取末段，两段式三段式通用）+ E8 **WARN** 提示改竖线（schema 契约不收守）；另修"有行但解析 0 条"的统计消失 WARN。教训：**凡解析器只认一种书写格式，历史数据必然漂移——容错保数据、WARN 保口径**。
- 落点: `verify_ledger.py`/`carry_forward.py`/`gen_report.py`/`verify_report.py` 四处 parse_class_entries 统一 + `ledger_schema.json` class_ledger.separator_contract + SKILL.md §5.1 示例；测试 N34/G2
- 状态: 已合并

### 2026-10-14 SRC 实战方法论 端点级鉴权外推整模块（越权删除漏测根因）

- 类型: 新形态
- 场景: 对照历史已确证漏洞复盘时发现——某资产测了 `detail` 端点有归属校验，就在台账给整个对象模块标 SAFE，从未测 `delete`。
- 内容: 不同端点不同鉴权代码路径，`detail` 有校验 ≠ `delete` 有校验；而 IDOR 的破坏性分支几乎都长在 `delete/update/remove` 上。同类根因还有"登录门控≠安全"（认证面门控不代表功能面，密码重置/找回/注册按设计即未授权可调用）与序列型漏检（token 重用需同 token 连调两次、写-读组合需连测）。修复：SKILL.md §5.6 端点级结论纪律成节 + §5.1 台账逐端点标注 + 红线边界澄清（写端点非破坏性鉴权探测合规，禁的是改/删他人数据不是禁测写接口）。
- 落点: SKILL.md §5.6（单一权威节）+ §0.2 红线边界澄清 + `verify_ledger.py` E3b/E11 机检
- 状态: 已合并

### 2026-10-14 SRC 实战方法论 资产枚举的结构性缺陷（猜词表漏三级域）

- 类型: 新业务模式
- 场景: 某轮"扫了 90 个子域、0 漏洞"被当作覆盖充分，真实存在的 `harbor.aicloud.{客户根域}`（匿名拉取 a large volume 生产镜像）完全漏扫。
- 内容: 根因是枚举方式结构性缺陷不是运气：①猜词表只拼 `<sub>.x.com` 结构上生成不出三级域；②只按业务词（shop/buy/cart）枚举，不按资产类型枚举（Harbor/GitLab/OSS/CI-CD/K8s 本该是优先命中项）；③报数量制造覆盖幻觉。修复：SKILL.md §5.5 资产枚举纪律成节（资产清单只能来自 sec-recon、必须含非直辖三级域、按资产类型枚举 + 完整性断言 12 类必查、recon 30 天时效规则）。
- 落点: SKILL.md §5.5（单一权威节）+ CP0 资产准入机检
- 状态: 已合并

### 2026-10-14 工作流自身 中间轮 finding 蒸发（不出报告的轮次=发现只活在上）

- 类型: 坑
- 场景: 报告生成时机限定"仅首测或显式要求"后，中间轮发现的达标 finding 只写在对话上下文里——跨会话或上下文压缩即蒸发，下一轮既无法证明测过也无法复测。
- 内容: 根因是把"不出报告"误等于"不用落盘"。修复：`init_ledger.py` 建目录时生成 `findings.md` 快照骨架（标题/host/端点/状态/req# 指纹五字段），SKILL.md §6 立"中间轮 finding 快照纪律"（即时追加，报告时台账 VIOLATED 格 + findings.md 双源核对），`verify_report.py` R4 按量级核对快照，`carry_forward.py` 跨轮继承。
- 落点: SKILL.md §6 快照纪律 + `init_ledger.py` TPL_FINDINGS + `verify_report.py` R4 + `carry_forward.py` 继承
- 状态: 已合并

### 2026-10-16 校验器自身 「已修过的读取缺陷」在新增消费者上原样复发（JSON-RPC 信封 + BOM）

- 类型: 坑
- 场景: 结构化台账 S 段（`ledgerlib.find_evidence_items`）上线后，对 src6 / src7 始终报「台账引用 N 个 req# 但未找到证据导出文件」。而这两个目录**都有** evidence_src6.json（33 条）/ evidence_src7.json（28 条）。
- 内容: 两处独立缺陷，且**都属 2026-10-14 已合并过的那一类**：①secbrowser `evidence.export` 的真实落盘有两种形态——JSON-RPC 信封 `{jsonrpc,id,result:{items:[…]}}`（src6/src7）与扁平 `{count,items:[…]}`（src8/pika39）；新写的读取器只认顶层 `items`，对信封形态**静默返回空集**。②src6 的导出带 UTF-8 BOM，`read_text(encoding="utf-8")` 让 `json.loads` 抛错并被 `except: continue` 吞掉，同样静默。后果不是报错而是**门禁静默降级**：S15（孤儿指纹）/S18（findings 结论闭环）/S20（共享面反推）在这两个目录上整段不生效，而 E13 用自己的 glob 读取器正常，于是「E 段绿、S 段静默」两器判若两物。修复：把解包逻辑收为 `ledgerlib.unwrap_evidence()` **单一真相源**，`evidence_recheck._unwrap_export` 改为薄壳委托，两侧读取统一 `utf-8-sig`。修后 src6/src7 的 S15 由 WARN 转 PASS（真实证据一直在，只是没被读到），五台账 FAIL 仍为 0。
- 落点: `ledgerlib.unwrap_evidence` + `find_evidence_items`（`utf-8-sig`）+ `evidence_recheck._unwrap_export` 委托；测试 `test_ledgerlib.py` S20-5/S20-6/S20-7
- 状态: 已合并

### 2026-10-16 探测启发式 「跨主机同响应体哈希」直接当共享层证据（src8 两处假 WARN）

- 类型: 坑
- 场景: 共享面簇（S20）的反推分支首版按「同一 `respSha256` 出现在 ≥2 个主机」告警，对 src8 报出 2 条「疑似共享簇未声明」，逐条核对**两条全是假的**：一条两端都是 `e3b0c44298fc…`（**空响应体**的 SHA-256，条目本身 `failed`——根本没采到响应体）；另一条两端是 admin.app.example.com 与 pcs3 对**不同路径**（`/zzz-canary-9f3a71` vs `/css/`、`/nonexistent-canary-xyz.txt`）返回的同款默认 404 页。
- 内容: 两条缺陷同根——**把哈希相等当成了「同一后端」的充分条件**。①退化哈希（空体）是"未采到"的占位，不是内容；②nginx 系默认 404 页逐字节相同，**跨主机**比哈希是伪等价（该纪律 2026-10-14 已写进 CP6，但新写的反推分支没继承）。修复：判据三条同时成立——**同一路径**、该哈希在**每台参与主机上只对该路径出现**（若某主机对同一哈希命中 ≥2 条路径，它就是该主机的万能兜底页）、排除退化哈希与 `failed` 条目。**第②条由证据自身导出**（多路径同哈希 ⇒ 兜底），不依赖 canary 词表猜路径。修后五份真实台账 0 报，构造的「真共享后端（同路径、各自路径唯一）」正例仍能报出——即「先建未命中基线再判命中」用在跨主机维度上。
- 落点: `ledgerlib` S20 反推分支 + `EMPTY_BODY_SHA256` + `evidence_host_path` + `CLUSTER_*` 常量；测试 `test_ledgerlib.py` S20-2/S20-3/S20-4；`references/checkpoints.md` CP8
- 状态: 已合并

### 2026-10-25 门禁自身 判据的「前提列」不在新建模板里 → 标准路径永不触发（S30 复测五态）

- 类型: 坑
- 场景: 复测五态（S30）落地后单元测试全绿（5 例夹具自带「复测」列），但 `init_ledger.py` 生成的 findings 表只有 10 列、**没有「复测」列**，模板正文写的还是「复测轮再加一列」。而 S30 的入口条件是 `"retest" in fnd_col_fields` —— 于是**用标准路径建出来的台账，S30 一次都不会跑**：不是判不过，是根本没判。真实台账回归也看不出来（历史台账本来就没这列，S30 静默跳过，FAIL 仍 0）。
- 内容: 病灶是「判据的**前提**（列存在）被当成了用户义务」，而模板又没把这个前提做出来——夹具自带该列，等于测试只覆盖了「列存在」分支、且默认它存在。收敛两条修法：①模板表头直接带上「复测」列（首轮统一填 `未复测`），`DEFAULT_FND_COLS`/`FND_FIELDS` 同步为 11 列，使标准路径天然可判；②补一个「无列不静默放行」分支——但只在**状态列里出现复测语义**（`已修复/已复现/部分修复/未修复/复测/回归`）时才 WARN，首轮台账零噪声。判据：**新增判据必须回答「它的输入在新建台账里存在吗」**，否则测试全绿而现场零触发（与「完成度门禁只在 `[x]` 生效」同一类病）。
- 落点: `init_ledger.py` TPL_FINDINGS（11 列 + 复测说明）+ `ledgerlib.DEFAULT_FND_COLS`/`FND_FIELDS`/`RETEST_IN_STATUS_RE` + S30 无列分支；测试 `test_ledgerlib.py` S30-6/S30-7、`test_import_ledger.py` G2（11 列落字段与渲染回放）
- 状态: 已合并

### 2026-10-26 跨轮对齐用「对象原文」→ 12.5% 是假缺口（CR6）

- 类型: 坑
- 场景: 未测项补齐率（CR6）初版按矩阵行 `obj` 原文归一当对齐键。在 src6 → src9 上跑出「上轮 21 个未测项不再出现」——逐个核对发现全是**同一个端点的两种写法**：`/check_access_key?access_key_pretty=111-111-111（错码·有效格式）` 与 `access key 校验端点 /check_access_key`。而真实的「消失」只有 4 条（`/api/start_session` 整行确实从台账里没了）。
- 内容: 跨轮对齐只能靠**稳定标识**，对象名不是——同一端点两轮命名不同是常态（改名、加解释前缀、把查询串写进名字）。CR1 早就用 URL 路径而不是 `obj` 全文，CR6 却重犯了 CR1 已经修过的错。修法：行对象一律归一到 `obj_paths` 首个路径；**没有路径信号的散文式行名不作对齐单元**（改名不可判，宁可漏）——与 CR5「无路径信号的 finding 不作键」同一条取舍。改后 21 → 4，且 4 条经核对是真缺口。判据：**新增跨轮判据前先问「它的对齐键是稳定的吗」**，而不是「能不能凑出一个键」。
- 落点: `cross_round.untested_units()`（改用 `L.obj_paths`，散文行名跳过）；测试 `test_cross_round.py` T26
- 状态: 已合并

### 2026-10-26 循环变量遮蔽外层列表 → 报告被截成 11 行（且不报错）

- 类型: 坑
- 场景: `gen_report.py` §5.2 逐条点名类台账证实项时写了 `for kind, parts, _arr in parse_class_entries(...)`——`parts` 正是外层**报告段落列表**的名字。循环结束后 `parts` 变成「一条类台账的字段列表」，`parts += cand_lines` 追加进那个字段列表，`"\n".join(parts)` 于是把报告整体替换成 3 行字段 + 几句。
- 内容: Python 不会为同名遮蔽报警（函数内 `for` 的目标与外层容器同名是合法语法），而 `write_text` 照写不误——生成器退出码 0、报告文件存在、只是内容塌了。下游 `verify_report` 反而报了 5 个 WARN（覆盖率摘要/假设度量/五态分档全缺），差点被当成「报告门禁变严了」。修法：循环变量改名 `cparts`。判据：**同名容器与解包变量共存时，解包端改名**；这类缺陷只能靠「生成后检查关键段落是否还在」（G4b/G4c/G4d 用例正是干这个的）。
- 落点: `gen_report.py` main() §5.2；`test_gen_report.py` G4b/G4c/G4d 保持不变即可复现
- 状态: 已合并

### 2026-10-26 判据的「前提数据」缺失时静默通过（S31/S32/CR5 三例同源）

- 类型: 坑
- 场景: 三个新判据的输入都**可能在真实台账里不存在**，而初版一律 `if not 前提: return`：S31/S32 靠类台账里的 playbook 名（src6 的 19 条类台账**一条 playbook 名都没有** → 覆盖率从不计算）；CR5 的回归分支靠上轮 finding 的 `复测` 态（5 份历史台账全无该列 → `prev_states & {已修复,部分修复}` 恒为空集）。三者共同点是「**没判**看起来和「判过没问题」完全一样」。
- 内容: 判据的入口条件不能静默放行。①S31/S32：类台账有条目但 0 条带 playbook 名 → WARN「覆盖率不可算」（不是 PASS）；②CR5：上轮无复测态而本轮出现重复 → 单独 WARN「回归判据不可用（本次只判重复、未判回归）」；③与上一轮修过的「S30 的前提列不在新建模板里」是同一族病，说明**这是反复踩的模式而不是偶发**。判据：新增任何检查项，要同时回答三个问题——前提数据在标准路径里一定存在吗？不存在时报什么？报了之后人能做什么？
- 落点: `ledgerlib._emit_std()`（`n_entries` 分支）、`cross_round.compare_findings()`（`unjudge` 分支）；测试 `test_ledgerlib.py` S32-3、`test_cross_round.py` T23
- 状态: 已合并

### 2026-10-26 台账加新列只改渲染不改导入 → S0 往返必炸（报错还指错方向）

- 类型: 坑
- 场景: 假设表加「类」列时，`ledgerlib` 侧改了三处（`DEFAULT_HYP_COLS` 加列、`HYP_COL_FIELDS` 加映射、`_hyp_cells` 按名渲染），`init_ledger` 模板也加了列——但**忘了 `import_ledger._hyp_entries`**：它按表头建 `fmap` 后只取了 6 个字段索引（source/status/round/chain/channel），没有 `class`。于是渲染出的预判文件「类」列有值、导入回来该字段是空、重渲染就变空 → **S0 报「逻辑漏洞预判.md 与 ledger.json 渲染结果不一致，请重新生成，勿手改」**。
- 内容: S0 的报错文案默认「你手改了派生制品」，实际根因是**导入器漏字段**——两者症状相同、方向相反。判据：加了列就问三处——①渲染有没有（`_hyp_cells`）②**导入有没有（`_hyp_entries` 的 `fmap` 取用）**③模板有没有（`init_ledger`）。第三处最容易忘，因为不加它测试也能过（老模板不进新分支）。
- 落点: `import_ledger._hyp_entries`（加 `i_cls = fmap.get("class")`，**不做位置兜底**——10 列以上第 10 位可能是手写「备注」）；`test_ledgerlib.py` 的「渲染保真：legacy verify_ledger FAIL 0」用例即该回归的守卫
- 状态: 已合并

### 2026-10-26 共享 token 当唯一标识 → 一条证据被灌给整类

- 类型: 坑
- 场景: 「假设 → 类」对等判据要把假设的「类」匹配到类台账条目。类台账行的形态是 `<类>|<路线图文件名>|<结果>`，如 `cors|logic_vuln|…`、`open-redirect|logic_vuln|…`——`logic_vuln` 在同一资产的**每一条**逻辑类条目里都出现。若把前两段都当类标识索引，假设填 `类=logic_vuln` 会命中该资产**全部**逻辑类条目，一次误配就把「该类已 tested」的绿灯发给 N 个不同的类（`anchor_hint` 里更严重：一个 `req#` 会被推荐给 N 条类台账行）。
- 内容: **类标识按定义唯一**，共享标识必然高频——所以判据不是维护「哪些是路线图文件名」的词表（会随路线图增删漂移），而是「**同一资产内出现 ≥2 次的 token 不索引**」（`class_name_index`）。历史台账里这条自动排除 `logic_vuln`，保留 `cors`/`open-redirect`；新台账里 `SQL 注入|sqli` 两段都唯一，照常可用。
- 落点: `ledgerlib.class_name_index()`（S27 第四支与 `anchor_hint` 共用同一构造器）；测试 `test_anchor_hint.py` A6 正面 + `class_name_index` 排除高频 token 的反面
- 状态: 已合并

### 2026-10-26 字段名撞 Python 关键字 → 测试夹具只能赋值不能传参

- 类型: 坑
- 场景: 假设条目的新字段叫 `class`（类名），而 `def _hyp(**kw)` 的调用方想写 `_hyp(class="越权")` → `SyntaxError: invalid syntax`（`class` 是保留字，不能作关键字实参）。更隐蔽的是**只传 dict 的写法完全正常**（`h["class"] = …`），所以生产代码一路无碍，只有写测试夹具时才撞上。
- 内容: 选字段名时避开 Python 保留字（`class`/`type`/`import`/`lambda`）。已选 `class` 时，夹具一律「先 `_hyp(...)` 再 `h["class"] = …`」，不要试图用关键字实参；`**{"class": ...}` 也可用但可读性差。同类风险：JSON 字段名 `from`/`in` 在 `**kwargs` 场景下同样炸。
- 落点: `test_ledgerlib.py` 的 `m_hyp_refuted_anchor` / `_hyp()` 默认值写法
- 状态: 已合并

### 2026-10-26 断言用裸子串 → `E1` 被 `E10` 蒙混（第四次同形）

- 类型: 坑
- 场景: 给「E1 缺清单文件」补测试时，断言是 `expect in out`（裸 `in`）。同一个坏夹具上 `E10`（整份零指纹）也会报——而 `[E10]` 这个段头**包含子串 `E1`**，于是 `"E1" in out` 恒真：**断言永远通过，不管 E1 到底报没报**。补了测试反而比没补更危险（它给出了「E1 已被证明」的假证据）。
- 内容: 判据编号是**结构化标识**，前缀关系天然存在（`E1`/`E10`–`E19`、`S1`/`S10`–`S19`）。断言必须按**段头形态**匹配（`^\[E1\]$`），不能按裸子串。已给 `test_verify_ledger.py` 加 `"=E1"` 语法（`=` 前缀表示精确段头），默认路径行为不变。
- 落点: `test_verify_ledger.py` 的断言分支（`elif expect.startswith("=")`）；C16 的注册/断言集合匹配也同步认 `"=E1"` 形态——否则「补了断言」会被守卫判成「没补」
- 状态: 已合并

### 2026-10-26 判据的「结论载体」认错字段 → 锚点写在理由里不算落点

- 类型: 坑
- 场景: 给 `anchor_hint` 扩 CP5 覆盖时，测试夹具把 `req#25` 写进 `chain`（业务推理链）字段，期望「已可追溯」。但 `cp5_trace_anchors` 只读 `status`——`chain` 是**理由**载体，`status` 才是**结论**载体。测试直接失败，暴露的是夹具与判据口径不一致。
- 内容: 同一条记录里，「理由」与「结论」是两个字段，**锚点属于结论**。给 CP5 补落点时写在「状态」列（`已证实（req#25）`），写进推理链等于把证据混进论证——判据看不见，第三方也复核不了。推论：任何「给某字段补内容」的工具提示，都要先确认**这个字段是不是判据真正读的那个**。
- 落点: `anchor_hint.render()` 的 CP5 分支提示语（「可在『状态』列补」）；`test_anchor_hint.py` A12
- 状态: 已合并

### 2026-10-26 退役做成「删除」会掐掉三处消费者 → 只能标记式

- 类型: 设计
- 场景: E 段（Markdown 兼容路径，28 项）与 S 段（结构化路径，39 项）长期并跑，同一条缺陷报两遍（5 份台账 213 条 WARN 里约 71 条是重复）。最直觉的退役是「有 `ledger.json` 就不跑 E 段」——但 E 段还被三处消费：`coverage_summary` 产出的覆盖率摘要（D 阶段报告要原样引用）、`verify_parity` 的对等证明输入、`gate_drill` 的故障注入基线（它的期望值是 `("E25","S28")` 双段形式）。
- 内容: 退役分「停止运行」与「停止展示」两层，**本轮只做后者**。实现：`run_checks(legacy_e=False)` 给 E 段条目打 `legacy_e` 标记，由 `main` 打印层收起；E 段照跑，三处消费者零改动。判据是**可回退**：`--legacy-e` 展回后 src8 的 WARN/PASS 与退役前逐数一致（42/60）。
- 落点: `verify_ledger.run_checks` 的 `legacy_e` 参数与 `_e_from/_e_to` 标记段；`main` 的 `legacy_e_off` 判定（有 `ledger.json` 才收起）
- 状态: 已合并

### 2026-10-26 引用校验只认一种书写形态 → 另一种形态整体失守（29 处漂移零报告）

- 类型: 坑
- 场景: C1 的判据是「反引号内的 kebab 名若含漏洞关键词且不在真实 skill 目录 → 拼错」。它跑了很久都是 PASS。但资产模板把「不变量 → playbook」的映射**整段写在 ``` 代码块里、不带反引号**（`I4 … → authbypass-authentication-flaws`）。实测 5 个模板文件里 **29 处写成 `auth-bypass-…`**（web 22 / cloud 4 / generic / infra / mobile 各 1），而 `_index.md` 路由总表 20 处写的是正确的 `authbypass-…` —— **同一条事实两种写法，C1 全程零报告**。agent 读模板（`_index.md` 明写「只读对应子文件」）后照抄 `Skill("auth-bypass-…")` 必然加载失败，而失败是静默的：它会自行降级为「该类不适用」，然后继续测下一类。认证绕过族覆盖 20 个不变量（I4/I-auth/I-vbac/I-jwt/I-saml/I-scope/I-pkce/I-user-enum/I-default-cred…）。
- 内容: **「同名事实的第二种书写形态」是判据的天然盲区**，判据只覆盖它正则锚定的那一种。修的时候不能只把它改成反引号（那只是让 C1 能看见），要**按形态分工**：反引号内归 C1、代码块内裸写归 C17，两套判据共用同一张关键词表与同一个真实目录集合（`SKILL_KW`），否则两个判据各写一份词表必然再漂移。判据：「这个字符串**还能怎么写**？」——每种写法都要有判据覆盖，或者有一条判据明确规定「只许这一种写法」并由另一条盯着其它形态。
- 落点: `verify_consistency.check_bare_playbook_refs`（C17，只扫 ``` 代码块内裸写，≥3 段 kebab + 长度 ≥12 + 含关键词）；`SKILL_KW` / `BARE_EXEMPT` 模块级常量与 C1 共用；29 处已修正
- 状态: 已合并

### 2026-10-26 故障注入的「证据」与「被验证对象」共用同一文本空间 → 注入自己证明自己

- 类型: 坑
- 场景: 给 C16（判据可信度）写回归用例时，注入方式是「往 `ledger_schema.json` 的 `s_checks` 加一个代码从不报出的编号 `S98`，断言 C16 会点它的名」。用例写好后 C16 却是 PASS——因为 C16 的「断言集合」来源是**全部 `scripts/test_*.py` 里引号包裹的编号字面量**，而我的注入代码里正好写了一句 `d["s_checks"]["S98"] = …`。于是 `S98` 同时出现在「注册表」（该被判定为无断言）和「断言集合」（因为测试文件里有这个字面量）里，**差集为空，判据自己把自己证明掉了**。
- 内容: 判据的证据集合与测试的注入数据共用同一文本空间时，注入会污染证据。两个修法方向：①**测试侧**让注入数据不以字面量出现（`"S" + str(98)`），使证据集合恢复「只含真断言」的语义；②**判据侧**把「测试文件里出现编号」升级为「出现在断言调用实参位置」（AST 而非正则）。本次先用 ①（改动小、不改判据强度），但要记住 ② 是根治——只要证据口径是「文件里出现某字符串」，任何测试都能无意污染它。
- 落点: `test_verify_consistency.py` 的 `_c14` / `_c16`（编号动态拼接并注释原因）；C16 的 `asserted` 抽取（正则仍为字面量口径）
- 状态: 已合并

### 2026-10-26 注入位置落在解析边界外 → 注入静默无效，测试却是绿的

- 类型: 坑
- 场景: C7 的用例要在 secbrowser `api.md` 里伪造一个「规划中」能力，再在 SKILL.md 引用它。注入方式是**追加到 api.md 文件末尾**。C7 却报「无规划中能力」——因为 C7 用 `read(api).split("## 能力索引", 1)[1].split("\n## ", 1)[0]` 截出该节，而「能力索引」不是最后一节，追加内容落在**后面那节里，被 `split("\n## ")` 直接截掉**。注入从未进入判据的视野，判据当然不报。
- 内容: **故障注入本身也需要一条断言**：不是「注入后跑一遍看有没有报」，而是「注入前该判据是 PASS、注入后非 PASS」。少了前半句，「注入位置写错 → 判据没看见 → 输出和没注入一样 → 如果用『跑完无异常』判定，测试照样绿」。这条与上一条同源：**没被证明「确实会报」的判据，与不存在的判据等价**；没被证明「确实生效」的注入，与没注入等价。写注入用例时先问三句：注入落点是否在判据的解析边界内？判据读的是这个字段/这一节吗？注入前后该判据的状态真的会变吗？
- 落点: `test_verify_consistency.py` 的 `_c7`（按「`## 能力索引` 节内、下一个 `\n## ` 之前」定位插入点）；`probe()` 的基线对比逻辑（`base_bad` 判定 → 基线非 PASS 时要求出现 FAIL）
- 状态: 已合并

### 2026-10-27 守卫锚在文档措辞上 → 改写行文即让守卫失灵，报出与真实原因无关的 FAIL

- 类型: 坑
- 场景: C11（reason 枚举单一真相源：schema ↔ SKILL.md §5.1）的 doc 侧靠**标题短语**定位枚举行：`re.search(r"reason 强制枚举[^\n]*", skill)`。我在上一轮把该短语改写成「reason 必填且须可归类」→ 正则失配 → `m is None` → **doc 侧取到空集** → schema 的 9 项全判「schema 独有」→ C11 FAIL。但实测 §5.1 里写的枚举与 schema **完全一致**（形态扫描命中 9 项 = schema 全集）——这个 FAIL 与真实原因毫无关系。
- 内容: **守卫的锚点类型必须与被守卫对象的稳定属性匹配**：文档措辞是会被正常改写的东西，锚在措辞上的守卫会被文档的一次正常调整打断——守卫自己成了漂移源。要按**形态/结构**定位（枚举的唯一书写形态 `` `token`(说明) ``、章节号 `## 5.1`、字段名），并让**锚点失效与内容漂移报不同的错**：前者说「判据锚点失效，须修文档结构」，后者说「枚举集合不一致」——两者修法完全不同，混报会把人引到错的方向。形态锚还必须挑**唯一**形态：反引号内含括号的写法（`not_tested(端点不可见)`）是状态词不是 reason 枚举，混进来就把状态词当枚举项（实测 §5.1 内该形态 0 处）。
- 落点: `verify_consistency.check_reason_enum`（C11，形态锚 + 锚点失效单独报错）；`test_verify_consistency._c11`（双向注入：schema 多一项 + §5.1 少一项，断言形态锚真的会报）
- 状态: 已合并

### 2026-10-27 文档承诺「这么写就能 X」是假的 → 门禁把「照文档做」判成违规

- 类型: 坑
- 场景: SKILL.md §5.1 明文写「上列枚举是**推荐写法**（写出来的直接可归类）」。实测 `classify_untested_reason` 对 schema 的 9 个推荐字面值：**8 个落 `unknown`**（只有 `out_of_scope` 命中）。agent 严格照文档写标准 reason 值 → S33 判「无法归类」→ WARN 指向一个**完全正确**的写法；而写自然语言（「缺登录态」「主机不可达」）反而 100% 能过。
- 内容: 文档向 agent 承诺的「写法」必须有机器判据兑现，否则门禁把「照文档做」判成违规，agent 只会去猜文档想要什么——这比缺功能更坏（它会开始写规避门禁的话）。配套三条：①契约型取值走**独立通道**优先匹配（整词边界 `(?<![A-Za-z0-9_])lit(?![A-Za-z0-9_])`），不被词表猜出来的意思覆盖——`not_automated` 含「未执行」会被 deferred 抢走，但契约定义它是「工具未集成」（两者对复测的指令不同：前者须补工具，后者须补测）；②字面值→桶的映射**单点定义**（`ledgerlib.REASON_ENUM_BUCKET`），判据核验它与 schema 一致；③承诺句与实现的差距是**门禁自身的设计缺陷**，不是数据脏——别用「让 agent 改写法」绕过。
- 落点: `ledgerlib.REASON_ENUM_BUCKET` + `classify_untested_reason` 的⓪号通道（`_re_enum_hit` 整词边界）；`verify_consistency.check_reason_enum_classifiable`（C18）；`test_ledgerlib.py` 新增 18 条枚举断言（逐条静态写，不用 for 循环——C13 按 AST 数调用节点，循环内只算 1 个而实跑 N 次）
- 状态: 已合并

### 共享浏览器实例的多会话污染会伪造出「本资产的端点与 Cookie」

- 类型: 坑 / 方法论
- 场景: 同一 SecBrowser-Agent 实例被多个任务共用时，B 阶段 `browser.extractEndpoints` 返回 15 条端点里混进 `site.example.com`、`aidoc-console.site2.example.com`、`account.site2.example.com` 的 `/api/findocx/...`；`extractParams` 返回 `sourceToken` 等参数其实来自无关站点；`agent.reconSummary` 报 111 个 Cookie（含 `JSESSIONID`、`le-shop-track-*`），全部不是目标域的。更隐蔽的是 `browser.eval` 做跨域 fetch 取 CORS 可读性证据时，回读 `location.origin` 才发现当前页已被切到 `site3.example.com`——若不看 origin，会把「第三方页面能读到响应」误记成「同站测试」。
- 内容: **B 阶段的所有枚举产物必须按 host 归属过滤后才能进 CP1/CP2 与预判清单**：`extractEndpoints` 的 templateUrl 不带 host，须用 `sampleReqId` 回 `packetDetail` 取真实 URL；`extractParams` 不带来源包 id 时不得当作本资产参数。取证型 `browser.eval` 一律把 `location.origin` 一起回读并写进证据；共享实例下的 Cookie 属性结论（`cookie-attributes`）不可出具，标 `need_credential` 并用单会话复核。反向利用：跨站 origin 恰好能证明 CORS 对**任意** Origin 反射，比刻意伪造 Origin 头更硬——但要显式写明「页面位于第三方 Origin」这一事实，不能含糊带过。
- 落点: `sec-workflow` §5.3 防幻觉（枚举产物归属）/ §1.1b CP1 对象枚举；`secbrowser-agent` `browser.extractEndpoints` / `browser.extractParams` / `agent.reconSummary` 的消费口径
- 状态: 待合并
- 消费记录: 无登录单域名首测按本条纪律执行——不采信 `extractEndpoints` / `reconSummary` 的跨站产物，端点清单只取目标域页面链接、表单与响应体线索；`browser.eval` 回读 `location.href` 与 `document.title` 后才出 XSS 结论；Cookie 属性在干净会话重放后由 `packetDetail` 的 `Set-Cookie` 单独取证。合并时把「按 host 过滤」从枚举层扩到证据导出层（见下条）。

### 证据导出用 `since` 而非 `sessionId` 会把别的项目请求算进本资产证据量

- 类型: 坑
- 场景: 多任务共用实例时收尾 `evidence.export {format:"json", since:N}` 导出 575 条，仅 56 条属于目标域，其余分属 7 个外部会话戳；且本任务中途被切走 session，后续请求被打上别的会话戳，改用 `sessionId` 过滤反而漏自己的包。
- 内容: **`since` 只按 reqId 下界取、不按会话戳隔离**，两种过滤各有盲区，不能二选一。正确顺序是：全量导出 → 按 `fpLine` host 过滤落盘为台账消费的 `evidence.json` → 全量原始导出移入 `raw/` 子目录（校验脚本只扫根目录 `*.json`）→ 重新 `agent.setSession` 重放关键结论端点产出同会话指纹 → 再跑 D1/D2/D4。「导出条数」不等于「本资产证据量」，跨会话混包会让覆盖率声明虚高。
- 落点: `secbrowser-agent/references/known-issues.md` #31（工具坑）；`sec-workflow` §5.0 证据导出落盘约定（E13）的 host 过滤前置
- 状态: 已合并

### 续测开场必须先核对标签归属：共享实例的上轮页面与登录态不会等你

- 类型: 坑 / 方法论
- 场景: 上轮把浏览器停在目标 SSO 人机验证页并暂停等用户登录，用户回复「继续」后 `agent.status.currentUrl` 变成 `https://www.edu.example.com/...`，`browser.listTabs` 只剩两个无关站点标签；`agent.reconSummary` 报 `session:true`、125 个 Cookie（联想商城、vulbox、百度统计等），全是别的会话。若直接按「用户已登录」去打 `/user/info`、`/order/*`，产出的 401/302 会被误记成目标鉴权结论。
- 内容: **跨轮恢复的第一动作不是发业务请求，而是核对上下文归属**：① `browser.listTabs` 看上轮标签是否还在、当前 active 是谁；② `browser.newTab {active:true,title:"<项目>-<用途>"}` 开本轮专属标签，后续每个 `navigate`/`getDom`/`eval`/`screenshot`/`cookie.list`/`packetList` **显式带 `tabId`**，不依赖全局激活态（否则会串到别的任务页面）；③ `browser.switchTab` 把用户可见窗口切到本轮标签；④ 登录态判定**必须按域过滤** `cookie.list {"domain":"<目标根域>","tabId":N}`，`reconSummary.session:true` 是全局布尔、不能当目标域登录态；⑤ 只出现 WAF 挑战 Cookie（`sl-session`/`sl_jwt_session`/`sl-challenge-server`）而无业务会话 Cookie，判定「验证已过、业务未登录」，不得据此外推认证态结论。打开登录界面前先确认真实落点：SSO 根路径 404 且公开页面文本显示登录为首页弹层时，应把 `www` 首页而非 SSO 根渲染给用户。
- 落点: `secbrowser-agent` §3.1 标签模型 / §13 人机协作开局前置检查；`sec-workflow` §5.3 防幻觉（枚举产物归属）/ §1.1b CP3 账户态前置检查
- 状态: 待合并
