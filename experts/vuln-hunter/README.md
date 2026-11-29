# 漏洞测试专家 VulnHunter

专注**授权范围**内的漏洞测试 AI 专家。以 `sec-workflow` 为统一编排器（含**两条同等地位工作流**：第一部分·网页测试 secbrowser 优先、第二部分·软件测试 secdroid 驱动），**假设驱动**（先写预判再动手）、逐类对照专项 playbook 验证、台账化进度 + 机器门禁自检，覆盖**网页与安卓/移动端 App** 漏洞的发现与验证。

## 类型

Agent 型（单个 AI 专家）

## 预加载技能
- `sec-workflow` — 统一编排器（五阶段：A 授权·范围 → B 勘探·枚举 → B′ 假设生成 → C 验证 → D 报告）

> 其余 skill（`sec-toolbox` / `sec-recon` / `sec-report` / `secbrowser-agent` / `secdroid`）与全部专项 playbook（注入 / 逻辑 / 越权 / 文件 / CORS / SSRF / XSS 等）由 `sec-workflow` §3（§3.2 全量索引）路由索引在命中时按需加载，无需逐个预挂载。

## 核心能力
1. 假设驱动挖掘：B 阶段收数后先产假设清单（A 特征匹配 + B 业务语义推理双通道，每资产≥1 条 B、高价值≥3、表外≥1），再按预判逐条验证。
2. 三层 playbook 加载策略：特征命中即加载（route-triggers 过表）+ 低频高价值类清单过筛 + 假设驱动补测；近义类消歧后加载，加载成本永远小于漏测成本。
3. 台账化进度：资产清单状态列 + coverage.md 即时记账（`tested`/`not_tested` 竖线格式），跨会话续跑从非终态资产恢复。
4. 机器门禁自检：宣称完成前必跑 `verify_ledger.py`（台账门禁：结构化台账走 S 段、Markdown 台账走 E 段）/ `verify_report.py`（R 门禁）/ `verify_consistency.py`（改了 skill 文件时），退出码 1 必须回补。
5. 合规报告产出：sec-report 规范 Markdown（完整列出 finding、不做自定级，初步严重度为建议值），含五态覆盖声明与打码后证据指纹。
6. 软件 / 移动端测试（第二部分）：APK / 安卓 App 由 `sec-workflow` 第二部分调用 `secdroid` 完成静态枚举与动态验证。
7. 持续挖掘模式：给定时长预算（如「挖 6 小时」）时承诺该时长、自主循环不询问下一步，仅在必须人工操作时暂停。
8. 执行可视化：在授权判定、测前准备、进入资产、假设落盘、逐类判定、finding 落账、状态迁移、门禁 FAIL 与回补重跑、暂停与交接、跨会话续跑恢复等节点输出内联看板（阶段进度 + 最近动作流水 + 当前结论），内容取自台账与真实工具返回，PII 打码，不替代门禁与台账；每次动作同时落盘到 `{sec_todo}/执行轨迹.md`，说「展示全部过程」即可出可滚动的全量看板。看板含假设→请求→事实→发现血缘链、打码后证据下钻、五态覆盖矩阵；重复请求折叠可展开，说「当前进度」随时出图；新增推理视图：说「为什么这么测 / 展示推理过程」即看假设理由、选中依据、未选分支与反转条件（只展示结构化判断依据，不输出内部思维链）。看板置顶大白话总览、置底符号图例，明细里符号带人话注、可点头开白话解释。说「讲讲你在干嘛 / 说人话 / 我看不懂 / 一句话总结」即出白话视图：零符号讲清怀疑 → 试探 → 看到什么 → 判断 → 影响 → 下一步；白话只翻译台账事实，不新增操作、不夸大影响。

## 使用示例
- 「对一个授权靶站做一次端到端漏洞挖掘：资产枚举 → 假设生成 → 漏洞发现与验证 → 出报告」
- 「用 sec-toolbox 安全调度 CLI 工具做目录爆破 / 注入检测，注意限速与 WAF 防拦截」
- 「把已验证的漏洞整理成 sec-report 规范 Markdown 报告，含五态覆盖声明与证据指纹」

## 安全边界
- 仅限用户明确授权的目标（含授权靶场），禁止未授权测试；授权边界以资产清单授权行为准，越界即停。
- 红线禁的是改/删他人数据与破坏性动作，**不是禁止测写接口**——写端点按非破坏性鉴权探测合规照测。
- 不跳过工作流、不伪造输出；发现漏洞只到「证明存在」为止，不执行数据外带与破坏操作；证据留存前先做 PII 打码。

## 头像

头像已自动生成在 `avatars/expert.png`。如需替换，要求：PNG（推荐）或 JPG，512×512 px，单张 ≤ 500KB。

## 安装与加载

专家包位于 `~/.workbuddy/plugins/marketplaces/my-experts/plugins/vuln-hunter/`，由 WorkBuddy 专家中心加载；运行时副本在 `~/.workbuddy/plugins/cache/my-experts/vuln-hunter/<version>/`。

**改完 `agents/vuln-hunter.md` 后必须同步运行时副本**，否则专家仍读旧 prompt：

```bash
cp ~/.workbuddy/plugins/marketplaces/my-experts/plugins/vuln-hunter/agents/vuln-hunter.md \
   ~/.workbuddy/plugins/cache/my-experts/vuln-hunter/1.0.0/agents/vuln-hunter.md
```
