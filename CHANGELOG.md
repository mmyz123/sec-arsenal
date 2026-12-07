# 变更记录

本文件记录仓库层面的重要变化。单个 skill 的方法论细节留在各自的 `SKILL.md`，不在这里重复。

## Unreleased

- **新增 S40 类级归因门禁**：`—`/表外/空/非规范 id 都算未归因（与 `hyp_hitrate` 口径一致）。某类 ≥2 条 finding 且全部未归因 → WARN（最强模式 → FAIL）；未归因占比 >50% 且 ≥5 条 → WARN；单条探索性命中合法。此前 S19 把 `—` 当完全合法出口，靶场两份台账召回率同为 100% 却归因形态差 6 倍（47% vs 8%），门禁区分不了——真实目标无真值表时，假设覆盖是唯一能自证的入口。类别归一表下沉 `ledgerlib`，`hyp_hitrate` 与门禁共用同一份。

- **最强模式判据加第二层（实质层）**：S39 原先只验「落点形态合规」，四行同写一个 `req#40` 就能全过——门禁退化成一次填表。现要求每维落点指向**该维度真正产出的那类实体**且实体在台账内真实存在：多视角→≥2 个真实假设编号、全量端点→台账内真实 `req#`（比对时排除 `strongest` 段自身，否则自证通过）、模式扩散→已确认 `F-NNN` 或另一台 host、对抗证伪→一条 `refuted` 假设或 finding。另加「同一编号被 ≥3 维共用 → WARN」。新增 `strong_has_anchor` / `_strong_dim_check` / `strong_dim_anchor_conflicts` 三个原语，配套 6 条注入用例（235 项）。
- 修复 S39 报错文案与实现矛盾：文案称「假设编号/finding 号也算落点」，判据却只认 `req#`/指纹（`hyp_has_action_anchor` 是 S27 的「测试动作痕」口径，本不该扩展）。改为 S39 专用 `strong_has_anchor`，S27 语义不动。
- **新增「最强模式」（不计成本）**：`sec-workflow` §5.7 定义四维深度要求（多视角独立假设 / 全量端点台账 / 模式扩散 / 多轮对抗证伪），由新判据 **S39** 机检；`init_ledger.py --strongest` 可直接生成带该段的骨架，`[最强模式]` 段头标记可被导入器读回。核心是"换维度优于同维堆量"——把同一端点多测五十遍在台账上与只测一遍完全同形，故四维缺一即判 FAIL。
- 修复 C8 把文件名令牌（`evidence.json` / `capture.ps1`）误判成 secbrowser 不存在方法：首段撞命名空间的文件名不再算方法引用，并补正反两条回归用例（真方法名仍须被抓，防白名单把判据放空）。
- 修复两处测试夹具依赖发布版脱敏策略的旧内容（C22 与 `redact_hosts` 用例写死已移除的客户根域），改为从 `redaction_policy.json` 反推，策略变化不再让用例误红。
- 新增根级 `AGENTS.md` / `CLAUDE.md` / `GEMINI.md`，给使用本仓库的 Agent 提供统一入口。
- 新增机器可读 `registry.json` 与 `tools/build_registry.py`；`SKILLS.md` 保持人工真相源，安装器同步携带索引，CI 校验索引与磁盘零差异。
- `CONTRIBUTING.md` / `SECURITY.md` 移到根级以便 GitHub 识别；新增 `CODE_OF_CONDUCT.md`。
- 新增 `requirements-dev.txt` 与 `.pre-commit-config.yaml`，把测试依赖与提交前门禁固化；CI 改为读取依赖清单。
- 新增 `examples/` 最小示例。
- 统一 CI：合规门禁、打包检查、三个 Python 测试套与 SecBrowser C# 构建；修复源码整合遗留的 shim 回归、缺失资产与 `capture.ps1` 编码问题。

## v1.5.0 — 仓库目录整理

- 按主流开源仓库规范整理目录：文档收进 `docs/`，测试索引收进 `tests/`，补 Issue 模板与第三方权利声明。

## v1.4.0 — 公共基座接线

- 八处兼容层改为转发到 `src/secars/core/`，消除“基座是孤儿代码”的假整合。

## v1.3.0 — 源码级整合

- 建立 `src/secars` 公共基座与领域门面，按源码而非仅目录层面重组四个 app。

## v1.2.0 — 统一安装布局

- 引入 `~/sec-arsenal/` 统一根目录与 `secars` 布局管理 CLI，Agent 目录只放链接。

## v1.1.2 — 功能目录与上手入口

- 新增 `SKILLS.md` 功能目录与三步上手说明。

## v1.1.1

- 修复安装器在部分环境下的路径与解码问题。

## v1.1.0 — cross-agent support

- `tools/adapt.py` 支持九类 Agent 的安装与适配。

## v1.0.0

- 首次公开发布：skills、漏洞测试专家、四个执行底座与发布门禁。
