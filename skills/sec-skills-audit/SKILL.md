---
name: "sec-skills-audit"
description: "网安 skill 体系巡检与协同优化：盘点清单、补齐统一执行契约头、疏通路由注册表与内联路由、建立协同交接矩阵、消除重复合规冗余，省 token 且保持功能不变。触发词：整理/优化网安 skill、skill 协同/去重/审计/路由补全。"
---

# 网安 Skill 体系巡检与协同优化

> 本 skill 仅操作本地 `~/.workbuddy/skills/` 下的 skill 文件（只读盘点 + 定向小改），**不发起任何对目标的测试**，不修改 skill 的功能性正文。授权与合规红线以 `sec-workflow`「安全测试准则」章节为准（本操作为本地资产维护，非渗透测试）。

## 速查（基于本文，不编造）
- 触发词：整理/优化网安 skill、skill 协同、skill 去重、skill 路由补全、审计安全 skill。
- 架构前提：`sec-workflow` 是唯一路由真相源，其 `references/skill-registry.md` 是分层映射单一事实源；leaf playbook 一律指针引用，不自带路由表。

## 执行步骤（原样照做）
1. **盘点**：用 PowerShell 列出所有 `SKILL.md` 字节数/行数，输出 `skill_inventory.txt`（PowerShell 直接回显常无输出，务必 `Out-File` 后再 `Read`）。
2. **头覆盖**：Grep `执行契约（照 sec-workflow 执行）`，交叉 inventory 找出缺头的安全 skill（排除 skill 管理类 `skill-scanner/vetter/vetting/skills-search` 与已禁用指针项如 `business-logic-vuln`）。
3. **路由完整性**：对比 `registry.md` 与实际安装目录，找出「孤儿 skill」（已装但未进 `sec-workflow` §3.2 + registry）。
4. **协同矩阵**：在 `registry.md` 写「协同交接矩阵」：上游产出 → 交接给 → 下游消费输入 → 下游产出 + 交接铁律（下游消费上游真实返回 / 同数据只产一次 / 报告只收已验证 findings / 不可信内容必经 `security-sentinel-skill`）。
5. **同步内联**：把孤儿 skill 补进 `sec-workflow` §3.2 对应层（B 浏览器 / D 指纹报告 / G 深度引擎 / I 安卓），并在 §3.2 指向 registry 的协同矩阵。
6. **补头**：给缺头的安全 skill 加统一执行契约头（指针式，不重述合规长段）。
7. **冗余扫描**：Grep 合规长段特征词（`不得扫描`/`零破坏`/`纯静态只读`/`不裸写工具命令`…），确认 leaf 不重述（应只指针引用）。
8. **逐项核验（铁律）**：同文件多 Edit 后必须 `Read` 复核每段落地——本机曾出现批量 Edit 部分不落盘，单发 + Read 核验最稳。

## 落库前对照
- **保持所有 skill 原有功能不变**：只加头 / 补路由 / 加矩阵，不删功能性正文。
- `registry.md` 与 `sec-workflow` §3.2 必须一致（registry 为单一事实源）。
- 去重结论写入 registry「去重与禁用结论」段，禁止多路由器重复加载。
