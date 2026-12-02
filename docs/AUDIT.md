# 合规体检结论（发布前审查）

审查日期：2026-11-29
审查对象：本地全套安全工作流 skill、专家包、外部工具项目源码

## 总结

**原始资料不能直接 push 到公开仓库。** 存在阻断级问题；当前发布副本已完成脱敏与门禁校验（skills / experts 分区 BLOCK=0），apps 分区需剔除测试样本数据后再发布。

## 阻断项与处理

| # | 问题 | 证据 | 处理 |
|---|---|---|---|
| 1 | 本机身份路径 | 用户主目录下的身份路径约 96 处 / 35 文件（VulnShot、secdroid、sec-toolbox、sec-report 等） | 替换为 `<USERPROFILE>`，安装器写回本机路径 |
| 2 | 真实客户根域白名单 | `redaction_policy.json` 等列出真实客户根域 | 替换为 `example.com` 系列占位域 |
| 3 | 真实资产拓扑与测试结论 | secbrowser-agent SKILL.md 及 3 份备份，含真实子域、 bundle 泄露、UAT 后端拓扑 | 脱敏为占位域；删除全部 159 份 `.bak-*` 备份 |
| 4 | 真实用户 ID | `userId=<11 位真实数字>` 类明文值 | 替换为测试值 |
| 5 | 真实 SRC 名称与实战台账 | sec-report、vulbox-report 评级材料；field_findings.md 实战条目 | 脱敏为 `SRC-A` 等匿名标识；泛化具体资产规模 |
| 6 | 禁止分发许可 | `xlsx`（专有许可）、`pentest-findings-report`（禁止分发） | 不纳入打包范围 |
| 7 | 与工作流纪律冲突的激进参数 | hexstrike 示例的 sqlmap `--level 5 --risk 3 --threads 10` | 改为检测模式 |

## 扫描结果

- 凭据：未发现真实 API key / token / 密码 / Bearer 值（命中项均为占位符或文档示例）。
- 台账证据：打包范围内未发现 findings.md / ledger.json / evidence_* 等真实测试台账（原资料中不存在于 skill 目录）。
- 危险代码：未发现免杀、后门、真实爆破字典或绕过授权的指令；红线与检测模式纪律完整。
- 许可：四个 app 各有 MIT LICENSE；自写 skill 适用仓库根 MIT；外部 skill 逐项状态见 THIRD_PARTY_NOTICES.md，未声明许可者按原作者权利保留。

## 发布门禁

`tools/verify_release.py` 检查 BLOCK 模式（本机 UID、真实域、真实 SRC、真实 ID、API key、私钥）与 JSON 完整性：

- `skills/`：BLOCK 0、JSON 全部通过
- `experts/`：BLOCK 0、JSON 1/1 通过
- `apps/`：已剔除 SecDroid 的 data/benchmarks/resources 测试样本目录，并对 SecBrowser 源码做路径与客户域脱敏，BLOCK 0、JSON 29/29 通过（剩余 1 条 WARN 为测试代码里的 password 示例，非真实凭据）

## 仍需使用者自行处理

1. 外部二进制不随仓库分发：SecBrowser-Agent.exe（按源码自行构建）、ReconBot、adb/frida/MuMu、C:\Tools 下的 CLI 工具。
2. `<SECBROWSER_DIR>` 等占位符需按本机路径配置。
3. 若目标授权范围涉及真实客户，请将占位域替换为自己的授权域——不要沿用示例值。
