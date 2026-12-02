# 第三方权利声明

本仓库是聚合与脱敏分发，不构成对第三方组件的重新授权。各组件权利归原作者或权利人所有。

## 本仓库原创部分（MIT）

以下由本仓库作者原创或随仓库一并提供，适用根目录 [LICENSE](../LICENSE) 的 MIT 许可：

- 安装器（`install.ps1` / `install.sh` / `安装.bat`）、适配与校验脚本（`tools/`）、统一 Python 包（`src/secars/`）、编排配置、文档与示例
- `apps/SecBrowser`、`apps/SecDroid`、`apps/VulnShot` 的源码（各目录内附 LICENSE）
- `skills/`、`experts/` 下由本仓库原创的 skill / playbook

## 第三方组件

| 组件 | 来源 / 署名 | 许可状态 | 说明 |
|---|---|---|---|
| reconbot | `apps/reconbot/LICENSE` 署名 SecDroid，与 `pyproject.toml` 的 authors 及原版一致 | MIT | 保留原署名，见 `apps/reconbot/LICENSE` |
| owasp-zap-security-scanner-agent、snyk-vulnerability-scanner-agent | `github.com/1991513ccie-png/skills` | MIT | 上游已核实为 MIT |
| awesome-pentest | 基于 `enaqx/awesome-pentest`（`tips.md` 署名） | 声明 MIT-0 | 上游现存但无 LICENSE 文件，按原声明保留 |
| security-sentinel-skill | Georges Andronescu（随附 `LICENSE.md`） | MIT | 原许可文本随附 |
| nexus-security-auditor | frontmatter homepage 指向 `github.com/Shuwanito/SkillsMP` | **上游未标注许可** | 默认保留所有权利；本仓库仅做脱敏聚合，不主张再授权 |
| phantom-attack | `author: QClaw Security Research Team`；原始 POC 作者 Fhooker | **无明确许可声明** | 同上 |
| 其余 skill / playbook | 多数为本仓库原创，少数来源不明 | 原创部分见上节；其余按原作者权利保留 | 逐项核对见 [MANIFEST.md](MANIFEST.md) |

对上游未标注许可的组件（`nexus-security-auditor`、`phantom-attack`），本仓库仅做脱敏与聚合分发，不因聚合行为取得或主张任何授权；权利人可随时按下述通道要求移除。

## 外部依赖

外部安全工具与浏览器运行时二进制（SecBrowser CEF、adb、frida-server、MuMu 等）**不在本仓库**，由使用者按各自许可自行获取。本项目的安装器不会自动下载这些二进制。

## 下架请求

若某组件的权利人要求下架，请按 [SECURITY.md](../SECURITY.md) 的联系方式提出，将立即移除。打包范围与脱敏处理细节见 [MANIFEST.md](MANIFEST.md)。
