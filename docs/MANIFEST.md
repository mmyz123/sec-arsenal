# 发布清单与合规说明

## 打包范围

| 类别 | 数量 | 说明 |
|---|---|---|
| 工作流核心 skill | 9 | sec-workflow / secbrowser-agent / secdroid / sec-recon / sec-fingerprint / sec-toolbox / sec-report / non-web-targets-methodology / security-sentinel-skill |
| 专项 playbook | 53 | §3.2 E 列全部，逐个核对存在 |
| 辅助 skill | 26 | 方法论、安卓子项、报告与工具辅助 |
| 专家 | 1 | vuln-hunter |
| 外部项目源码 | 4 | reconbot / VulnShot / SecDroid / SecBrowser（只源码） |

## 明确排除

- 真实测试台账目录（含各 SRC 的 findings / evidence / 报告）
- 本机用户目录与绝对路径
- 所有 `*.bak-*` 备份文件（历史数据曾借备份二次泄露）
- 编译产物：`bin/`、`obj/`、`publish/`、`*.dll`、`*.exe`、`*.pdb`、缓存目录
- 专有许可或含「禁止分发」声明的无关 skill
- 4.x GB 的浏览器运行时二进制（GitHub 单文件上限 100 MB；用户按源码自行构建）

## 脱敏处理

发布副本经脚本清洗（原件未改动）：

- 本机用户路径 → `<USERPROFILE>` 占位符（安装器写回实际路径）
- 真实客户根域 → `example.com` / `corp.example.com` 等占位域
- 真实用户 ID → 测试值
- 真实 SRC 名称 → `SRC-A` 等匿名标识
- 实战结论中的具体资产形态与规模 → 泛化描述
- 与工作流纪律冲突的激进取样参数 → 检测模式

`verify_package.py` 复查残留：本机路径、真实域、真实 SRC 名、真实 ID、API key、私钥、明文密码均应为 0 命中。

## 许可状态

| 组件 | 许可 |
|---|---|
| 本聚合仓库的编排、脚本、文档与自写 skill | MIT（见根目录 `../LICENSE`，适用范围以该文件为准） |
| reconbot | MIT（见 `../apps/reconbot/LICENSE`，署名 SecDroid 与原版一致） |
| SecBrowser / SecDroid / VulnShot | MIT（各目录内附 LICENSE）；构建产物与第三方依赖不在本仓库 |
| 外部 skill / playbook | 逐项见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)；未标注许可者按原作者权利保留，不因聚合重新授权 |

第三方组件的权利声明集中在 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。若某组件的权利人要求下架，请通过 [SECURITY.md](../SECURITY.md) 的联系方式提出，将立即移除。

## 安装后的行为

安装器只复制文本资产与源码，不执行任何对目标的扫描，也不下载第三方工具。所有测试动作由专家在运行时按授权范围与红线纪律执行。

安装器支持本地目录、本地 zip 与 GitHub Release 三种来源；安装时自动注册专家并把 `<USERPROFILE>` 写回本机路径；安装清单 `~/.workbuddy/sec-arsenal-install.json` 记录本次新增的目录，卸载时只删除这些目录并保留用户已有内容。`tools/doctor.py` 提供跨平台的安装后自检，`tools/pack.py` 生成带 SHA256 校验和的发布 zip。
