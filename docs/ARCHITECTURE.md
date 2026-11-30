# SecArsenal 组件关系与调用链

这份文档回答一个问题：**88 个 skill、1 个专家、4 个 app、一堆外部工具，它们到底怎么串起来的？**

## 一句话总览

`vuln-hunter` 专家是**大脑**，`sec-workflow` 是**中枢神经**，skills 是**方法论与路由表**，4 个 app 是**手脚**，外部 CLI 是**备用工具**。统一布局把它们装进一个 `~/sec-arsenal/`，你只需要对 Agent 说人话。

## 分层

| 层 | 组件 | 角色 |
|---|---|---|
| 交互层 | `vuln-hunter` 专家 | 听懂你的目标，把过程可视化给你看（14 个出图节点、四种视图） |
| 编排层 | `sec-workflow` | 唯一总入口：先假设后动手，按目标类型分网页流 / 安卓流，调度下面所有层 |
| 方法层 | 88 个 skill | 53 个漏洞 playbook + 勘探/指纹/报告/工具箱方法论，见 `SKILLS.md` |
| 执行层 | SecBrowser / SecDroid | 网页流与安卓流的**唯一执行底座**，证据指纹从这里出 |
| 辅助层 | reconbot / VulnShot | 一次性资产枚举、证据截图标注 |
| 工具层 | sec-toolbox + 外部 CLI | 批量/离线侧能力（fuzz、爆破空间、本地解析），命中后必须回执行层复验 |
| 治理层 | verify_ledger / verify_report | 机检门禁，宣称完成前必须实跑 |

## 两条主工作流

```
网页流：sec-workflow → sec-recon(资产清单) → 假设生成
      → secbrowser-agent(RPC 抓包/改包/重放) + 对应 playbook
      → sec-report(评级/报告) → verify_report 门禁

安卓流：sec-workflow → secdroid(模拟器/UI/Frida/MITM) + android-* playbook
      → 证据落库 → sec-report → 门禁
```

非 Web 非安卓目标走 `non-web-targets-methodology`（云配置 / 容器 / IoT / 协议）。

## 四个 app 各管什么、怎么启动

| app | 场景 | 启动方式 |
|---|---|---|
| **SecBrowser** | 网页流唯一底座，RPC 端口 8890 | 按 `apps/SecBrowser/README.md` 构建 exe，由 `secbrowser-agent` skill 的 `launch.ps1` 拉起 |
| **SecDroid** | 安卓动态测试底座 | `secars start secdroid`（或 `python apps/SecDroid/start_server.py`） |
| **reconbot** | 一次性资产枚举 | `python -m reconbot`（参数见 `apps/reconbot/README.md`），产出喂给 `sec-recon` |
| **VulnShot** | 证据截图与标注 | 按 `apps/VulnShot/README.md`，由 `secbrowser-agent` 的截图流程调用 |

统一布局下这些源码都在 `~/sec-arsenal/apps/`，不需要分别找。外部二进制（SecBrowser CEF、adb、frida-server、MuMu）需自备，见 README「外部依赖」。

## 源码层整合：secars 统一包

四个 app 不只是放在一起，源码层也做了整合。`src/secars/` 是一套统一 Python 包：

| 位置 | 作用 |
|---|---|
| `src/secars/core/` | 公共基座，**唯一权威实现**：http（会话/重试）、ratelimit（限速/WAF 退避）、audit（异步审计）、log（通用日志）、vulnshot_log（轮转日志，保留原签名与 var/ 位置）、jsonio（BOM/全角容错）、severity（输出信封）、redact（PII 脱敏）、contract（报告/台账契约适配）、doctor（自检注册）、util（子进程/文件名/IP 工具）。不 import 任何具体项目 |
| `src/secars/recon.py` | reconbot 领域门面（懒加载，领域实现仍在 apps/） |
| `src/secars/shot.py` | VulnShot 领域门面 |
| `src/secars/droid.py` | SecDroid 领域门面（源码已从不完整状态补齐） |
| `src/secars/bridge/browser.py` | SecBrowser 的 JSON-RPC HTTP 桥接（C# 无法 import，只能走 8890 端口） |

**整合原则**：八处重复的公共实现（reconbot 的 http/rate_limiter/audit/util、VulnShot 的 jsonio/severity/redact/infra.log）已改为薄兼容层，全部转发到 `secars.core`；三个包的 `__init__.py` 会自动把 `src/` 加入搜索路径，源码树独立运行也能解析。领域专属代码（如 reconbot 报告生成，依赖其 config/constants）保留在 `apps/`，不强行抽入 core。原有 `python -m reconbot`、`vulnshot <script>`、`python start_server.py` 入口以及所有 skill 调用点不变；8 个兼容层共 51 个 API 符号逐一核对零丢失。

统一工具链 CLI（`secars-tool`，与布局管理器 `secars` 分开）：

```bash
secars-tool --version              # secars 1.5.0
secars-tool recon --help           # 资产枚举（reconbot）
secars-tool shot <script> [args]   # 证据截图标注（VulnShot）
secars-tool droid --help           # 安卓采集（SecDroid）
secars-tool browser status         # SecBrowser RPC 状态（需先启动浏览器）
```

SecBrowser 边界红线不变：只能通过 `browser.*` 桥接走 JSON-RPC，不得用 requests/curl 手写替代浏览器操作——那样没有指纹证据，不能入台账。

## 调用链：从一句话到一个 finding

1. 你说「对 example.com 做无登录测试」→ `vuln-hunter` 判定授权边界，画出第一张看板。
2. `sec-workflow` 加载 → 走 `sec-recon` 出资产清单（reconbot 执行枚举）。
3. 你/Expert 产出假设清单（特征匹配 A + 业务语义 B 双通道）。
4. 每条假设命中对应 playbook → playbook 内写死了执行口径（网页流走 secbrowser RPC，安卓流走 secdroid）。
5. 需要 CLI 能力时 → `sec-toolbox` 检测模式调度，命中只是**候选**。
6. 候选必须回 secbrowser 以登录态重放，取到 `fpLine` 指纹 → 才能写进台账。
7. `sec-report` 生成报告 → `verify_report.py` 门禁通过才算完成。
8. 全程轨迹落 `执行轨迹.md`，看板可切换摘要 / 全量 / 推理 / 白话四种视图。

## 统一布局的文件位置

```
~/sec-arsenal/                  唯一真相源，升级只动这里
├── skills/                    88 个 SKILL.md + SKILLS.md
├── experts/vuln-hunter/       专家包
├── apps/                      SecBrowser / SecDroid / VulnShot / reconbot（原实现）
├── src/secars/                统一 Python 包（core 公共基座 + 四领域门面 + browser 桥接）
├── tools/                     unified.py / adapt.py / doctor.py / pack.py
├── docs/                      架构 / 审计 / 清单 / 安全 / 贡献 / 第三方声明
├── tests/                     测试索引（各 app 测试跟着自己的包走）
├── bin/secars*                布局管理 CLI
├── bin/secars-tool*           统一工具链 CLI（recon/shot/droid/browser）
├── config.json                安装配置与外部工具路径
└── README.md / SKILLS.md / LICENSE（安装器依赖，留在根目录）

~/.workbuddy/skills/            只放 junction 链接 → ~/sec-arsenal/skills/*
~/.claude/skills/               同上（Claude Code）
~/.codex/skills/                同上（Codex CLI）
...其他 Agent 同理
```

**为什么用链接**：Agent 读 Skill 的标准目录各不相同，但内容只有一份。链接让每个 Agent 都在自己的标准位置看到完整 skill 库，升级时只改一处，不会产生多份漂移。卸载 `secars uninstall` 只删链接，统一根目录保留。

## 统一入口速查

```bash
secars status          # 所有组件位置、版本、链接状态
secars check           # 自检
secars list [关键词]   # 功能目录搜索
secars start secdroid  # 启动指定 app
secars uninstall       # 卸载（--purge 连根目录一起删）
```

VulnHunter 专家的完整可视化契约见 `experts/vuln-hunter/agents/vuln-hunter.md`。
