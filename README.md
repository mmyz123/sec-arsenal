# SecArsenal · 授权渗透测试工作流套件

一套漏洞挖掘工作流：编排 skill、53 个专项漏洞 playbook、浏览器/安卓执行底座、资产勘探与证据标注工具，以及一个「漏洞测试专家」Agent。基于 **Agent Skills 开放标准**，可安装到 WorkBuddy、Claude Code、Codex CLI、Gemini CLI、Cursor、GitHub Copilot、OpenCode 或任意使用 `~/.agents/skills/` 的 Agent。

> **仅限授权测试。** 使用者必须持有目标书面授权。本套件的所有红线、限速、打码与门禁纪律都是为了让测试停在授权边界内；请勿用于未授权目标。作者不对误用承担责任。

## 3 步上手

1. **装**：Windows 双击 `安装.bat` 选目标 Agent（回车默认 WorkBuddy）；或执行下面的[一条命令](#方式-b--一条命令在线安装)。macOS / Linux 用 `install.sh`。默认用**统一布局**：所有组件装进一个 `~/sec-arsenal/`，Agent 目录只放链接。
2. **验**：`secars status` 显示统一根目录与组件状态（macOS/Linux 先把 `~/sec-arsenal/bin` 加进 PATH）；`secars check` 跑详细自检。
3. **用**：重启 Agent，把任务和授权范围直接说出来——

   > 我持有对 `example.com` 的书面授权。按 sec-workflow 对该域名做一次无登录渗透测试：先列资产清单和假设，再逐条验证，把每一步过程可视化给我看。

   Agent 会自己加载需要的 skill。也可以直接点名：「用 IDOR playbook 测这个接口」「切到安卓流分析这个 APK」「把结果按 sec-report 格式出报告」。

装完想知道套件都能干什么 → 看 [SKILLS.md](SKILLS.md)；想搞清 skill / 专家 / 四个 app 之间怎么串 → 看 [架构说明](docs/ARCHITECTURE.md)。文档都收在 [docs/](docs/) 下。

## 包含什么

| 目录 | 内容 |
|---|---|
| `skills/` | 工作流 skill（编排、浏览器、安卓、勘探、指纹、工具箱、报告）+ 53 个专项 playbook + 方法论参考 |
| `experts/vuln-hunter/` | 「漏洞测试专家」Agent 定义（14 个可视化出图节点、四种视图） |
| `src/secars/` | 统一 Python 包：`core/` 公共基座 + 四领域门面 + 浏览器 JSON-RPC 桥接 |
| `apps/reconbot/` | 资产勘探器源码（Python） |
| `apps/VulnShot/` | 证据截图与标注工具源码（Python + PowerShell） |
| `apps/SecDroid/` | 安卓动态测试底座源码（Python） |
| `apps/SecBrowser/` | 浏览器自动化底座**源码**（C#/.NET，不含 CEF 二进制） |
| `tools/` | 跨 Agent 适配核心 `adapt.py`、安装自检 `doctor.py`、发布打包 `pack.py`、发布门禁 `verify_release.py` |
| `docs/` | 架构、发布清单、脱敏审计、第三方权利声明 |
| `tests/` | 测试索引（各 app 的测试跟着自己的包走） |
| `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` | 给 Agent 读的仓库入口：目录地图、红线与门禁 |
| `registry.json` / `examples/` | 机器可读功能索引，以及可直接复制的最小示例 |
| 根级治理文件 | `CONTRIBUTING.md`、`SECURITY.md`、`CODE_OF_CONDUCT.md`、`CHANGELOG.md` |

[SKILLS.md](SKILLS.md) 按使用阶段列出全部 88 个 skill 的「什么时候用」，是能力速查表。它留在根目录，因为安装器会把它一起复制到目标 Agent 的 skills 目录。[registry.json](registry.json) 是它的机器可读版本，由 `tools/build_registry.py` 生成并在 CI 中校验一致性。

## 两种测试模式

工作流有两种模式，按预算与目标价值选择；**两者共用同一套门禁**，区别只在深度要求。

| 模式 | 触发 | 深度要求 | 机检 |
|---|---|---|---|
| **常规** | 默认 | 按资产分级（轻量/标准/高价值）分配预算；`[x]` 前过双轨 + CP0–CP8 | 全部 S 段判据 |
| **最强**（不计成本） | 用户明确要求「不计 token/时间」「效果做到最强」 | 额外四维：多视角独立假设 / 全量端点台账 / 模式扩散 / 多轮对抗证伪，逐维落盘 | 额外 **S39** |

**最强模式的核心不是"测更久"，而是"换维度"。** 把同一端点测五十遍，与只测一遍在台账上完全同形，而真实收益近乎零——漏洞分布极不均匀，高危集中在钱/身份/流程/数据/执行链。四维按收益排序，缺任一维即「最强」名不副实（S39 判 FAIL）。

四维的落点必须指向**各自真正产出的那类实体**，而不是随便填一个能过形态的锚点：

| 维度 | 落点须引用 |
|---|---|
| 多视角独立假设 | 本资产假设表里真实存在的编号，且 ≥2 个不同编号 |
| 全量端点台账 | 台账内已入账的 `req#`（且矩阵有真实对象行） |
| 模式扩散 | 已确认的 `F-NNN`，或台账内另一台 host |
| 多轮对抗证伪 | 一条 `refuted` 的假设，或一个 finding |

四行同写一个 `req#40` 会被判「共用落点」——那正是"为过门禁而填"的形态。

```bash
# 建骨架时直接带最强模式段；--rounds 把时间预算兑现为目标轮次
python skills/sec-workflow/scripts/init_ledger.py <sec_todo> <host> --strongest
python skills/sec-workflow/scripts/init_ledger.py <sec_todo> <host> --rounds 8
```

启用后资产段头带 `[最强模式]`，段内有 `最强模式全量覆盖` 子段；`done` 须带可复核落点（`req#N`/严格指纹/假设编号/finding 号），`partial`/`not_tested` 须写阻在哪，标 `[x]` 时不得留 `not_tested` 维度。方法论见 `skills/sec-workflow/SKILL.md` §5.7。

**合规红线不因成本免费而解除**：最强模式的"全量"指**端点台账与假设组合的全量**，不是请求次数/流量的全量——零破坏、不窃取、不 DoS、不越界逐条照旧。
**时间可以直接换效果**：最强模式把轮次作为投入的显式载体——段头 `[最强模式:R8]` 是目标轮次（默认 45 分钟/轮），每行带 `round`，R2 起必须相对前轮带出新推翻/新扩散/新假设（S39 轮间判据：逐字复写 → FAIL，有变但无新增 → WARN，写明「收敛」→ PASS）。**测到饱和就写收敛**——判据刻意只对逐字复写判 FAIL，就是为了不逼人编证据换绿。原版是一次性检查，花 2 小时和 6 小时在台账上完全同形；现在时间通过轮次变成可记录、可判据的东西。时间耗尽而轮次未达标写交接摘要，不标 `[x]`。

**效果度量的两个读数必须并看**：`score_range.py` 的召回率回答「测到没有」，`hyp_hitrate.py` 的假设覆盖回答「想没想到」。靶场实测两份台账召回率同为 100%（39/39），但旧台账 36 条 finding 里 17 条（47%）归因栏写 `—`、四类整类无假设；补假设后降到 3/39，仍有 1 类整类未归因。**S40 把「未归因命中」从读数变成门禁**：某类 ≥2 条 finding 且全部未归因 → WARN（最强模式 → FAIL），未归因占比 >50% → WARN；单条探索性命中仍合法。真实目标没有真值表，假设覆盖是唯一能自证的归因入口。

## 支持的 Agent

| `-Agent` / `--agent` | 安装位置 | 专家形式 |
|---|---|---|
| `workbuddy`（默认） | `~/.workbuddy/skills/` | 专家包，自动注册到专家中心 |
| `claude` | `~/.claude/skills/` | `~/.claude/agents/vuln-hunter.md` 子 Agent + `CLAUDE.md` |
| `codex` | `~/.codex/skills/` | `vuln-hunter/SKILL.md` + `AGENTS.md` |
| `gemini` | `~/.gemini/skills/` | `vuln-hunter/SKILL.md` + `GEMINI.md` |
| `cursor` | `~/.cursor/skills/` | `vuln-hunter/SKILL.md` + `.cursor/rules/*.mdc` |
| `copilot` | `~/.copilot/skills/` | `vuln-hunter/SKILL.md` + `copilot-instructions.md` |
| `opencode` | `~/.config/opencode/skills/` | `vuln-hunter/SKILL.md` + `AGENTS.md` |
| `agents` | `~/.agents/skills/` | 开放标准通用目录 + `AGENTS.md` |
| `auto` | 自动探测已存在的 Agent 目录 | 取第一个命中的 |

88 个 skill 是标准 `SKILL.md`，在以上所有 Agent 中通用；专家提示词会按目标格式转换，且带有可视化降级说明（无 `show_widget` 时用 Markdown 表格输出同样的看板）。

## 安装

### 方式 A · 双击安装（最简单）

下载仓库 ZIP 解压 → 双击 **`安装.bat`** → 选择目标 Agent（直接回车 = WorkBuddy）→ 重启 Agent。不需要 GitHub、不需要网络。

### 方式 B · 一条命令在线安装

Windows PowerShell：

```powershell
# WorkBuddy（默认）
iex "& { $(irm https://raw.githubusercontent.com/mmyz123/sec-arsenal/main/install.ps1) } -Repo 'mmyz123/sec-arsenal'"

# 其他 Agent：加 -Agent 即可
iex "& { $(irm https://raw.githubusercontent.com/mmyz123/sec-arsenal/main/install.ps1) } -Agent claude -Repo 'mmyz123/sec-arsenal'"
iex "& { $(irm https://raw.githubusercontent.com/mmyz123/sec-arsenal/main/install.ps1) } -Agent codex -Repo 'mmyz123/sec-arsenal'"
```

macOS / Linux：

```bash
curl -fsSL https://raw.githubusercontent.com/mmyz123/sec-arsenal/main/install.sh | bash -s -- --agent claude --repo mmyz123/sec-arsenal
```

### 方式 C · 本地仓库安装

```powershell
.\install.ps1 -Agent workbuddy            # Windows
.\install.ps1 -Agent claude               # 装到 Claude Code
```

```bash
chmod +x install.sh && ./install.sh --agent codex       # macOS / Linux
./install.sh --agent auto                                # 自动探测
```

跨 Agent 安装需要先有 Python 3；安装器会探测可用的解释器（并跳过 Microsoft Store 的重定向占位符）。

### 两种布局

| 布局 | 命令 | 产物 |
|---|---|---|
| **unified**（默认） | 默认，或 `-Layout unified` / `--layout unified` | 所有资产进 `~/sec-arsenal/`（skills/experts/apps/tools/docs），Agent 目录放 junction 链接指向它，附 `secars` 统一入口 |
| classic | `-Layout classic` / `--layout classic` | 传统形态：skill 复制进 Agent 目录、专家进插件目录、各自独立 |

统一布局下，升级只改 `~/sec-arsenal/` 一份，所有 Agent 立即同步；卸载 `secars uninstall` 只删链接，不动统一根目录（加 `--purge` 才删）；`secars status` 一眼看到所有组件位置与状态。

`~/sec-arsenal/bin/` 下的 `secars.cmd` / `secars.ps1`（Windows）、`secars`（macOS/Linux）是统一入口，加入 PATH 后即可在任意目录运行：

```bash
secars status          # 组件位置、版本、链接状态
secars check           # 详细自检
secars list [关键词]   # 功能目录，可搜索
secars start secdroid  # 启动 SecDroid 服务
secars uninstall       # 卸载（保留统一根目录）
```

四个 app 在源码层也整合进统一 Python 包 `src/secars/`：重复的公共实现（HTTP、限速、审计/日志、JSON、脱敏、工具函数）已收敛到 `secars.core` 单一权威实现，原路径保留为薄兼容层；领域代码走门面，SecBrowser 走 JSON-RPC 桥接。所有原入口与 skill 调用点不变。`bin/secars-tool*`（Windows/macOS/Linux）是统一工具链 CLI：

```bash
secars-tool --version              # secars 1.5.0
secars-tool recon --help           # reconbot 资产枚举
secars-tool shot <script> [args]   # VulnShot 证据标注
secars-tool droid --help           # SecDroid 安卓采集
secars-tool browser status         # SecBrowser RPC 状态（需先启动）
```

### 安装器做了什么

下载/读取发布包 → 可选 SHA256 校验 → （unified）复制到统一根目录并在 Agent 目录建链接 / （classic）直接复制 → 按目标格式转换专家提示词并写入入口文件 → 把 `<USERPROFILE>` 写回本机路径 → 写安装清单。WorkBuddy 额外自动注册专家到专家中心。

**不会**自动安装外部安全工具或浏览器二进制——见下节。

## 常用操作

| 想做什么 | Windows | macOS / Linux |
|---|---|---|
| 看装了什么、缺什么 | `.\install.ps1 -CheckOnly` | `./install.sh --check` |
| 查其他 Agent 的安装状态 | `.\install.ps1 -Agent claude -CheckOnly` | `./install.sh --agent codex --check` |
| 详细自检报告 | `python tools\doctor.py` | `python3 tools/doctor.py` |
| 机器可读查功能 | `python tools\unified.py list --json idor` | `python3 tools/unified.py list --json idor` |
| 校验功能索引一致性 | `python tools\build_registry.py --check` | `python3 tools/build_registry.py --check` |
| 连 apps 源码一起装 | `.\install.ps1 -Components all` | `./install.sh --components all` |
| 只装 skill / 只装专家 | `.\install.ps1 -Components skills` | `./install.sh --components expert` |
| 升级到最新版 | `.\install.ps1 -Force -Repo 'mmyz123/sec-arsenal'` | `./install.sh --force --repo mmyz123/sec-arsenal` |
| 覆盖重装 | `.\install.ps1 -Force` | `./install.sh --force` |
| 卸载（只删本次新增，保留你自己的内容） | `.\install.ps1 -Uninstall` | `./install.sh --uninstall` |
| 卸载其他 Agent 的安装 | `.\install.ps1 -Agent claude -Uninstall` | `./install.sh --agent codex --uninstall` |

升级会先备份被覆盖的内容再安装新版；备份目录记录在卸载后仍保留。

安装清单在 `~/.workbuddy/sec-arsenal-install.json`（WorkBuddy）或 `~/sec-arsenal-install.json`（其他 Agent），记录了本次安装新增的每个路径；卸载只删这些路径。WorkBuddy 覆盖前的内容会备份到 `~/.workbuddy/.sec-arsenal-backup-<时间>/`。

### 发布者打包

```bash
python3 tools/pack.py --check      # 校验版本真相源与输入清单，不写 zip
python3 tools/pack.py              # 产出 dist/sec-arsenal-<版本>.zip + checksums.txt
```

版本号取自 `src/secars/__init__.py` 的 `__version__`，文件名与之自动一致；`--version` 仅在传入值与源码一致时才允许，避免旧版安装器混进新版包。打包时会逐条打印被排除的文件及原因（大文件、日志、本地基线等）。把 zip 与 `dist/checksums.txt` 作为 GitHub Release 的资产上传，安装器会自动下载并校验哈希。`dist/` 只保留当前版本，历史版本留在 GitHub Release。

## 外部依赖（需自备）

本仓库只含源码与方法论，不分发第三方二进制。运行时需要：

| 组件 | 用途 | 获取方式 |
|---|---|---|
| SecBrowser-Agent.exe | 网页流 RPC 底座（端口 8890） | 按 `apps/SecBrowser/README.md` 自行构建 |
| ReconBot | 一次性资产枚举 | 按 `apps/reconbot/README.md` 安装（`pip install -r requirements.txt`） |
| adb / frida-server / MuMu | 安卓流 | 自行安装并配置环境变量 |
| sqlmap / ffuf / nuclei / hydra 等 | 工具箱调用的 CLI | 见 `skills/sec-toolbox/SKILL.md` |
| Python 3.10+ | apps、自检与打包脚本 | 系统已装或自行安装 |

文档中的 `<USERPROFILE>`、`<SECBROWSER_DIR>` 等占位符，安装器会把 `<USERPROFILE>` 自动写回本机路径；其余按你的实际环境填写。若授权目标涉及真实客户，请把示例占位域替换为自己的授权域，不要沿用示例值。

## 设计纪律

- **假设驱动**：先写假设再碰工具；A 特征匹配 + B 业务语义推理双通道。
- **台账唯一真相源**：进度写在资产清单 / coverage.md / findings.md，不靠记忆。
- **机检门禁**：宣称完成前实跑 `verify_ledger.py` / `verify_report.py`。
- **授权与 PII**：越界即停；证据先打码再留存。

## 合规

发布前已做脱敏与许可审查，详见 `docs/MANIFEST.md`、`docs/AUDIT.md`、`docs/THIRD_PARTY_NOTICES.md`、`SECURITY.md` 与 `LICENSE`。若在套件中发现残留的真实目标信息，请按 `SECURITY.md` 的方式报告。
