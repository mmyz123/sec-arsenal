# SecArsenal · Agent 入口

这是授权渗透测试工作流套件。如果你是一个读取本仓库的 Agent，先读完这份文件再动手。

## 从哪里开始

1. **先确认授权边界**：目标、时间窗、允许的动作。不在资产清单里的目标立即停止。
2. **再选 skill**：读 `SKILLS.md` 的「什么时候用」列；机器可读索引是 `registry.json`（两者由 `tools/build_registry.py` 保持一致）。
3. **完整测试任务从 `skills/sec-workflow/SKILL.md` 进入**。它是总编排，负责假设、资产、逐条验证和台账；不要跳过它直接调单个 playbook。
4. **按目标类型选底座**：网页操作走 `skills/secbrowser-agent/`；安卓走 `skills/secdroid/` 与 `apps/SecDroid/`；CLI 工具走 `skills/sec-toolbox/`；非 Web 非安卓先读 `skills/non-web-targets-methodology/`。

## 目录地图

| 路径 | 作用 |
|---|---|
| `skills/` | 88 个标准 `SKILL.md`，扁平存放，按 `SKILLS.md` 分组 |
| `experts/vuln-hunter/` | 「漏洞测试专家」定义，含四视图可视化约定 |
| `src/secars/` | 共享 Python 基座：`core/` 公共能力 + 四领域门面 + 浏览器桥 |
| `apps/` | 四个执行底座源码：SecBrowser / reconbot / VulnShot / SecDroid |
| `tools/` | 跨 Agent 适配、统一布局、打包、发布门禁、索引生成 |
| `docs/` | 架构、清单、脱敏审计、第三方权利声明 |
| `tests/` | 测试索引；各 app 的测试随自己的包走 |
| `examples/` | 可直接复制的最小示例 |

## 红线（不可越过）

- 仅对持有书面授权的目标测试；授权边界写入资产清单头部。
- 不拖库、不写删、不持久化、不外带数据；sqlmap 仅检测模式。
- 第三方与上游服务只被动观察，不主动攻击。
- 限速退避：遇 429/503 不硬刚，遇拦截就降速或停。
- 证据先打码再留存，完整包只进本地 evidence 导出。
- 台账是唯一真相源；宣称完成前必须实跑对应门禁，不靠记忆。

## 修改本仓库时

- 公共能力（HTTP、限速、日志、JSON、脱敏、契约、自检）放进 `src/secars/core/`，领域专属代码留在 `apps/`；`core` 不 import 任何具体项目。
- 新增或改名 skill 后，跑 `python tools/build_registry.py --check`，确保 `registry.json` 与磁盘零差异。
- 改安装器时，`install.ps1` / `install.sh` / `tools/adapt.py` / `tools/unified.py` 四个入口行为要一致。
- 提交前跑 `python tools/verify_release.py .`（必须 BLOCK 0）和 `python tools/pack.py --check`。

详细约定见 [CONTRIBUTING.md](CONTRIBUTING.md)，架构分层见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)，安全政策见 [SECURITY.md](SECURITY.md)。
