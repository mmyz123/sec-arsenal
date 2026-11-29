# Playbook 共用执行契约与网页流适配（单一真相源）

> 本文件是 47 个漏洞 playbook 共用的「网页流执行适配」与「执行契约」正文唯一真相源。各 playbook 的对应段仅保留**标题行 + 指向本文件的指针**，不再重复正文——与 P4 把 8 条 RPC 枚举收敛为 `secbrowser-agent/references/api.md` 同性质。守卫只校验这两段的**标题名**（如"照其「执行契约」+「速查」执行"），不要求正文逐字，故收敛不破守卫。

## §网页流适配

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：本 playbook 在 `sec-workflow` 网页流下**统一由 `secbrowser-agent` 执行**，全部测试动作经其 RPC 完成，不以任何命令行工具作为主测试手段（RPC 列表与签名见 `secbrowser-agent/references/api.md` 单一真相源；本 playbook 不出现手敲命令行主测步骤）。下文 `METHOD /path …` 请求示例均经 `repeater.send` 等 RPC 发出，禁止手拼 Python 重放/循环。

## §执行契约

> **执行契约（照 sec-workflow 执行）**：须在 `sec-workflow` 编排下加载（§3.2 路由 / §3.3 调用契约 / §7 报告门禁）。**本 playbook 内所有命令/载荷块均须原样使用，禁止擅自改动 flag/参数/工具；确需调整须先对照 §3.3。** 落库 finding 前须对照本 playbook 的 checklist / CWE·OWASP / 评级口径；输出对齐 `sec-report` §1.1 finding schema。

> 合规红线补充（仅 `nosql-injection` 等需显式声明的 playbook 在指针后追加）：**仅检测/验证漏洞存在，严禁拖库、读取具体数据、写删操作。**
