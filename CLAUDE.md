# Claude Code 仓库约定

本仓库的 Agent 入口、目录地图、红线与门禁命令统一写在 [AGENTS.md](AGENTS.md)，先读它。

补充两点 Claude Code 专属约定：

- 安装到 Claude Code 时，安装器会生成 `~/.claude/agents/vuln-hunter.md` 子 Agent 与用户级 `CLAUDE.md`；那份文件由 `tools/adapt.py` 生成，不要手改生成结果。
- 网页操作只走 `skills/secbrowser-agent/`，不要用通用浏览器自动化替代（`skills/xbrowser/` 明确禁止用于安全测试）。
