# Gemini CLI 仓库约定

本仓库的 Agent 入口、目录地图、红线与门禁命令统一写在 [AGENTS.md](AGENTS.md)，先读它。

补充一点 Gemini CLI 专属约定：安装器会把专家适配为 `vuln-hunter/SKILL.md` 并生成 `GEMINI.md`；生成物由 `tools/adapt.py` 维护，改动请改源定义 `experts/vuln-hunter/agents/vuln-hunter.md`。
