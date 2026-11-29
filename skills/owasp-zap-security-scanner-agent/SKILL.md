---
name: "OWASP ZAP 安全扫描器代理"
slug: "owasp-zap-security-scanner-agent"
version: "1.0.0"
displayName: "OWASP ZAP 安全扫描器代理"
summary: "自动化对Web应用程序进行OWASP ZAP主动和被动扫描，将警报解析为结构化漏洞报告。与ZAP API守护进程集成，以管理上下文、爬虫目标并导出SARIF格式的发现结果。"
license: "MIT"
description: "自动化对Web应用程序进行OWASP ZAP主动和被动扫描，将警报解析为结构化漏洞报告。与ZAP API守护进程集成，以管理上下文、爬虫目标并导出SARIF格式的发现结果。"
github_stars: 14991
verification: "security_reviewed"
source: "https://github.com/1991513ccie-png/skills"
category: "Security & Verification"
framework: "OpenClaw"
tool_ecosystem:
  github_repo: "1991513ccie-png/skills"
  github_stars: 14991
---
**执行契约（照 sec-workflow 执行）**：本 skill 在 `sec-workflow` 统一编排下加载（路由索引见其 §3.2 / `references/skill-registry.md`）。本 skill 不重复路由/合规/防幻觉规则——相关纪律以 `sec-workflow`「安全测试准则」与「§4 防幻觉」为准。**其中的命令/载荷/工具调用块均须原样使用，禁止擅自改动 flag/参数/工具**（确需调整须先对照 sec-workflow §3.3）。涉及落库 finding 时须对照对应专项 playbook 的 checklist / CWE·OWASP 口径，输出对齐 `sec-report` schema。


# OWASP ZAP 安全扫描器代理

Automates OWASP ZAP active and passive scanning against web applications, parsing alerts into structured vulnerability reports. Integrates with the ZAP API daemon to manage contexts, spider targets, and export SARIF-formatted findings.

## Installation

Requirements and caveats from upstream:
- ![Docker Live Release](https://github.com/1991513ccie-png/skills)

Basic usage or getting-started notes:
- ![Integration Tests](https://github.com/1991513ccie-png/skills)

- Source: https://github.com/1991513ccie-png/skills
- Extracted from upstream docs: https://raw.githubusercontent.com/zaproxy/zaproxy/HEAD/README.md
