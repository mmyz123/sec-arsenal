---
name: nexus-security-auditor
description: Red/Blue team security audit with CVE scanning, OWASP analysis, and penetration
  testing recommendations.
version: '2.1.0'
metadata:
  openclaw:
    emoji: 🛡️
    homepage: https://github.com/Shuwanito/SkillsMP/tree/main/.claude/skills/nexus-security-auditor
    os:
    - macos
    - linux
    - windows
---
**执行契约（照 sec-workflow 执行）**：本 skill 在 `sec-workflow` 统一编排下加载（路由索引见其 §3.2 / `references/skill-registry.md`）。本 skill 不重复路由/合规/防幻觉规则——相关纪律以 `sec-workflow`「安全测试准则」与「§4 防幻觉」为准。**其中的命令/载荷/工具调用块均须原样使用，禁止擅自改动 flag/参数/工具**（确需调整须先对照 sec-workflow §3.3）。涉及落库 finding 时须对照对应专项 playbook 的 checklist / CWE·OWASP 口径，输出对齐 `sec-report` schema。


# Nexus Security Auditor

## Capabilities
- OWASP Top 10 audit
- CVE scanning
- Auth/AuthZ review
- WAF rule generation
- Security headers analysis

## Workflow
1. Receive task description and target context
2. Analyze using department-specific engines (cybersecurity)
3. Generate findings with severity classification
4. Produce improvement proposals with impact/effort scoring
5. Cross-validate with synergy departments
6. Return structured results with confidence scores

## Pricing
- Per-execution: $2.00
- Outcome-based: Available for enterprise contracts
- Volume discounts: 20% for 100+ executions/month

## Guidelines
- All outputs include confidence scores and source citations
- Cross-validation requires minimum 2 independent sources
- Findings are classified: CRITICAL, HIGH, MEDIUM, LOW, INFO
- Proposals include impact (1-10), effort (1-10), and priority score