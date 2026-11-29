---
name: "recon-for-sec"
description: >-
  枚举方法论参考指针。资产一次性全量枚举的 canonical 实现为 sec-recon（由桌面 ReconBot 执行）；
  本 skill 仅作方法论参考，不重复路由，禁止作为独立入口加载。
status: reference-only
---

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：本 skill 为**参考指针**（status: reference-only），本身不执行测试、不独立加载。资产一次性全量枚举由 `sec-recon`（桌面 ReconBot）执行；枚举方法论细节见 `recon-and-methodology`（其自带「网页流执行适配」）；命中具体漏洞类时加载对应 leaf playbook，由 `secbrowser-agent` 执行。完整 RPC 签名以 `secbrowser-agent/references/api.md` 为单一真相源。

**执行契约（照 sec-workflow 执行）**：本 skill 为**参考指针**，非独立入口。

- 资产一次性全量枚举 → 直接 `Skill` 加载 `sec-recon`（由桌面 ReconBot 软件执行，A 阶段仅一次）。
- 枚举方法论细节 → `recon-and-methodology`（参考）。
- 路由与加载顺序以 `sec-workflow` §3.2 / `references/skill-registry.md` 为准；命中具体漏洞类时加载对应 leaf playbook，禁止凭记忆硬测。
- 注：原 `business-logic-vuln` 链接已废弃（同名重复，已禁用），业务逻辑测试请加载 `business-logic-vulnerabilities`。
