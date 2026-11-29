---
name: cors-cross-origin-misconfiguration
description: >-
  CORS misconfiguration testing playbook. Use when analyzing cross-origin trust, credentialed browser reads, origin reflection, preflight policy bugs, and browser-based access to authenticated APIs.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。扩展场景（JSONP 劫持、honeypot、同源策略、CORS vs JSONP）见配套 `SCENARIOS.md`，其索引见 `references/cors-cross-origin-misconfiguration_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 加载时机 · 检查表 · 快速分流 · 关联路由）。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **CORS 不是"配错就算漏洞"，三条同时成立才是**：① ACAO 反射**任意** Origin 或 `*`；② 允许携带凭证（`Access-Control-Allow-Credentials:true` 且不能用 `*`）；③ 受害方浏览器真能读到敏感响应。**反射 + 凭证 + 敏感数据**三者齐了才落库。
> ② **首选原生判定（省 token、结论更硬）**：`repeater.send {"url":…,"method":"GET","corsProbe":true,"includeBody":false}`，返回 `verdict`：`REFLECT_ACAC` = ACAO==请求 Origin 且 ACAC:true → **直接成立**；`CLEAN` = 无 ACAO；`NO_RESPONSE` = 不可达。不用 navigate+packetList 手工翻。
> ③ **手工基线（要取证响应头时）**：`repeater.send` 带 `headers:{"Origin":"https://evil.example"}` → 看响应头 ACAO/ACAC/`Vary: Origin` 是否反射。
> ④ **再用浏览器证可读性**：`browser.navigate` 打开攻击者页面（`browser.eval` 里 `fetch` 带 `credentials:'include'`）→ `assert.check` 断言是否真读到敏感字段。**这一步是必须的**——配置反射但实际读不到，不算可利用。
> ⑤ **判成功信号**：攻击者页面 JS 成功读到受害者的敏感字段并能外传（用 `webhook.start` 接收外带数据）。
> ⑥ **常见坑**：`Access-Control-Allow-Origin: *` 本身**不是漏洞**（浏览器不放凭证）；漏 `Vary: Origin` 会导致缓存串号（可与 `web-cache-deception` 交叉验证）。
> ⑦ **失败换维度**：不成立时换**维度**：换接口（预检请求被拦但简单请求漏配最常见）→ 换方法（PUT/DELETE 更容易漏）→ 换多个 Origin 对比反射规律 → 查是否有自定义白名单校验绕过（大小写/尾点/多值 Origin）。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

# SKILL: CORS Misconfiguration — Credentialed Origins, Reflection, and Trust Boundary Errors

> **AI LOAD INSTRUCTION**: Use this skill when browsers can access authenticated APIs cross-origin. Focus on reflected origins, credentialed requests, wildcard trust, parser mistakes, and origin allowlist bypasses. For JSONP hijacking deep dives, same-origin policy internals, honeypot de-anonymization, and CORS vs JSONP comparison, load the companion [SCENARIOS.md](./SCENARIOS.md)。

### 速查（基于原文）

- **触发关键词**：CORS 配置错误、跨域信任、凭证请求、origin 反射、preflight
- **核心检测**：
  ```
  Access-Control-Allow-Origin: *   (配合 credentials 即高危)
  Access-Control-Allow-Credentials: true
  ```
- **验证要点**：
  - 响应含 `Access-Control-Allow-Origin` / `Access-Control-Allow-Credentials` / preflight 头时加载本 playbook
  - 发送伪造 `Origin` 头并观察是否**反射**任意来源
  - 带 / 不带 credentials 分别测试，探测 allowlist 绕过（子域名、前缀/后缀、正则、大小写）
  - 若可读数据敏感，链到账户或租户影响

## 1. WHEN TO LOAD THIS SKILL

Load when:

- Responses contain `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, or preflight headers
- A browser-based attack path might read authenticated API responses
- JSON endpoints appear protected from CSRF but are readable cross-origin

## 2. HIGH-VALUE MISCONFIGURATION CHECKS

| Theme | What to Check |
|---|---|
| wildcard with credentials | `Access-Control-Allow-Origin: *` plus credential support or equivalent broken behavior |
| reflected origin | server echoes arbitrary `Origin` |
| weak allowlist | suffix, prefix, substring, regex, or mixed-case matching errors |
| `null` origin | acceptance of sandboxed, file, or serialized origins |
| preflight trust | overbroad methods and headers |
| internal API exposure | admin or tenant data readable cross-origin |

## 3. QUICK TRIAGE

1. Send crafted `Origin` headers and inspect reflection.
2. Test with and without credentials.
3. Probe allowlist bypasses using attacker subdomains and parser edge cases.
4. If readable data is sensitive, chain to account or tenant impact.

## 4. RELATED ROUTES

- Session or JSON action abuse: [csrf cross site request forgery](../csrf-cross-site-request-forgery/SKILL.md)
- OAuth token leakage and callback binding: [oauth oidc misconfiguration](../oauth-oidc-misconfiguration/SKILL.md)
- API auth context: [api auth and jwt abuse](../api-auth-and-jwt-abuse/SKILL.md)

> 扩展场景索引（JSONP 劫持完整攻击、honeypot 反匿名、同源策略深潜、CORS vs JSONP 对比、CORS 利用载荷）见 `references/cors-cross-origin-misconfiguration_details.md`（需要时显式 Read；具体场景正文在配套 `SCENARIOS.md`）。
