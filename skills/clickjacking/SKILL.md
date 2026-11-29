---
name: clickjacking
description: >-
  Clickjacking playbook. Use when testing whether target pages can be framed, whether X-Frame-Options or CSP frame-ancestors are properly configured, and whether UI redress attacks can trigger sensitive actions.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整 PoC 模板/绕过/构造细节见 `references/clickjacking_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 指纹判定 · 高价值目标 · 测试清单）。具体 PoC 与绕过步骤按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **响应头只是必要条件，不是结论**：`X-Frame-Options` 与 CSP `frame-ancestors` 都缺失才记缺口；两者都有但值写得可绕过（如 `frame-ancestors 'unsafe-inline'`、XFO 用 `ALLOW-FROM` 老语法）要单独标注。
> ② **实测才是结论**：用 `browser.eval` 在页面里塞一个指向目标页的 `iframe`，看**能否实际框入并可交互**（`document.querySelector('iframe').contentDocument` 可读即为同源可操作）。
> ③ **构造顺序**：找有敏感操作的页面（改绑手机/付款/删除）→ 构造 `javascript:`/表单嵌套在攻击页 → 打开目标页确认动作可否点击完成 → `browser.screenshot` 留证。
> ④ **判成功信号**：目标页**成功渲染在 frame 内**且关键按钮可点击（响应头判定为 `X-Frame-Options: SAMEORIGIN` 却仍能嵌入 = 浏览器行为或语法被绕过，更高危）。
> ⑤ **失败换维度**：不能嵌入时换**维度**：换目标页（找无 XFO 的子域/静态页）→ 换协议（`ws://`/`data:` 不受 XFO 约束）→ 换渲染路径（PDF/图片预览、JSON 视图、Safari/移动端特有渲染）。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

# SKILL: Clickjacking — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: Clickjacking (UI redress) techniques. Covers iframe transparency tricks, X-Frame-Options bypass, CSP frame-ancestors, multi-step clickjacking, drag-and-drop attacks, and chaining with other vulnerabilities. Often a "low severity" finding that becomes critical when targeting admin actions。

### 速查（基于原文）

- **触发关键词**：点击劫持、UI redress、iframe 框陷、X-Frame-Options、frame-ancestors
- **核心检测**：
  ```
  X-Frame-Options: (header absent) → frameable! (vulnerable)
  Content-Security-Policy: frame-ancestors (directive absent) → frameable
  ```
- **验证要点**：
  - 检查敏感页 `X-Frame-Options` 与 CSP `frame-ancestors` 是否缺失或可被绕过
  - 用 iframe PoC 验证目标页能否被加载（`opacity: 0.0001` 透明覆盖）
  - 测试 frame-busting 脚本 → 用 `sandbox` 属性绕过
  - 针对高价值单/多步动作（删账户、改密码、管理员操作、OAuth 授权）构建 PoC

## 2. DETECTION — IS THE PAGE FRAMEABLE?

### Check X-Frame-Options Header

```
X-Frame-Options: DENY           → cannot be framed (secure)
X-Frame-Options: SAMEORIGIN     → only same-origin framing (secure for cross-origin)
X-Frame-Options: ALLOW-FROM uri → deprecated, browser support inconsistent
(header absent)                  → frameable! (vulnerable)
```

### Check CSP frame-ancestors

```
Content-Security-Policy: frame-ancestors 'none'        → cannot be framed
Content-Security-Policy: frame-ancestors 'self'         → same-origin only
Content-Security-Policy: frame-ancestors https://a.com  → specific origin
(directive absent)                                       → frameable
```

**CSP frame-ancestors supersedes X-Frame-Options** in modern browsers.

---

## 5. HIGH-IMPACT TARGETS

```text
Account deletion page
Email/password change form
Admin panel actions (add user, change role)
Payment confirmation
OAuth authorization ("Allow" button)
Two-factor authentication disable
API key generation
Webhook configuration
```

---

## 6. TESTING CHECKLIST

```
□ Check X-Frame-Options header on sensitive pages
□ Check CSP frame-ancestors directive
□ Create iframe PoC and verify page loads
□ Test frame-busting scripts — try sandbox attribute bypass
□ Identify high-value single-click actions
□ For multi-step actions, build multi-click PoC
□ Test both authenticated and unauthenticated pages
□ Verify ALLOW-FROM behavior across browsers
```

> 具体 PoC 模板（单/多步点击劫持、拖拽劫持）、frame-busting 绕过、双框绕过等 §1/§3/§4 完整构造见 `references/clickjacking_details.md`（需要时显式 Read）。
