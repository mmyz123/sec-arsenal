---
name: open-redirect
description: >-
  Open redirect playbook. Use when URL parameters, form actions, or JavaScript sinks control navigation targets and may redirect users to attacker-controlled destinations.
---

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **先分清"真开放重定向"和"看似开放"**：URL 参数可控但服务端强制校验白名单/只允许相对路径 → 不是漏洞；参数可控且 302 到任意外部域 → 才是。
> ② **构造（绕过校验的变形是重点）**：`https://evil.com`、`//evil.com`、`/\/evil.com`、`https:evil.com`（等价 `/\/evil.com`）、`https://trusted.com@evil.com`、`https://evil.com\.trusted.com`、URL 编码 `%2f%2f`、`https://evil.com%00.trusted.com`、大小写混写 `hTTps://`、以及利用 `redirect_uri=` 变体（OAuth 回跳）。
> ③ **判成功信号**：**在浏览器里真的落地到了外部域**——`browser.navigate` 跟跳转并 `browser.getDom {"url"}` 确认已离开目标域，或看 `browser.navigateAndCapture` 的 `finalUrl`。只看 `Location` 头内容不等于漏洞（可能又被前端 JS 拦回）。
> ④ **OAuth 场景额外测**：授权码/令牌是否一并透传给攻击者的 redirect_uri（**这才是高危点**，等于授权凭证泄露），测 `oauth-oidc-misconfiguration`。
> ⑤ **危害加成**：能跳到钓鱼页/绕过白名单登录页 → 提高评级；能配合 `?token=` 泄漏敏感参数 → 高危。
> ⑥ **失败换维度**：不生效时换**维度**：换参数名（`url`/`next`/`returnUrl`/`redirect`/`continue`/`target`/`dest`/`rurl`/`forward`）→ 用 `intruder.run` 带字典扫参数名 → 换路径（有些藏在 `/logout` 或 `/login` 的跳转参数里）→ 换编码。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

# SKILL: Open Redirect — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: Open redirect techniques. Covers parameter-based redirects, JavaScript sinks, filter bypass, and chaining with phishing, CSRF Referer bypass, OAuth token theft, and SSRF. Often underrated but critical for phishing and as a building block in multi-step exploit chains。

### 速查（基于原文）

- **触发关键词**：开放重定向、redirect 参数、URL 参数跳转、JS 导航 sink、OAuth redirect_uri
- **核心检测**：
  ```
  https://trusted.com/redirect?url=https://evil.com
  ?url=  ?redirect=  ?next=  ?dest=  ?returnUrl=
  ```
- **验证要点**：
  - 找出所有触发重定向的 URL 参数（§2 参数名清单）
  - 测外部域 `?url=https://evil.com`、协议相对 `//evil.com`、userinfo `https://trusted.com@evil.com`、反斜杠 `/\evil.com`
  - 测 JS sink：`window.location = input`、`window.open(input)` 等 DOM 型
  - 检查 OAuth `redirect_uri` 是否可被开放重定向利用，并验证是否携带 token

## 1. CORE CONCEPT

Open redirect occurs when an application redirects users to a URL derived from user input without validation. The trusted domain acts as a "launchpad" for phishing or token theft.

```
https://trusted.com/redirect?url=https://evil.com
→ User sees trusted.com in the link → clicks → lands on evil.com
```

> §2 参数名清单 / 服务端&客户端 Sink · §3 过滤器绕过技术（含绕过对照表与 `%2F%2F`、`@` userinfo、反斜杠、null byte 等载荷）· §4 利用链（钓鱼放大 / OAuth token 窃取 / CSRF Referer 绕过 / SSRF via Redirect）· §6 Tabnabbing（reverse tabnabbing） —— 见 `references/open_redirect_details.md`（需要时显式 Read）。

---

## 5. TESTING CHECKLIST（核心清单）

```
□ 识别所有触发重定向的 URL 参数
□ 测外部域：?url=https://evil.com
□ 测协议相对：?url=//evil.com
□ 测 userinfo 绕过：?url=https://trusted.com@evil.com
□ 测反斜杠：?url=/\evil.com
□ 测 JS sink：?url=javascript:alert(1)（DOM 型）
□ 检查 OAuth 流程的 redirect_uri 开放重定向
□ 验证重定向是否把 auth token 一并带在 URL 里
```
