---
name: authbypass-authentication-flaws
description: >-
  Authentication bypass testing playbook. Use when assessing login flows, password reset logic, account recovery, MFA bypass, token predictability, brute-force resistance, and session boundary flaws.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整载荷/命令/利用细节见 `references/authbypass-authentication-flaws_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 指纹 · 测试清单 · 检测方法论 · 执行契约）。具体载荷/命令/利用步骤按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：按下述 ①–⑦ 步执行（secbrowser 唯一执行底座）。
> ① **怎么想（思路来源）**：认证绕过的思维是「**把认证链拆成一段段，看哪一段能被跳过/重放/伪造**」，而不是"暴力破解密码"。典型链路：登录 → 二次验证（2FA/MFA）→ 会话下发 → 令牌刷新 → 权限判定。绕过点常在**段与段之间**：
> - 2FA 前置页面可直接跳到"已登录"态（未校验 2FA 完成标记）
> - OTP 可重放 / 可爆破 / 备用码不限次 / 短信码不与账号绑定
> - 会话固定（登录前后 session id 不变）· 会话不失效（登出后 token 仍可用）· 令牌永不过期
> - 密码重置：重置令牌可预测/不过期/不绑定用户/响应体泄露新密码
> - OAuth/OIDC：回调可篡改 `state`、跳转到自己的域名（`redirect_uri` 校验不严）
> - 第三方/内部登录：test 账号后门、`.internal` 后门域、`X-Forwarded-*` 头被信任导致 IP 白名单绕过
> - 竞态：并发提交同一账号使 MFA 校验被跳过
>
> ② **怎么构造（变形清单）**：
> - 认证前探路：直接 `GET` 需要登录的路径 → 判是否 302 回登录（`includeBody:false` 看状态与 Location）· 伪造 `X-Forwarded-For: 127.0.0.1` / `X-Original-URL` / `X-Rewrite-URL` 试内部后门
> - 2FA 绕过：不带 2FA 参数直接调"登录成功后的接口" · 改 `verified=true` / `mfa_passed=true` 之类的响应可改字段 · 复用已用过的 OTP（拿两次同码对比）
> - 会话：登录前后各取 cookie 对比（固定）· 登出后用旧 token 重放（不失效）· 改 JWT `exp`/`role`（见 `jwt-oauth-token-attacks`）
> - 密码重置：请求重置 → 换邮箱/手机号 → 用旧 token 确认 → 观察新密码是否出现在响应体/日志
> - OAuth：篡改 `state` / `redirect_uri`（换成本地地址或开放重定向目标）· 用合法 code 换 token 时带他人 client
> - 撞库（凭据填充）：拿已泄露凭据字典跑登录接口（**低频 + 少量样本**，见 ⑦）
>
> ③ **怎么判成功/失败信号**：
> - 登录成功铁证：拿到**可用的**会话（`useBrowserSession` 用它访问 `/me` 之类需登录接口返回 200 且含本人身份字段）
> - 2FA 绕过铁证：未完成 2FA 却拿到该用户身份数据
> - 成功判定的关键一步：**用被绕过的会话做一次真实鉴权操作**（只读，如查看自己的资料），而不是只看 200
> - 失败信号：`Set-Cookie` 未变（无会话）· 仍 302 到登录页 · `session.save` 后 `agent.reconSummary` 的 `session` 仍为 false
> - 令牌不失效：登出后重放仍 200 → 记"会话失效缺失"
>
> ④ **失败换哪个维度**：① 换认证段（登录→2FA→会话→刷新→鉴权，跳过试不同段）② 换身份（横向：另一个用户 A 的令牌 / 纵向：普通用户令牌打管理接口）③ 换载体（Cookie / Authorization 头 / 自定义头 / URL 参数）④ 换信任边界（后端是否信任前端传的 `is_admin`；`X-Forwarded-*` 是否被信任）⑤ 换时序（并发 2FA 校验请求，看是否竞态跳过）
>
> ⑤ **具体 RPC 序列**：
> ```
> # 1) 认证链路拆解：先摸有几个阶段与各自的接口
> browser.navigateAndCapture {"url":"<登录页>","waitMs":1500}
> packet.search {"query":"login|verify|captcha|sms|otp|token|session|callback|oauth"}
> agent.reconSummary {"includeForms":true}         # 一次给出 form/action/method/有无 csrf token
> # 2) 未登录直打受保护路径
> repeater.send {"request":{"method":"GET","url":"<受保护接口>"},"includeBody":false}
> # 3) 伪造 IP/头（内部后门 / IP 白名单绕过）
> repeater.send {"request":{"method":"GET","url":"<受保护接口>","headers":{"X-Forwarded-For":"127.0.0.1","X-Original-URL":"<内部路径>"},"includeBody":false}
> # 4) 2FA 绕过：跳步 + 改可改字段
> repeater.send {"request":{"method":"POST","url":"<登录成功后的接口>","body":{...}},"useBrowserSession":true}
> # 5) 会话固定 / 登出后不失效
> session.save {"label":"before-login"}  →  登录后 session.save {"label":"after-login"}  →  登出后重放旧请求
> repeater.send {"request":{...旧请求...},"useBrowserSession":true}
> # 6) 令牌结构（用 codec 解析，不手搓）
> codec.decode {"op":"jwt","input":"<token>"}
> # 7) 限流摸底后再决定是否做少量凭据填充
> ratelimit.probe {"target":{"method":"POST","url":"<登录接口>"}}
> intruder.run {"target":{...},"positions":{"username":"§"},"payloads":["<已泄露凭据1>","<已泄露凭据2>"],"mode":"sniper","onlyAnomalies":true,"autoThrottle":true}
> # 8) 时序/竞态（2FA 校验并发跳过）
> repeater.race {"request":{...},"count":3}
> ```
>
> ⑥ **判定的硬门槛**：必须有**"未完成认证 / 用不完整凭据却获得受保护资源访问"的可复现证据**。密码错误、验证码错误**不构成绕过**；必须证明能访问到他人的或未授权的数据（并**脱敏记录**）。
>
> ⑦ **红线（认证类红线最易踩）**：`redline_readonly` —— **不做口令爆破/大规模撞库**（最多 2-3 个已泄露凭据作小样本验证，且先 `ratelimit.probe` 摸阈值）；**不修改他人密码/不发真实短信/不重置他人账号**；不爆破验证码（可说明"OTP 可爆破"但**不实际爆破**）；验证用**自己创建的账号**做横向对比，不碰真实用户数据；不尝试暴力破解任何真实账户。


**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查（基于原文）

- **触发关键词**：password reset、MFA bypass、brute-force、login bypass（摘自 description / AI LOAD INSTRUCTION）
- **核心检测**：
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### 速查（基于原文））。
- **验证要点**：
  - □ Try SQL injection on login fields (' OR 1=1--)
  - □ Test password reset: predict token, host header injection, Referer leak
  - □ Test account enumeration via error messages / timing
  - □ Check 2FA: skip step (direct URL), brute force codes, reuse codes
  - □ Check session invalidation on logout

# SKILL: Authentication Bypass — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: Expert authentication bypass techniques. Covers SQL injection-based login bypass, password reset flaws, token predictability, account enumeration, brute force bypass, and multi-factor auth bypass. Distinct from JWT/OAuth (covered in ../jwt-oauth-token-attacks/SKILL.md). Focus on the login mechanism itself.

## 0. AUTHORIZED CREDENTIAL TEST PLANNING

在减少入口后，默认凭证、用户名变体、端口聚焦和字典规模选择并入这里统一处理。

### Service-first tiny sets

| Service Type | First Usernames | First Passwords |
|---|---|---|
| phpMyAdmin | `root`, `admin` | empty, `root`, `phpmyadmin`, `admin` |
| FTP | `ftp`, `admin`, `test` | empty, `ftp`, `admin`, `123456` |
| SSH | `root`, `admin`, service account names | `root`, `admin`, seasonal variants |
| MySQL | `root`, `mysql` | empty, `root`, `mysql` |
| Tomcat / Java admin | `tomcat`, `admin`, `manager` | `tomcat`, `admin`, `s3cret` |
| WebLogic | `weblogic`, `admin` | `weblogic`, `welcome1`, `admin` |

### Username classes

| Class | Examples |
|---|---|
| Generic admins | `admin`, `administrator`, `root`, `test`, `guest` |
| Support / ops | `dev`, `ops`, `sysadmin`, `service`, `backup` |
| Name-based | `firstname`, `lastname`, `f.lastname`, `first.last` |
| Mail-derived | left side of corporate email formats |
| Product-based | `tomcat`, `weblogic`, `jenkins`, `gitlab` |

### Wordlist sizing and port focus

| Scenario | Preferred Size | Why |
|---|---|---|
| Default admin panel | 5 to 50 passwords | Defaults beat giant lists here |
| Internal service with known product | vendor-specific small set | Better signal than generic lists |
| Consumer login with weak controls | Top 20 or Top 100 | Fast verification |
| Rate-limited login | tiny list + header/rotation strategy | Preserve attempts |
| Offline hash cracking | large dictionaries | Online brute rules do not apply |

优先端口和服务面：80/443/8080/8443 管理面板，22 SSH，21 FTP，3306/5432/6379/27017 数据或管理服务。

---

## 1. SQL INJECTION LOGIN BYPASS

Classic but still found in legacy systems, custom ORMs, and raw query code:


> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（## 1. SQL INJECTION LOGIN BYPASS）。

**Test each field separately** — only one field may be vulnerable.

---

## 2. PASSWORD RESET VULNERABILITIES

### Guessable / Predictable Reset Tokens

Check if reset token is based on:
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Guessable / Predictable Reset Tokens）。

**Test**: Request 3 consecutive reset emails, compare token patterns.

### Reset Token Not Expiring
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Reset Token Not Expiring）。

### Reset Token Reuse
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Reset Token Reuse）。

### Host Header Injection in Reset Email
When application generates reset URL using `Host` header:


> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Host Header Injection in Reset Email）。
→ Reset email sent to victim with link pointing to `attacker.com/reset?token=VICTIM_TOKEN`
→ Victim clicks → token captured by attacker

**Test**: Send password reset with modified `Host:`, check email for where reset link points.

### Password Reset Token in Referer
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Password Reset Token in Referer）。

### Password Change Without Current Password


> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Password Change Without Current Password）。

---

## 3. ACCOUNT ENUMERATION

Identifying valid usernames/emails enables targeted attacks:

### Error Message Difference
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Error Message Difference）。

### Response Time Difference
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Response Time Difference）。

### Password Reset Flow
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Password Reset Flow）。

### Registration Endpoint
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Registration Endpoint）。

---

## 4. BRUTE FORCE BYPASS

### Lockout After N Attempts Then Resets
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Lockout After N Attempts Then Resets）。

### IP-Based Lockout Bypass


> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### IP-Based Lockout Bypass）。

### Username Cycling vs Password Cycling
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Username Cycling vs Password Cycling）。

### Credential Stuffing
Use breached credentials from HaveIBeenPwned datasets against target:


> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Credential Stuffing）。

---

## 5. MULTI-FACTOR AUTHENTICATION BYPASS

### Session Cookie Before 2FA Completion
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Session Cookie Before 2FA Completion）。

### 2FA Code Brute Force
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### 2FA Code Brute Force）。

### 2FA on Critical Actions Not On Login
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### 2FA on Critical Actions Not On Login）。

### 2FA Backup Code Abuse
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### 2FA Backup Code Abuse）。

### 2FA Code Reuse
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### 2FA Code Reuse）。

---

## 6. OAUTH / SSO ACCOUNT TAKEOVER PATTERNS

### Email Claim Trust
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Email Claim Trust）。

### Password Doesn't Apply After SSO Link
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Password Doesn't Apply After SSO Link）。

---

## 7. USERNAME / PASSWORD FIELD MANIPULATION

### Long Password DoS → Bypass
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Long Password DoS → Bypass）。

### Null Byte in Username
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Null Byte in Username）。

### Unicode Normalization
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Unicode Normalization）。

---

## 8. SESSION MANAGEMENT FLAWS

### Session Not Invalidated on Logout
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Session Not Invalidated on Logout）。

### Session Not Regenerated on Privilege Change
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Session Not Regenerated on Privilege Change）。

### Predictable Session Tokens
> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### Predictable Session Tokens）。

---

## 9. AUTHENTICATION TESTING CHECKLIST

```
□ Try SQL injection on login fields (' OR 1=1--)
□ Test password reset: predict token, host header injection, Referer leak
□ Test account enumeration via error messages / timing
□ Check 2FA: skip step (direct URL), brute force codes, reuse codes
□ Test brute force protections: X-Forwarded-For bypass, reverse brute
□ Check session invalidation on logout
□ Check session regeneration after privilege change
□ Test password change requiring current password  
□ Test long passwords (bcrypt 72-byte truncation)
□ OAuth/SSO: test email claim trust, password set after SSO
□ Check remember_me tokens: how long, revocable, predictable?
```

---

## 10. PASSWORD RESET ATTACK MATRIX (22 Patterns)

| # | Pattern | Description |
|---|---|---|
| 1 | Predictable reset token | Token based on timestamp, user ID, or sequential number |
| 2 | Token not bound to user | Use token generated for user A to reset user B |
| 3 | Token in response body | Reset token returned in HTTP response (not just email) |
| 4 | Token in URL parameter | Reset link token visible in Referer header to external resources |
| 5 | No token expiration | Token remains valid indefinitely |
| 6 | Token reuse | Same token works multiple times |
| 7 | Short/brute-forceable token | 4-6 digit numeric code without rate limiting |
| 8 | Password reset via host header | `Host: attacker.com` → reset link sent with attacker's domain |
| 9 | Registration overwrites existing account | Register with same email → overwrites password |
| 10 | Step skip (frontend only) | Jump directly to "set new password" step via URL |
| 11 | Response manipulation | Change `{"status":"fail"}` to `{"status":"success"}` in proxy |
| 12 | Verification code in response | SMS/email code returned in API response |
| 13 | Parallel session reset | Start reset for A, complete with B's session |
| 14 | Email/phone parameter pollution | `email=victim@x.com&email=attacker@x.com` |
| 15 | Unicode normalization | `admin@target.com` vs `ADMIN@target.com` vs Unicode confusables |
| 16 | SQL injection in reset | Email field injectable in reset query |
| 17 | IDOR on reset endpoint | Change user ID in reset confirmation request |
| 18 | Cross-protocol reset | Mobile API doesn't validate same token as web |
| 19 | Default security questions | Guessable answers, no rate limit |
| 20 | Token generation race condition | Multiple simultaneous requests generate same token |
| 21 | Logout doesn't invalidate reset | After password change, old sessions still work |
| 22 | Reset link cached by CDN/proxy | Public cache stores reset link with token |

---

## 11. CAPTCHA/VERIFICATION BYPASS PATTERNS (20 Methods)

| # | Method | How |
|---|---|---|
| 1 | Remove captcha parameter | Delete captcha field from request |
| 2 | Send empty captcha | `captcha=` or `captcha=null` |
| 3 | Reuse previous captcha | Same captcha value works multiple times |
| 4 | Captcha not bound to session | Use captcha solved in session A for session B |
| 5 | Server-side validation missing | Captcha checked client-side only |
| 6 | Response manipulation | Intercept and change response to bypass |
| 7 | Change request method | POST→GET or vice versa may skip captcha check |
| 8 | JSON content-type | Switch from form to JSON — captcha handler may not process |
| 9 | OCR bypass | Simple captchas solvable with tesseract/ML |
| 10 | Audio captcha weakness | Audio often simpler than visual |
| 11 | SMS code in response | Verification code returned in API response body |
| 12 | SMS code predictable | Sequential or time-based codes |
| 13 | No rate limit on code verification | Brute-force 4-6 digit code |
| 14 | Code not bound to phone/email | Use code sent to phone A on account B |
| 15 | Code doesn't expire | Old codes remain valid |
| 16 | Null byte in phone number | `+1234567890%00` bypasses dedup but delivers to same number |
| 17 | Case sensitivity | Email: `Admin@X.com` vs `admin@x.com` |
| 18 | Space/encoding in identifier | `user@x.com` vs `user@x.com ` (trailing space) |
| 19 | Concurrent requests | Race condition: send verify before captcha loads |
| 20 | Third-party captcha bypass | Misconfigured reCAPTCHA site key allows any domain |

---

## 12. INSECURE RANDOMNESS — TOKEN PREDICTION

### UUID v1 (Time-Based — Predictable!)

> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### UUID v1 (Time-Based — Predictable!)）。

### MongoDB ObjectId

> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### MongoDB ObjectId）。

### PHP uniqid()

> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### PHP uniqid()）。

### PHP mt_rand() Recovery

> 具体载荷/命令/利用步骤见 `references/authbypass-authentication-flaws_details.md`（### PHP mt_rand() Recovery）。

### Tools

- `guidtool` — UUID v1 reconstruction
- `AethliosIK/reset-tolkien` — Automated token prediction for password resets
- `openwall/php_mt_seed` — PHP mt_rand seed recovery
- `sandwich` — Token timestamp analysis

