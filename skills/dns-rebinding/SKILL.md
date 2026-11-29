---
name: dns-rebinding
description: >-
  DNS rebinding testing. Use when the server makes outbound requests to a
  user-supplied URL/domain (SSRF-prone features, webhook, preview fetchers) and
  enforces an IP/host allowlist by resolving DNS only once. A second resolution
  to an internal IP bypasses the boundary.
---

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。

> **本类 secbrowser 验证思路**：DNS 重绑定专门打「**服务端二次解析**」型 SSRF 绕过——第一次解析（做校验）是公网 IP，第二次解析（实际请求）是内网 IP。① 先确认目标有「服务端请求用户域名」且**只解析一次**做信任判断（直接提交 `127.0.0.1`/内网 IP 被拦，但提交域名被放行）。② 测：自建权威 DNS 对攻击域名返回 `TTL=0`、首次公网 IP（`1.2.3.4`）、二次内网 IP（`169.254.169.254`/`127.0.0.1`/`10.x`）；观察服务端是否两次解析不一致；或测 anti-rebinding（多次解析比对）是否缺失。③ 判定：服务端实际请求打到内网/元数据地址、或返回内网内容→绕过成立。④ 红线：**只在授权靶场**，自建 DNS 不指向真实第三方内网；不实际打云元数据（只证明可达）。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查
- 触发关键词：服务端抓取用户 URL、webhook 回调、预览/缩略图抓取、URL 导入、`fetch(url)` 在后端
- 核心检测：能否提交**域名**（非直接 IP）让服务端解析；直接内网 IP 被拦但域名放行
- 验证要点：
  - 直接 `http://127.0.0.1` / `http://169.254.169.254` 被拒，但 `http://attacker.example` 放行 → 疑似只解析一次
  - 自建 DNS：TTL=0 双 A 记录（首次公网、二次内网）
  - 测 anti-rebinding：服务端是否对同域名多次解析并比对（缺 → 可重绑定）
  - 云端：`169.254.169.254` 元数据可达性（只证明可达，不读取凭据）

# SKILL: DNS Rebinding — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: DNS rebinding defeats "resolve-once" SSRF allowlists. Server validates a user-supplied domain by resolving it once to a public IP, then re-resolves (or reuses the connection) to an internal IP on the actual fetch. Targets backend fetchers, webhooks, preview crawlers.

## 1. CORE CONCEPT

信任边界建立在「DNS 解析结果」上，但**解析与请求可能分离**：
```
客户端提交 attacker.example
  服务端第1次解析 → 1.2.3.4（公网，通过 allowlist 校验）
  服务端第2次解析/复用连接 → 10.0.0.5（内网，实际请求）
```
绕过了「只接受公网 IP」的校验。

## 2. DETECTION & PAYLOADS

### Identify resolve-once boundary
```text
# 直接内网 IP 被拒，但域名放行 → 疑似只解析一次
http://127.0.0.1/        -> blocked
http://attacker.example/ -> allowed (server resolves it)
```

### Attacker-controlled DNS (TTL=0, dual A)
```
attacker.example  A  1.2.3.4   (first resolution, passes check)
attacker.example  A  10.0.0.5   (second resolution, actual fetch)
```
- `TTL=0` 强制短时间内二次解析拿到不同结果。
- 部分实现用连接级缓存 —— 需让两次解析落在不同连接/时间点。

### Anti-rebinding gap
- 健全实现会对同域名**多次解析并比对**一致才继续；缺此检查即可重绑定。
- 云元数据：`169.254.169.254` 可达性证明（只证可达，**不读取 IAM 凭据**）。

## 3. TESTING CHECKLIST
```
□ 确认服务端有「后端请求用户域名」行为且只解析一次做校验
□ 直接内网 IP 被拒 / 域名放行 差分成立
□ 自建 TTL=0 双 A 权威 DNS 验证二次解析不一致
□ 测 anti-rebinding 缺失（多次解析比对）
□ 云元数据只证可达不读凭据
```

> 判定硬门槛：服务端**实际请求落到内网/元数据地址并返回其响应**才构成绕过；仅「能提交域名」不构成。红线：自有授权靶场、不指向真实第三方内网、不读取云凭据。
