---
name: websocket-security
description: >-
  WebSocket handshake, CSWSH, and common flaws, executed via secbrowser RPC (ws.enable/list/frames + F4 ws.mitm / ws.intercept.*). Use when apps use real-time channels, chat, notifications, or WS-backed APIs.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整 CSWSH PoC 脚本见 `references/websocket-security_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 协议指纹 · 测试清单 · 检测方法论 · 常见缺陷）。具体 PoC/利用脚本按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：握手走 `browser.navigate` + `browser.packetList/packetDetail` 看 `Upgrade`/`Sec-WebSocket-Key`/`Origin` 是否校验（CSWSH）；帧内容用 `ws.enable`（须在建连**前**开）→ `ws.list` → `ws.frames {requestId}` 观察收/发；**要改帧**开 `ws.mitm.setEnabled {"enabled":true,"intercept":true}` → `ws.intercept.list` → `ws.intercept.forward {"id":N,"payload":"改后内容"}` / `ws.intercept.drop`；大消息/高频消息压测走 `repeater.race`。


**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

# SKILL: WebSocket Security

> **AI LOAD INSTRUCTION**: This skill covers WebSocket protocol basics, cross-site WebSocket hijacking (CSWSH), practical tooling bridges, and common vulnerability classes. Apply only in **authorized** tests; treat tokens and message content as sensitive. For REST/GraphQL companion testing, cross-load **[api-sec](../api-sec/SKILL.md)** when present in the workspace.

### 速查（基于原文）

- 触发关键词：实时通道/WS、CSWSH、握手 Origin 校验、消息注入
- 核心检测：CSWSH PoC 脚本见 `references/websocket-security_details.md`（实验室/授权目标专用）
- 验证要点：
  - Confirm whether `Origin` is checked, cookies sent (SameSite), subprotocol/custom headers required
  - Reconnect with another user's cookie jar; compare subscription topics and data leakage
  - Flag `ws://` in production; verify TLS/HSTS
  - Fuzz JSON/text payloads for injection (mirror HTTP API testing)

## 0. QUICK START

During proxy or raw traffic review, watch for:

```http
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 13
Sec-WebSocket-Protocol: optional-subprotocol
```

Server success response indicators:

```http
HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
```

**中文路由提示**：在 Burp/浏览器 DevTools 里筛 `101` 与 `Upgrade: websocket`；深度 API 测试从 `api-sec` 技能对齐认证与授权模型。

---

## 1. PROTOCOL BASICS

### Client request (typical)

- **`Upgrade: websocket`** and **`Connection: Upgrade`** — required upgrade handshake.
- **`Sec-WebSocket-Key`** — base64 nonce; server hashes with magic GUID and responds with **`Sec-WebSocket-Accept`**.
- **`Sec-WebSocket-Version: 13`** — current standard version for browser interoperability.

### Server response

- **`HTTP/1.1 101 Switching Protocols`** — handshake complete; subsequent frames are WebSocket binary/text frames per RFC.

Minimal conceptual flow:

```text
Client: HTTP GET + Upgrade headers
Server: 101 + Sec-WebSocket-Accept
Channel: framed messages (text/binary), ping/pong, close
```

---

## 2. CROSS-SITE WEBSOCKET HIJACKING (CSWSH)

### Condition

- The server **does not validate `Origin`** (or equivalent binding) on the WebSocket handshake, **and**
- The victim has an **active session** (cookie-based or browser-stored creds) to the target site.

Then a malicious page loaded in the victim’s browser may open a WebSocket **as the victim**, similar in spirit to CSRF but for a **persistent bidirectional channel**.

### Proof-of-concept pattern (laboratory / authorized target only)

> 具体 PoC 脚本见 `references/websocket-security_details.md`（需要时显式 Read）。

**Testing notes**: Confirm whether **`Origin`** is checked, whether **cookies** are sent (`SameSite` rules), and whether **subprotocol** or **custom headers** are required—missing checks increase CSWSH risk.

---

## 3. TESTING WITH SECBROWSER

WS 帧在 CEF 侧**只能观察、不能改写**（无原生 API），因此本类分两级执行。

### 一级：观察分析（`ws.*`，只读）

| RPC | 用途 |
|----|------|
| `ws.enable {"tabId":"可选"}` | 订阅 WS 帧捕获，**必须在页面建连前开启**，否则抓不到 |
| `ws.list {}` | 列出捕获到的连接 `{requestId/tabId/url/createdAt/closedAt/sent/received}` |
| `ws.frames {"requestId":"..."}` | 该连接全部帧 `{ts,dir(sent\|received),opcode,masked,payload}` |
| `ws.clear {}` | 清空已捕获连接 |

握手头（`Upgrade`/`Connection`/`Sec-WebSocket-Key`/`Sec-WebSocket-Version`/`Origin`）走常规路径：`browser.navigateAndCapture` 抓包 → `browser.packetDetail {id}` 读请求头；无帧时以握手响应判定。

### 二级：改帧 / 丢帧（F4 内建 WS MITM）

```
ws.mitm.setEnabled {"enabled":true,"intercept":true}   // 可选 port，默认 8892
ws.intercept.list {}                                   // {count, items:[{id,url,direction,opcode,payloadPreview,held}]}
ws.intercept.get {"id":N}                              // 完整帧内容
ws.intercept.forward {"id":N,"payload":"改后内容"}      // 放行（可改包后转发）
ws.intercept.drop {"id":N}                             // 丢弃该帧
```

- 拦截在本地中继进行，浏览器侧看到的是中继转发的流量；`wss://` 需在本地做 TLS 终止后作为 `ws://` 中继。
- **运行环境要求**：需启用 CEF 代理且本机可达 `port`（默认 8892）。
- 多标签：先 `browser.newTab` 再对含 WS 的标签调 `ws.enable`；F4 中继是全局的。

### 三级：外部代理（仅当需要改 TLS 上的 wss 帧）

以启动参数接管：SecBrowser-Agent `--proxy 127.0.0.1:8080` + `cert.setIgnoreErrors {"enabled":true}`，外部代理监听 8080 处理 WS。**WS 帧层观察仍以 `ws.*` 为准**，外部代理只负责改帧。

### 并发与频率

消息高频发送 / 竞态（重复扣减、重复领取）走 `repeater.race {"count":N}` 或 `intruder.run`，不在 WS 层手拼循环。

---

## 4. COMMON VULNERABILITIES

| Issue | Why it matters |
|-------|----------------|
| Missing **`Origin`** validation | Enables **CSWSH** from attacker-controlled pages |
| **Auth token in URL** (`wss://host/ws?token=...`) | Logs, proxies, Referer leakage, browser history |
| **No rate limiting** on messages | Abuse, brute force, DoS |
| **`ws://` instead of `wss://`** | Cleartext on the wire (MITM) |
| **Injection in message bodies** | SQLi, command injection, or XSS if content is stored/reflected elsewhere |

Example sensitive URL anti-pattern:

```text
wss://api.example.com/stream?access_token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

Prefer **Sec-WebSocket-Protocol**, **first-message auth**, or **cookie + CSRF token** patterns aligned with product constraints.

---

## 5. DECISION TREE

1. **Identify endpoint** — From JS bundles, Swagger, or `101` responses; note `wss` vs `ws`.
2. **Handshake review** — Are **`Origin`**, **Host**, and **Cookie** policies correct? Any token in query string?
3. **Session binding** — Reconnect with **another user’s** cookie jar 在 secbrowser; compare subscription topics and data leakage.
4. **CSWSH** — Load a **local HTML** page that connects to the target with victim session active; verify server rejects wrong **Origin** or uses non-cookie secret.
5. **Message semantics** — Fuzz JSON/text payloads for injection; mirror same logic as HTTP API testing.
6. **Transport** — Flag **`ws://`** in production; verify TLS and HSTS alignment.

---

## 6. RELATED ROUTING

- From **[api-sec](../api-sec/SKILL.md)** — authentication, authorization, IDOR, and rate limiting often **mirror** HTTP APIs behind the same WebSocket routes.

**中文**：WebSocket 常与 REST 共用会话与权限模型；从 `api-sec` 对齐同一后端的认证与资源边界。

> 具体载荷/命令/利用步骤见 `references/websocket-security_details.md`（需要时显式 Read）。
