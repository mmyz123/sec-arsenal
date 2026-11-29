---
name: race-condition
description: >-
  Race condition and TOCTOU testing for web apps. Use when testing one-time operations, concurrent HTTP abuse, rate-limit bypass, HTTP/2 single-packet attacks, and CWE-362-style synchronization gaps. Concurrent release is performed via secbrowser-agent repeater.race.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整攻击模式载荷、HTTP/1.1 末字节同步、HTTP/2 单包、CVE-2022-4037 参考、决策树见 `references/race_condition_details.md`；本文件只保留**可执行核心**（网页流适配 · 优先级表 · 核心概念 · secbrowser 原生并发 · 测试清单）。具体载荷/命令/利用步骤按需 Read 该参考文件。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **思路：先找到"读-改-提交"窗口，再决定用什么并发工具**。三类窗口——① 先查余额/库存再扣减（超卖、双花）；② 先查状态再改状态（重复领取、状态回退）；③ 先判优惠再结算（重复用券）。
> ② **取样要拿到真实业务请求**：用 `browser.packetList` 找写操作接口，或开 `packet.intercept.setEnabled {"enabled":true,"replayExisting":true}` 抓已加载页面的 XHR，再 `browser.packetDetail {id}` 拿完整请求体。
> ③ **三级并发，按能力选**：
>    - 单机并发（多数场景够用）→ `repeater.race {"count":5}`（**≤5 轮，异常即停**，遵守止损）
>    - 需要观察不一致结果 → 开 `diff.autoBaseline {"request":…,"samples":5}` 拿稳定基线，再并发同一请求，比对余额/状态行是否出现"两笔都成功"
>    - 需要精确同步释放（如秒杀开抢瞬间）→ `packet.intercept.setBreakpoints` + `packet.intercept.forward` 手动放行；多机协作才用 `race.distributed`
> ④ **判成功信号**：**一条业务不变量被破坏**——用 `assert.check {"op":"gt"|"lt"|"eq"}` 断言"扣减后余额应减少 N"，实际余额没减或变成负数 → 超卖成立。只看到 500 错误或超时**不算**竞态。
> ⑤ **失败换维度**：并发没复现多半是窗口太小——换**维度**：① 提高并发量（但仍受止损约束）② 找更靠后的窗口（如支付回调前的状态机）③ 检查是否有分布式锁/唯一约束（若有则该竞态不可利用，转查其他类）。
> ⑥ **超卖/重复领取必须留证据**：并发后立即 `repeater.send` 查余额/领取记录，`browser.tileTabs {"capture":true}` 截图固定证据。

### 速查（基于原文）
- 触发关键词：竞态条件 / TOCTOU / 并发滥用 / 限流绕过 / HTTP/2 单包攻击
- 核心检测：
```http
POST /api/v1/rewards/claim HTTP/1.1
Host: target.example
Authorization: Bearer <token>
Content-Type: application/json

{"reward_id":"welcome_bonus"}
```
- 验证要点：
  1. 并行下可复现的重复成功（非偶发单次重试）
  2. 服务端产物：两行记录/两个邮箱/余额错误
  3. 用 `x-request` 等标记关联日志
  4. 分类结果：预期 0/1 成功 vs N 成功或状态不一致

# SKILL: Race Conditions — Testing & Exploitation Playbook

> **AI LOAD INSTRUCTION**: Treat race conditions as **authorization/state integrity** issues: non-atomic read-then-write lets multiple requests observe stale state. Prioritize **one-time** or **balance-like** operations. Combine **parallel transport** (HTTP/1.1 last-byte sync, HTTP/2 single-packet via `repeater.race`) with **application evidence** (duplicate success responses, inconsistent balances, duplicate ledger rows). **Authorized testing only.** 中文路由：与「业务流程 / 优惠券 / 库存 / 一次性奖励」相关时，先读本 skill，并交叉加载 `business-logic-vulnerabilities`。

---

## 0. QUICK START — What to Test First

Target endpoints where **check** and **update** are unlikely to be a single atomic database operation:

| Priority | Operation class | Example paths / parameters |
|----------|------------------|----------------------------|
| 1 | One-time redeem / coupon / bonus | `redeem`, `apply_coupon`, `claim_reward`, `voucher` |
| 2 | Balance / quota / stock deduction | `transfer`, `purchase`, `reserve`, `inventory` |
| 3 | Invite / referral / signup bonus | `invite_accept`, `referral_claim` |
| 4 | Password / email / MFA verification | `verify_token`, `confirm_email`, `reset_password` |
| 5 | Idempotent-looking APIs without strong keys | `POST` that should succeed only once per user |

**First moves (conceptual)**:
1. Capture the **state-changing** request in a proxy.
2. Send **20–100** copies **as simultaneously as your tooling allows**.
3. Classify outcome: **0/1 expected successes** vs **N successes** or **inconsistent final state**.

---

## 1. CORE CONCEPT

### 1.1 TOCTOU (Time-of-check to time-of-use)

```
Thread A                    Thread B
   |                            |
   +-- CHECK (resource OK)      |
   |                            +-- CHECK (resource OK)  ← both see "OK"
   +-- USE / UPDATE             |
   |                            +-- USE / UPDATE           ← duplicate effect
```

**TOCTOU** means the **decision** (check) and the **mutation** (use) are not one indivisible step.

### 1.2 Non-atomic read-then-write

Typical vulnerable pseudo-flow:

```text
balance = SELECT balance FROM accounts WHERE id = ?
if balance >= amount:
    UPDATE accounts SET balance = balance - ? WHERE id = ?
```

Two concurrent requests can both pass the `if` before either `UPDATE` commits.

### 1.3 Database-level vs application-level locking gaps

| Layer | What goes wrong |
|-------|------------------|
| **Application** | In-memory flag, cache, or session says "not used yet" while DB already updated — or the reverse. |
| **ORM / service** | Two instances, no distributed lock; each thinks it owns the decision. |
| **DB** | Missing `SELECT … FOR UPDATE`, wrong isolation level, or logic split across multiple statements without transaction. |
| **API gateway** | Per-IP rate limit is **check-then-increment** — parallel burst passes duplicate checks. |

**Hint**: `UNIQUE` constraints and **idempotency keys** often eliminate entire bug classes — test whether the app **enforces** them on the hot path.

---

## 5. 并发竞态测试（secbrowser 原生 · 唯一执行入口）

> **执行边界（强制）**：本 playbook 不出现 repeater.race / Burp / 自写 Python 并发脚本等命令行竞态工具；全部并发由 `secbrowser-agent` 的 `repeater.race` 完成（遵循「网页流执行适配」与 §7 报告门禁）。

### 5.1 同端点同闸门（gate）释放
- 用 `repeater.race {"count":N}` 对同一端点发 N 个并发请求，secbrowser 在传输层做同步释放（支持 HTTP/2 single-packet 同字节同步），无需安装 Burp 或自写脚本。
- 调用示例：
  ```json
  {"op":"repeater.race","count":30,"requests":[{"method":"POST","url":"https://target/api/use-coupon","headers":{"x-request":"$i"},"body":"{...}"}]}
  ```
- 日志关联：在每副本加唯一头（如 `x-request: $i`），`repeater.race` 支持占位替换，便于比对响应、识别哪一份命中竞态。

### 5.2 多端点同闸门
- 一个写操作（state change，POST target-1）配多个读操作（GET target-2）经同一次 `repeater.race` 同步释放，拓宽 TOCTOU 观测窗口。
- 把 target-1 / target-2 的请求都放进 `repeater.race` 的 `requests[]` 数组，统一 `count` 释放。

### 5.3 判定
- 比对 N 份响应：若本应单次的动作（扣券 / 发货 / 提现 / 绑定）出现重复生效、余额或状态异常，记为竞态命中（CWE-362）。

---

## 测试清单（TEST CHECKLIST）

- [ ] **优先级表**（§0）逐类过：一次性兑换/余额库存/邀请/验证/幂等 API
- [ ] **核心概念**：识别 TOCTOU / 非原子读改写 / 锁缺失（§1）
- [ ] **取样**：`browser.packetList` / `packet.intercept` 抓真实写操作请求
- [ ] **并发**：`repeater.race {"count":N}`（≤5 轮止损，异常即停）
- [ ] **判成功**：业务不变量被破坏（`assert.check` 断言余额/状态），非 500/超时
- [ ] **失败换维度**：提高并发 / 找更靠后窗口 / 查分布式锁与唯一约束
- [ ] **证据**：并发后立即查余额/记录，`browser.tileTabs {"capture":true}` 截图
- [ ] **攻击模式载荷**：双兑换/限流绕过/多步管线（参考 details §2）
- [ ] **传输层**：HTTP/1.1 末字节 / HTTP/2 单包（参考 details §3/§4）

> 具体攻击模式载荷、HTTP/1.1 末字节同步、HTTP/2 单包、CVE-2022-4037 参考、决策树见 `references/race_condition_details.md`（需要时显式 Read）。

---

## Related

- **business-logic-vulnerabilities** — workflow, coupon abuse, and logic-first checklists (`../business-logic-vulnerabilities/SKILL.md`).
