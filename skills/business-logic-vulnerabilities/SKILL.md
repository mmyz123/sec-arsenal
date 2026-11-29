---
name: business-logic-vulnerabilities
description: >-
  Business logic vulnerability playbook. Use when reasoning about workflows, race conditions, price manipulation, coupon abuse, state machines, and multi-step authorization gaps.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整利用场景/载荷/命令见 `references/business-logic-vulnerabilities_details.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 测试清单 · 方法论）。具体利用步骤按需 Read 该参考文件。

# SKILL: Business Logic Vulnerabilities — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: Business logic flaws are scanner-invisible and high-reward on bug bounty. This skill covers race conditions, price manipulation, workflow bypass, coupon/referral abuse, negative values, and state machine attacks. These require human reasoning, not automation. For specific exploitation techniques (payment precision/overflow, captcha bypass, password reset flaws, user enumeration), load the companion [SCENARIOS.md](./SCENARIOS.md).

> **执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **这类漏洞工具扫不出来，思路就是"把业务当状态机拆"**：先画出正常流程的**状态与迁移**（下单→支付→发货→退款），再逐条问三个问题——① 这条迁移能不能跳过前置校验？② 迁移条件里的字段客户端能不能改？③ 同一迁移并发做两次会怎样？
> ② **钱、身份、流程四问**（对应 §2.2 通用四问）：**钱** = 金额/数量/优惠/余额/状态哪里能改？**身份** = uid/role/tenant/owner/status/deviceId 哪里能传？**流程** = 多步能不能跳步、回退、并发重放？
> ③ **构造要有对照**：每个篡改点都用「原值 / 篡改值」两次 `repeater.send` 对比，**只报有业务含义的差异**（用 F6 `match` 前置过滤或 F5 `diff.autoBaseline` 抑制时间戳/随机数噪声），别把"报错信息变了"当漏洞。
> ④ **判成功信号**：不是"报错了"，而是**业务后果发生了**——余额没扣但券用了、退款额 > 原单、订单状态是已发货但未支付。
> ⑤ **失败换维度**：同一参数改不通时，换**维度**而非换值：换**角色**（普通用户 vs 会员 vs 管理员）、换**时序**（先做 A 再做 B，而非单点直冲）、换**多步组合**（领券→下单→退单的链条）。
> ⑥ **高价值入口**：签到/抽奖/秒杀（改次数）、优惠券叠加规则（互斥绕过）、邀请归属（自邀请刷奖励）、退款/售后（超额退款）、导出中心（`ids` 数组插他人 ID）。这些是最容易出高危的地方。
> ⑦ **批量/并发用原生能力**：竞态走 `repeater.race {"count":5}`（≤5 轮，异常即停）；限流绕过先跑 `ratelimit.probe {"url":…,"count":20,"concurrency":5}` 拿到 `rateLimited`/`windowGuessSec`/`retryAfters` 再设计，别硬冲。

### 速查（基于原文）

- **触发关键词**：`race conditions`、`price manipulation`、`workflow bypass`、`coupon/referral abuse`
- **核心检测**：
  ```text
  POST /api/use-coupon    ← send 20 parallel requests
  POST /api/redeem-gift   ← same coupon code, parallel
  POST /api/withdraw-funds ← same balance, parallel
  ```
- **验证要点**：
  - "What if I skip step N?" (workflow/step skip)
  - "What if I send negative/zero/MAX values?" (price/value manipulation)
  - "What if two users do this simultaneously?" (race condition)
  - 2FA bypass by direct URL access after password step
  - Apply multiple conflicting coupons / race condition double-spend gift card

### Extended Scenarios

Also load [SCENARIOS.md](./SCENARIOS.md) when you need:
- Payment precision & integer overflow attacks — 32-bit overflow to negative, decimal rounding exploitation, negative shipping fees
- Payment parameter tampering checklist — price, discount, currency, gateway, return_url fields
- Condition race practical patterns — parallel coupon application, gift card double-spend 用 secbrowser group send（secbrowser 等价：`repeater.race {"count":N}` 一次发 N 并发）
- Captcha bypass techniques — drop verification request, remove parameter, clear cookies to reset counter, OCR with tesseract
- Arbitrary password reset — predictable tokens (`md5(username)`), session replacement attack, registration overwrite
- User information enumeration — login error message difference, masked data reconstruction across endpoints, base64 uid cookie manipulation
- Frontend restriction bypass — array parameters for multiple coupons (`couponid[0]`/`couponid[1]`), remove `disabled`/`readonly` attributes
- Application-layer DoS patterns — regex backtracking, WebSocket abuse

---

## 9. TESTING APPROACH

```
For each business process:
1. Map the INTENDED flow (happy path)
2. Ask: "What if I skip step N?"
3. Ask: "What if I send negative/zero/MAX values?"
4. Ask: "What if I repeat this step twice?" (idempotency)
5. Ask: "What happens if I do A then B instead of B then A?"
6. Ask: "What if two users do this simultaneously?"
7. Ask: "Can I modify the 'trusted' status fields?"
8. Think from financial/resource impact angle → highest bounty
```

---

## 10. HIGH-IMPACT CHECKLISTS

### E-commerce / Payment
```
□ Negative quantity in cart
□ Apply multiple conflicting coupons
□ Race condition: double-spend gift card
□ Skip payment step directly to order confirmation  
□ Refund without return (trigger refund on delivered item via state change)
□ Currency rounding exploitation
```

### Authentication / Account
```
□ 2FA bypass by direct URL access after password step
□ Password reset token reuse after email change
□ Email verification bypass (change email after verification)
□ OAuth account takeover via email match
□ Register with existing unverified email
```

### Subscriptions / Limits
```
□ Access premium features after downgrade
□ Exceed rate/usage limits via parallel requests
□ Referral loop for infinite credits
□ Free trial ≠ time-limited (no enforcement after trial)
□ Direct API call to premium endpoint without subscription check
```

> 具体载荷/命令/利用步骤（价格/数值篡改、竞态、流程跳步、优惠券叠加、账户/权限逻辑、API 逻辑、订阅/层级、文件上传业务逻辑等 §1–§8 完整场景）见 `references/business-logic-vulnerabilities_details.md`（需要时显式 Read）。
