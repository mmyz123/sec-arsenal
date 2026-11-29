---
name: http2-attacks
description: >-
  HTTP/2 specific attacks testing (Rapid Reset CVE-2023-44487, CONTINUATION
  flood CVE-2024-27316, and H2->H1 downgrade desync). Use when the edge
  supports HTTP/2 (ALPN h2) with a proxy/load-balancer in front. Focus is
  DoS-resistance and framing-edge probing — NOT full request smuggling
  (see request-smuggling for H2 downgrade desync chains).
---

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。

> **本类 secbrowser 验证思路**：HTTP/2 专项攻击聚焦**实现缺陷**而非参数注入。① 先确认边缘支持 h2（ALPN、`HTTP/2 200`）。② 测三类：**Rapid Reset**（HEADERS 开流后立即 RST_STREAM，流 ID 不复用、高比率取消——测服务端是否维护未完工流状态导致资源耗尽）、**CONTINUATION flood**（发送不带 END_HEADERS 的连续 CONTINUATION 帧、不结束头块——测头缓冲是否无限增长）、**H2→H1 降级走私**（伪头/`:method` 异常字符翻译行为，链见 request-smuggling）。③ 判定：服务端延迟陡增/连接中断/5xx 比率上升——**只测抗性**。④ 红线（最严）：**只限授权自有/测试环境、极低速、限制并发、不实际打瘫**；不复用生产连接池；不洪泛。本类默认**静态评估 + 低速率探针**，不在真实生产环境跑满载。

**执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查
- 触发关键词：边缘支持 HTTP/2（ALPN h2）、反代/负载均衡前置、高并发接口
- 核心检测（三类）：
```text
Rapid Reset:   HEADERS(stream=N) + RST_STREAM(N) 高频取消未完工流
CONTINUATION:  连续 CONTINUATION 帧 无 END_HEADERS（头块不结束）
H2->H1 降级:   :method/:path 异常字符 经翻译层到 H1
```
- 验证要点：
  - Rapid Reset：流 ID 不复用 + 高取消比率，观察服务端未完工流状态积累
  - CONTINUATION flood：头缓冲是否无限增长（连接挂起/内存）
  - 与 request-smuggling 区分：本类测 DoS/降级边界，不测 CL.TE/TE.CL 分帧走私

# SKILL: HTTP/2 Attacks — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: HTTP/2 implementation attacks — Rapid Reset (CVE-2023-44487), CONTINUATION flood (CVE-2024-27316 family), and H2→H1 downgrade desync. Targets edge servers / proxies that speak h2. This is DoS-resistance and framing-edge testing, NOT classic request smuggling (see request-smuggling).

## 1. CORE CONCEPT

HTTP/2 的多路复用与头压缩引入 H1 没有的攻击面：
- **Rapid Reset**：客户端开流（HEADERS）后立即 RST_STREAM，利用服务端维护「未完工流」状态的不对称成本，用极小带宽打高资源消耗。
- **CONTINUATION flood**：发送连续 `CONTINUATION` 帧且**永不带 END_HEADERS**，使服务端无限缓冲头块。
- **H2→H1 降级**：边缘 h2、回源 h1 时伪头/异常字符翻译不一致 → 走私（详见 request-smuggling）。

## 2. DETECTION & PROBES

### Rapid Reset (low-rate, resistance probe)
```text
for each stream N (odd, client-initiated):
  HEADERS (stream=N, :method=GET, :path=/health, END_STREAM)
  RST_STREAM (stream=N, NO_ERROR)        # cancel before completion
  # do NOT reuse N; rely on server tracking unfinished streams
```
- 判定信号：单位取消速率下服务端延迟/内存/CPU 偏离基线；**只做低速率差分**，不满载。

### CONTINUATION flood
```text
HEADERS (stream=1, END_STREAM, NO END_HEADERS)
CONTINUATION (stream=1)   # repeated, no END_HEADERS
CONTINUATION (stream=1)   # ...
```
- 判定信号：连接挂起 / 服务端内存随帧数线性增长 / 最终 GOAWAY。

### H2→H1 downgrade
- `:method`/`:path` 含异常字符、`Transfer-Encoding` 在 h2 重复与大小写——翻译到 h1 时边界差异（链见 request-smuggling）。

## 3. TESTING CHECKLIST
```
□ 确认边缘 ALPN 支持 h2
□ Rapid Reset 低速率差分（未完工流状态成本）
□ CONTINUATION flood（头块不结束的缓冲增长）
□ H2->H1 降级异常字符翻译（链 request-smuggling）
□ 只测抗性，记录基线 vs 攻击延迟/5xx 比率
```

> 判定硬门槛：服务端在**低速率探针**下即出现资源/延迟异常偏离基线才记发现；满载打瘫**不合规**。红线（最严）：**仅授权自有/测试环境、极低速、限并发、不复用生产连接池、不洪泛**；本类默认静态评估 + 低速率探针。
