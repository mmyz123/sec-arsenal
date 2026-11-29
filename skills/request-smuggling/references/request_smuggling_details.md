# HTTP Request Smuggling — 完整载荷 · 工具链 · 利用细节

本文件是 `request-smuggling` playbook 的参考细节层（P3 拆分产物）。薄核心 `SKILL.md` 已含完整「网页流执行适配」RPC 序列与 §0–§3/§5/§6 核心技法；本文件收 **TE.TE 混淆变体（§4）**、**工具表（§7）**、**检测决策树（§8）**，按需 Read。

---

## 4. TE.TE VULNERABILITIES

**模式**：前后端**都**声称处理 `Transfer-Encoding`，但对**哪个 TE 值生效**、是否合法判定不同 → 仍可能出现「一端认为未 chunked、一端认为 chunked」的等效 desync。

以下 **8 种混淆变体**用于探测解析分歧（单行展示；`\t` 表示真实 TAB）：

```http
Transfer-Encoding: xchunked
```

```http
Transfer-Encoding : chunked
```

```http
Transfer-Encoding: chunked
Transfer-Encoding: chunked
```

```http
Transfer-Encoding: x
```

```http
Transfer-Encoding:[TAB]chunked
```
（将 `[TAB]` 替换为实际 `\x09`。）

```http
 Transfer-Encoding: chunked
```
（行首一个空格。）

```http
X: X
Transfer-Encoding: chunked
```
（上一行值为 `X` 且下一行以 `Transfer-Encoding` 开头：利用**行延续 / 宽松头解析**，使某一 hop 将两行合并或拆错；`X` 与 `Transfer-Encoding` 之间为单个换行 `\n` 或 `\r\n`，按目标栈实测。）

```http
Transfer-Encoding
: chunked
```
（字段名与冒号处于**不同物理行**；部分解析器仍视为合法 `Transfer-Encoding: chunked`。）

**策略**：对每一对 (front, back) 枚举「哪一端接受该形变作为 `chunked`」；再结合 §2/§3 判断等效 CL.TE 或 TE.CL。

---

## 7. TOOLS

| 工具 | 用途 |
|------|------|
| **secbrowser — HTTP Request Smuggler**（BApp Store） | 自动化 desync 探测、常见变种、时间差检测 |
| **defparam/smuggler**（GitHub） | Python 脚本，批量生成/发送 smuggling 探针 |
| **dhmosfunk/simple-http-smuggler-generator**（GitHub） | 快速拼装 CL.TE / TE.CL 等原始报文模板 |

**用法建议**：先被动确认存在**前端+源站**双跳；再选最小破坏探针；对生产环境降低并发。

---

## 8. DETECTION DECISION TREE

```
                        Start: reverse proxy / CDN in path?
                                    |
                    NO -------------+------------- YES
                    |                               |
            Low classic smuggling                    |
            (still test H2 desync)                   v
                                            Can you send TE + CL together?
                                                    |
                              NO -------------------+------------------- YES
                              |                                         |
                      Test H2-only issues                    Front prefers which?
                      (pseudo-header, reset)                            |
                                        +-------------------------------+-------------------------------+
                                        |                               |                               |
                                   CL wins                          TE wins                         errors /
                                        |                               |                          connection
                                        v                               v                               |
                                   CL.TE probes                    TE.CL probes                    TE.TE obfuscation
                                   (Sec 0,2)                       (Sec 0,3)                       (Sec 4)
                                        |                               |                               |
                                        v                               v                               v
                              Time / content /                    Adjust chunk                     Pairwise matrix:
                              queue poisoning                     sizes + CL                      which hop accepts
                              signals?                            alignment                       which variant?
                                        |                               |                               |
                                        +-------------------------------+-------------------------------+
                                                                        |
                                                                        v
                                                              Confirm with second request
                                                              smuggled (replay-safe)
                                                              or Collaborator-style side signal
```
