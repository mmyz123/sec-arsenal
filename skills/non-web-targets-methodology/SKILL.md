---
name: non-web-targets-methodology
description: >-
  Methodology index for non-Web / non-Android targets. Covers cloud config (IAM/S3/buckets), container/K8s, IoT/firmware, binary/reverse-engineering, internal/AD, supply-chain/CI-CD, smart-contract/blockchain, desktop clients. This host only has automated bases for Web (Part 1) + Android (Part 2 secdroid); this playbook provides OWASP grading (CWE/Top 10), test approach, and per-class external-tooling list. Before loading, confirm external tooling / authorized target / compliance constraints are ready; it does not replace a dedicated base.
---

**执行契约（照 sec-workflow 执行）**：须在 `sec-workflow` 编排下加载（§3.2 路由 / §3.3 调用契约 / §7 报告门禁）。本 playbook 仅提供方法论口径与路由指针，**不绑定本机底座**；实测任何一类前，必须先确认「外接工具 + 授权靶机 + 合规红线」三件套就绪，并在 finding 注明所用工具与证据来源。落库前仍须对照本 playbook 的 CWE/OWASP 口径；输出对齐 `sec-report` §1.1。

# SKILL: Non-Web / Non-Android Targets — Methodology Index

> **AI LOAD INSTRUCTION**: Load when the authorized target is NOT a website/Web app and NOT an Android APK — i.e. cloud, container, IoT/firmware, binary, internal AD, supply-chain, smart-contract, or desktop app. This is a methodology index only; it routes each class to its required external tooling and gives the OWASP/CWE grading baseline. Do NOT fabricate "tested" status for classes with no prepared tooling.

### 速查（基于原文）

- **触发关键词**：云配置、容器/K8s、IoT/固件、二进制/逆向、内网/AD、供应链/CI-CD、智能合约、桌面客户端、无本机底座
- **核心检测**：依目标类型选 OWASP Top 10 / FSTM / K8s Top10 + 外接工具（ScoutSuite/trivy/binwalk/Ghidra/Impacket/Slither…）
- **验证要点**：
  - 先判定目标类型并列出 3–5 高频弱点（对照对应 OWASP）
  - 外接工具/靶机未就绪 → 显式标注「本机无底座 / 红线外未测」，禁止写成「无漏洞」
  - 落库 finding 须含静态/动态证据 + 影响证明 + 所用工具名，无证据按 `pending_dynamic` 收

## 1. WHEN TO LOAD THIS SKILL

Load at `sec-workflow` Phase A "target-type decision" — when the target class falls below and this host has no dedicated base built yet. Use to: (a) clarify that class's test approach and OWASP/CWE baseline; (b) list required external tooling; (c) flag "no local base, needs external tooling before real test".

## 2. CLASS → TOOLING → OWASP/CWE MAP

| Target type | Authority framework / typical vuln classes | CWE | External tools (must self-provide) |
|---|---|---|---|
| Cloud config | **OWASP Cloud-Native Top 10 (CNAS-1..10)** / OWASP ASVS; over-granted IAM, public S3/buckets, unprotected IMDSv1 metadata, hardcoded keys | CWE-269 / CWE-306 / CWE-732 / A05 | Cloud CLI / ScoutSuite / Prowler / Cloudsplaining |
| Container / K8s | **OWASP Kubernetes Top 10 (K01–K10)**: K01 insecure workloads, K02 supply chain, K03 over-permissive RBAC, K08 secret mgmt failure, K10 outdated components | CWE-250 / CWE-668 / CWE-269 / A05 | kubectl / trivy / kube-hunter / kube-bench |
| IoT / firmware | **OWASP IoT Top 10** + **FSTM 9 stages** (recon→obtain→analyze→extract FS→analyze FS→emulate→dynamic→runtime→exploit); hardcoded creds, debug interfaces, backdoors | CWE-798 / CWE-119 / CWE-1188 / A05 | binwalk / Ghidra / QEMU / JTAG-UART probe / Burp |
| Binary / RE | Memory corruption, logic flaws, deserialization, update hijack | CWE-119 / CWE-502 / CWE-494 / A08 | Ghidra / Frida / gdb / dnSpy / CodeQL |
| Internal / AD | **MITRE ATT&CK / OWASP**; delegation abuse, PTH, ACL misconfig, Kerberoasting, BloodHound attack paths | CWE-522 / CWE-269 / CWE-287 / A07 | Impacket / BloodHound / CrackMapExec / Certipy |
| Supply-chain / CI-CD | **OWASP A08:2025 + SLSA**; dependency poisoning, CI secret leak, build tampering; SBOM (CycloneDX/SPDX), signing (Cosign/in-toto) | CWE-506 / CWE-829 / CWE-494 / A08 | pip-audit / Semgrep / trivy / Syft / Grype |
| Smart-contract / blockchain | **SWC Registry** (SWC-107 reentrancy, SWC-115 missing authz, SWC-101 integer overflow, etc.); **OWASP Smart Contract Top 10** | SWC-107 / SWC-115 / A03 | Slither / Foundry / Mythril / Echidna |
| Desktop client | Deserialization, DLL hijack, update hijack, local privilege escalation | CWE-502 / CWE-426 / CWE-427 / A08 | dnSpy / Process Monitor / Procmon / Frida |
| ICS / SCADA | **OWASP ICS/SCADA Top 10** (CWE-119 buffer, CWE-20 input validation, CWE-22 path traversal, CWE-287 auth, CWE-79 XSS) | CWE-119 / CWE-20 / CWE-22 / CWE-287 | Dedicated OT tools / Wireshark / protocol analyzers |

## 3. QUICK TRIAGE

1. Decide which class the target belongs to; list 3–5 high-frequency weaknesses (against the relevant OWASP Top 10 / FSTM / K8s Top 10).
2. Confirm external tooling and authorized target ready — if NOT, explicitly flag "no local base / out of scope (compliance)", DO NOT write "no vulnerability".
3. Design read-only/detection-mode probes per that class's OWASP/CWE baseline; any write/delete/brute action must first clear compliance constraints and user authorization.
4. A finding MUST include: static/dynamic evidence, impact proof, tool name used; without evidence mark `pending_dynamic` as "theoretical risk / conditional inclusion".

## 3.5 攻击面 / 业务形态 → 假设路线图（假设驱动入口，先查这里）

> 与网页侧 `logic_vuln.md` §0、安卓侧 `mobile_logic_vuln.md` §0 对称。**先看形态 → 主动猜，再动手**；不要拿到工具就只跑默认扫描。
> 用法：判定目标类后对照下表，列出**优先猜的假设方向**（而非泛泛"测 OWASP 全类"）。表外猜到同样有效。

> **⚠ 三类必测模式（防系统性漏测 · 填表前先刻进脑子）**
> 历史复盘证明，下面三类是「预判列了、却没真测出漏洞」的重灾区——不是表没覆盖，是**只列了读、只按类外推、只单请求看响应**：
> 1. **写操作必测归属校验**：每个形态都单独测其 create/update/delete（桶写、Secret 改、角色提权、合约 `mint`/`withdraw`、ICS 寄存器写）的归属鉴权，**不只测读/list**。越权改删类漏洞几乎都长在写操作。红线禁的是破坏性动作，不是测写接口——非破坏性探测照做。
> 2. **资源/端点级结论，不按类外推**：测了某 API/接口/资源的读有权限 ≠ 同资源的写/删/跨账号访问有权限——**不同接口不同鉴权代码路径**。逐资源标 `tested`/`not_tested`，禁止「这类安全」式外推。
> 3. **序列 / 状态型必须连起来测**：凡出现「A 无鉴权且 A 改了 B 的鉴权字段」「同一 token/凭据用两次」「先删后读篡改归属」「状态可回退/并发改（合约重入、已退款重开）」——必须把相关接口**串成一条链测**，单请求看响应测不出。命中用预判 `链:` 列串起来。

| 目标形态 | 优先猜的假设方向与典型绕过点 |
|---|---|
| 云 / 对象存储 | 公共桶（列举/直读）→ 上传可执行/可覆盖；桶策略只挡写不挡读；预签名 URL 可枚举/过期失效；跨账号访问（用 A 的凭据读 B 的桶） |
| 云 / IAM 身份 | 权限过大（`*:*` 通配）→ 提权到其他角色；未使用的 AK/SK 泄露在代码/CI/镜像层；临时凭据可复用/无过期；服务间信任（信任任意角色的 assume role） |
| 云 / 元数据服务 | IMDSv1 可用（无 hop limit）→ SSRF 拿临时凭据；元数据凭据可直接用；容器内 metadata 未隔离 |
| 容器 / K8s | RBAC 过宽（可读 Secret / exec 进 Pod）→ 横向；Secret 以 env/ConfigMap 明文挂载；privileged / hostPath / hostPID 逃逸；镜像用了无 pin 的 latest → 供应链替换；网络策略缺失 → 跨 Pod 扫描 |
| 镜像 / 供应链 | 基础镜像陈旧带 CVE；`pip`/`npm` 锁缺失 → 依赖投毒；构建未签名 → 部署可被替换；CI 密钥在构建日志/镜像层泄露；`curl \| sh` 类安装 |
| IoT / 固件 | 固件可提取（binwalk）→ 硬编码凭据/私钥；调试口（JTAG/UART/telnet）未关；默认口令；更新包不校验签名 → 植入；云端下发指令无鉴权 |
| 二进制 / 桌面客户端 | 反序列化入口（自定义 DataContract / MFC / .NET BinaryFormatter）；DLL / 侧加载劫持；更新机制（URL 是否 https、是否签名）；本地提权（服务/计划任务权限）；协议明文 |
| 内网 / AD | 委派滥用（无约束委派可 PTH）；票据滥用；ACL 权限过宽（GenericWrite/WriteDacl）；Kerberoasting 弱加密；BloodHound 最短攻击路径；AD CS 证书服务滥用 |
| 智能合约 | 重入（send 后才改 state）；访问控制缺失（ anyone 可调 mint/withdraw）；整数溢出/精度；预言机操纵；签名可重放（无 nonce/deadline）；升级代理权限；事件缺失导致逻辑错乱 |
| ICS / 工控 | 无认证的协议指令；固件更新不校验；PLC 寄存器可写 → 工艺参数篡改；网络隔离缺失；硬编码凭据 |
| SaaS / 多租户 | 租户隔离（跨租户读写他人数据）；子账号权限继承过宽；API 网关绕过（直调后端）；Webhook 回调可控；审计日志缺失 |

**通用四问**（任何非 Web 目标都问一遍）：
1. **钱 / 资源**：谁能创建、删除、消耗配额？计费或限额在哪校验、是否只在客户端？
2. **身份**：凭据在哪存、谁能读？权限边界在哪定义、有没有通配？
3. **数据**：敏感数据（凭据/密钥/个人/生产）落在哪、明文还是加密、谁能读？
4. **执行链**：更新/部署/指令下发通道的真实性怎么验？签名/HTTPS 有没有，还是只靠信任？

**外接工具未就绪时**：把上表已列出的假设**照写进预判清单**并标 `无效(工具未覆盖)` + reason，**禁止因工具缺失就不写**（等于把"没测"伪装成"没问题"）。工具到位后按清单逐条补。

## 4. RELATED ROUTES

- Web testing (Part 1): see `sec-workflow` §3.2 column E playbooks；假设路线图见 `sec-workflow/references/logic_vuln.md` §0
- Android testing (Part 2): `secdroid` + `frida-android-ui-driver` + each `android-*` playbook；假设路线图见 `sec-workflow/references/mobile_logic_vuln.md` §0
- 假设预判统一格式：`tmp/逻辑漏洞预判.md`（Web）/ `tmp/移动端漏洞预判.md`（安卓）/ 非 Web 并入前者并在路径标注目标类
- Deep analysis engine (on demand): `vuln-analysis-hub` (binary/CodeQL/Semgrep)

## 5. REFERENCES

- OWASP IoT Project + FSTM: https://wiki.owasp.org/index.php/OWASP_Internet_of_Things_Project  ·  FSTM: https://github.com/scriptingxss/owasp-fstm
- OWASP Kubernetes Top 10: https://owasp.org/www-project-kubernetes-top-ten/
- OWASP Cloud-Native Application Security Top 10 (CNAS-1..10): https://owasp.org/projects/cloud-native-application-security-top-10
- OWASP Top 10 CI/CD Security Risks: https://owasp.org/www-project-top-10-ci-cd-security-risks/
- OWASP A08:2025 Software and Data Integrity Failures: https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/
- SWC Registry: https://swcregistry.io/
- OWASP ICS/SCADA Top 10 (within IoT Project page): https://wiki.owasp.org/index.php/OWASP_Internet_of_Things_Project
