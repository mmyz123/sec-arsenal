---
name: deserialization-insecure
description: >-
  Insecure deserialization playbook. Use when Java, PHP, or Python applications deserialize untrusted data via ObjectInputStream, unserialize, pickle, or similar mechanisms that may lead to RCE, file access, or privilege escalation.
---

> **P3-CORE-SPLIT**：本 playbook 已拆分为薄核心 + 参考文件。完整 gadget 链·载荷构造·工具链细节见 `references/deserialization_payloads.md`；本文件只保留**可执行核心**（网页流适配 · 速查 · 路由 · 指纹识别 · 各语言测试清单 · 检测方法论 · 防御）。具体 ysoserial/PHPGGC 命令、各语言 gadget 内部细节按需 Read 该参考文件。

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：按下述 ①–⑦ 步执行（secbrowser 唯一执行底座）。
> ① **怎么想（思路来源）**：反序列化的价值在于**一条输入拿到代码执行**，但本类在网页流的可达性最窄，所以先问「**这个输入在浏览器可控的链路上吗**」。入口按可达性排序：Cookie / `remember-me` 里的序列化 token（**最高频，纯网页可达**）· `JSESSIONID` 之后的服务端 session 反序列化 · 内存马/无状态 session 方案 · 消息队列与 RPC 内部链路（一般不可达）· REST 消息体（JSON/XML/二进制协议）· 备份/导入文件。2026 年的新面：**框架自身在处理"可信内容"时的反序列化缺陷**（模板引擎、表达式引擎的 eval/模板注入、LLM 应用里被 Agent 读取的不可信文件），本质同源——**不可信数据被当代码/模板解释**。
>
> ② **怎么构造（按可达性分层）**：
> - **Cookie/Token 层（优先，且要对比签名）**：改 Cookie 值看是否 500/反序列化报错 · 改签名看是否仍被接受（**签名无效仍能反序列化 = 高危**）· 换序列化格式试探（Java 的 `rO0AB`/`aced0005` Base64 头特征、Django 的 pickle 头、.NET 的 `AAEAAAD`）
> - **密钥/密钥复用**：`secretKey`（Shiro rememberMe）、固定 AES 密钥、反序列化 AES 密钥是默认值 —— 这是"**打密钥**而非"打载荷"的思路
> - **载荷层（只做无害标记，不做真实利用）**：注入无害探测串，观察是否触发异常/外连 —— **不生成真实 RCE gadget 链**
> - **无回显判定**：`webhook.start` 起本地回调，若目标加载外部资源（LDAP/RMI/DNS）会回连 → 证明出网能力
> - **框架 CVE 映射（2026 新增，供应链面）**：OWASP Top 10:2025 已把 **Software Supply Chain Failures 提到 A03**。含义是——不只测"目标自己的反序列化"，也要问"**目标依赖了什么已知有反序列化 CVE 的组件**"（`recon.fingerprint` 看技术栈 → 查对应 CVE 的触发路径是否在本应用可达）
>
> ③ **怎么判成功/失败信号**：
> - 反序列化发生：响应出现语言/库特征异常（`ObjectInputStream`、`java.lang.ClassNotFoundException`、`.NET` 二进制异常、`jsonpickle`/`pickle` 报错）——**这证明"不可信数据被反序列化"成立**
> - 危险级别证据：签名无效/密钥已知仍被反序列化 → 从"配置不当"升为"可被利用链"
> - 失败信号：`500` 但无任何反序列化特征（只是参数校验失败）→ 不是本类；统一 400 → 多半已在网关层拦
> - 若有 `recon.fingerprint` 报出组件版本 → 对照 CVE 判断是否命中已知漏洞触发路径
>
> ④ **失败换哪个维度**：① 换入口维度（Cookie → JWT/session → 消息体 → 文件上传）② 换"打密钥"而非"打载荷"（找默认密钥/公开密钥，密钥泄露时反序列化直接可利用）③ 换框架面（自有反序列化 → 依赖组件已知 CVE）④ 换判定手段（无回显转 OOB）⑤ 换载体（把不可信数据送进"模板/表达式"这类解释器）
>
> ⑤ **具体 RPC 序列**：
> ```
> # 1) 找序列化载体（Cookie/Token 优先）
> agent.reconSummary {"includeStorage":true}
> cookie.list {}                                       # 看 Set-Cookie 特征（JSESSIONID / rememberMe / token）
> recon.fingerprint {"host":"<host>"}                  # 技术栈/组件/版本（喂 CVE 映射）
> # 2) 拿真实负载并复制
> browser.navigateAndCapture {"url":"<登录后页面>","waitMs":1500}
> packet.search {"query":"Cookie|token|rememberMe|JSESSIONID"}
> packet.detail {"packetId":<n>}                       # 看真实 Cookie/请求头
> # 3) 改 Cookie 值（无害串）看是否反序列化报错
> repeater.send {"request":{"method":"GET","url":"<任一接口>","headers":{"Cookie":"rememberMe=<改过的无害串>"},"useBrowserSession":false},"match":"Exception|Error|ClassNotFound|java\.|System\."}
> # 4) 签名/密钥线索：改签名看是否仍解析（配合 codec）
> codec.decode {"op":"base64","input":"<cookie值>"}
> repeater.send {"request":{...,"headers":{"Cookie":"<原始值被篡改签名版本>"}},"match":"Exception|Signature|invalid"}
> # 5) 无回显：用 OOB 探测是否触发外部协议加载（LDAP/RMI/DNS）
> webhook.start {"port":0}
> repeater.send {"request":{...,"body":{"<字段>":"ldap://$OOB_HOST:<port>/x"}}}   # 仅探针，不打真实利用
> webhook.list {}
> # 6) 白盒定位反序列化点（有源码时）
> whitebox.index {"repoPath":"<repo>"}
> whitebox.map {"repoPath":"<repo>","request":{"method":"GET","url":"<带 Cookie 的接口>"}}
> ```
>
> ⑥ **判定的硬门槛**：必须有**"不可信数据被服务端反序列化"的直接证据**（反序列化异常特征 · 无效签名仍被反序列化 · OOB 回连）。仅"用了 Java 序列化"、仅"CVE 编号存在"**不构成发现**——除非能证明触发路径在本应用可达。
>
> ⑦ **红线（重要）**：**不生成、不执行真实 RCE gadget 链**（ysoserial 等只作为"本地载荷构造"人工作业项，**不在测试步骤里手敲**，且仅在授权环境用于自证）· 不读服务器文件、不取密钥、不落地 shell；Cookie/Token 篡改只在自己账号内做；OOB 只用本地 `webhook.start`，不打第三方 LDAP/RMI 服务。

# SKILL: Insecure Deserialization — Expert Attack Playbook

> **AI LOAD INSTRUCTION**: Expert deserialization techniques across Java, PHP, and Python. Covers gadget chain selection, traffic fingerprinting, local payload construction (ysoserial, PHPGGC — 本地人工作业项，产出字节流后经 secbrowser `repeater.send` 发送), Shiro/WebLogic/Commons Collections specifics, Phar deserialization, and Python pickle abuse. Base models often miss the distinction between finding the sink and finding a usable gadget chain.

> **执行契约（照 sec-workflow 执行）**：完整执行契约见 `sec-workflow/references/playbook_contract.md` §执行契约（载荷原样使用、落库前对照 checklist·CWE·OWASP·评级、对齐 `sec-report` §1.1）。

### 速查（基于原文）

- **触发关键词**：`ObjectInputStream/unserialize/pickle`、`gadget chain`、`traffic fingerprinting`、`ysoserial/PHPGGC`
- **核心检测（secbrowser 视角）**：
  - 载荷生成（本地人工作业项，无 secbrowser 等价）：用 `ysoserial`/`PHPGGC` 等本地工具构造 gadget 链字节流（如 `URLDNS` 打 OOB、`CommonsCollections1` 触发命令执行），构造后通过 `repeater.send` / `browser.uploadFile` 以登录态发送
  - OOB 外带回调地址原写为 `burpcollaborator.net`，在 secbrowser 流下改由 `webhook` 接收（见「网页流执行适配」）
  - 验证时优先 `URLDNS` 探针（仅 DNS，无 RCE 风险）确认反序列化可达
- **验证要点**：
  - Found binary blob or encoded object in request/cookie? → fingerprint Java (`ac ed`/`rO0AB`) / PHP (`O:N:"`) / Python (`80 03`)
  - Use URLDNS probe for safe confirmation (no RCE)
  - Identify libraries and try matching gadget chains (ysoserial / PHPGGC)
  - Check for `phar://` wrapper in file operations (PHP)
  - Java: JEP 290 filters; avoid `ObjectInputStream` on untrusted data

## 0. RELATED ROUTING

- [jndi-injection](../jndi-injection/SKILL.md) when deserialization leads to JNDI lookup (e.g., post-JDK 8u191 bypass via LDAP → deserialization)
- [unauthorized-access-common-services](../unauthorized-access-common-services/SKILL.md) when the deserialization endpoint is an exposed management service (RMI Registry, T3, AJP)

---

## 1. TRAFFIC FINGERPRINTING — IS IT DESERIALIZATION?

### Java Serialized Objects

| Indicator | Where to Look |
|---|---|
| Hex `ac ed 00 05` | Raw binary in request/response body, cookies, POST params |
| Base64 `rO0AB` | Cookies (`rememberMe`), hidden form fields, JWT claims |
| `Content-Type: application/x-java-serialized-object` | HTTP headers |
| T3/IIOP protocol traffic | WebLogic ports (7001, 7002) |

### PHP Serialized Objects

| Indicator | Where to Look |
|---|---|
| `O:NUMBER:"ClassName"` pattern | POST body, cookies, session files |
| `a:NUMBER:{` (array) | Same locations |
| `phar://` URI usage | File operations accepting user-controlled paths |

### Python Pickle

| Indicator | Where to Look |
|---|---|
| Hex `80 03` or `80 04` (protocol 3/4) | Binary data in requests, message queues |
| Base64-encoded binary blob | API params, cookies, Redis values |
| `pickle.loads` / `pickle.load` in source | Code review / whitebox |

---

## 2. 各语言测试清单（精简 · 完整 gadget/载荷见 references/deserialization_payloads.md）

- **Java**（可达性排序：Cookie/rememberMe > JSESSIONID session > REST 消息体 > 文件上传）：
  - 先 `URLDNS` 探针（仅 DNS，无 RCE）确认反序列化可达；再按组件选 gadget 链（CommonsCollections1-7 / Spring1-2 / Groovy1 / Hibernate1 / Jdk7u21 / JBossInterceptors1，经 ysoserial）
  - Shiro `rememberMe`：打默认密钥（SHIRO-550 / CVE-2016-4437，已知硬编码 AES key）后 AES-CBC 加密 gadget 再 base64 设 cookie；随机 key 仍可能 padding oracle（SHIRO-721）
  - WebLogic：`/wls-wsat/CoordinatorPortType`、T3/IIOP 暴露；XMLDecoder（CVE-2017-10271）
  - JDK 版本约束（JEP 290 过滤、8u191 后 RMI/LDAP 远程类加载被禁，可用 LDAP 返回 gadget 对象绕过）
  - RMI Registry（1099）经 ysoserial RMIRegistryExploit（JDK <= 8u111 无过滤）
- **PHP**：`O:N:"` 序列化特征；magic method（`__wakeup`/`__destruct`/`__toString`/`__call`）触发；phpMyAdmin `PMA_Config` 任意文件读（`source` 属性）；PHPGGC 生成链（Laravel/RCE1-10、Symfony/RCE1-4、Guzzle/RCE1、Monolog/RCE1-2、WordPress/RCE1、Slim/RCE1）；`phar://` 任意文件操作触发反序列化
- **Python**：sink = `pickle.loads/load`、`yaml.load`（非 SafeLoader）、`jsonpickle.decode`、`shelve.open`；`__reduce__` 返回 `(os.system,("id",))`；`RestrictedUnpickler` 白名单过宽（含 `eval/exec/__import__`）仍可利用
- **Ruby / .NET / Node**：见 references（Ruby Marshal/YAML.load、.NET BinaryFormatter/LosFormatter/XmlSerializer+ObjectDataProvider/ViewState/Json.NET TypeNameHandling、Node node-serialize/funcster/PHP create_function 组合）

> 具体 ysoserial/PHPGGC 命令、各 gadget 内部调用链、各语言完整载荷示例 → `references/deserialization_payloads.md`（需要时显式 Read）。

---

## 5. DETECTION METHODOLOGY

```
Found binary blob or encoded object in request/cookie?
├── Java signature (ac ed / rO0AB)?
│   ├── Use URLDNS probe for safe confirmation
│   ├── Identify libraries (error messages, known product)
│   └── Try ysoserial chains matching identified libraries
│
├── PHP signature (O:N:"...)?
│   ├── Identify framework (Laravel, Symfony, WordPress)
│   ├── Try PHPGGC chains for that framework
│   └── Check for phar:// wrapper in file operations
│
├── Python (opaque binary, base64 blob)?
│   ├── Try pickle payload with DNS callback
│   └── Check if PyYAML unsafe load is used
│
└── Not sure?
    ├── Try URLDNS payload (Java) — check DNS
    ├── Try PHP serialized test string
    └── Monitor error messages for class loading failures
```

---

## 6. DEFENSE AWARENESS

| Language | Mitigation |
|---|---|
| Java | JEP 290 deserialization filters; whitelist allowed classes; avoid `ObjectInputStream` on untrusted data; use JSON/Protobuf instead |
| PHP | Avoid `unserialize()` on user input; use `json_decode()` instead; block `phar://` in file operations |
| Python | Use `pickle` only for trusted data; use `json` for external input; PyYAML: always use `yaml.safe_load()` |
