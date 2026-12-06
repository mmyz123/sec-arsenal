# SecArsenal 功能目录

88 个 skill 按使用阶段分组。**你不需要手动挑**——对 Agent 描述任务，它会按「什么时候用」这一列自动路由。本文件用于安装后快速了解套件能力边界。

> 仅限授权测试。所有 playbook 都内嵌红线、限速、打码与台账纪律，越界即停。

## 1. 编排与执行底座

| skill | 什么时候用 |
|---|---|
| `sec-workflow` | 开始一次完整授权测试。统一总入口，先写假设再动手，调度其他所有 skill。要求「不计成本、效果最强」时启用 §5.7 最强模式（四维：多视角假设/全量端点/模式扩散/对抗证伪，S39 机检） |
| `hack` | Web / API 任务的二级分流路由 |
| `pentest-workbench` | 赏金、漏洞评估、渗透项目的通用工作流编排 |
| `secbrowser-agent` | 任何网页操作：导航、抓包、改包重放、Cookie/会话、Intruder、HAR。**安全测试唯一网页底座** |
| `xbrowser` | 非安全场景的通用浏览器自动化；安全测试禁用 |
| `secdroid` | 安卓 App 动态测试：模拟器、UI 树、Intent、文件采集、Frida、MITM |
| `sec-toolbox` | 需要 CLI 工具时：按意图匹配本机工具，检测模式优先、限速、防封禁 |
| `sec-report` | 生成漏洞报告与评级（CVSS v3.1 / GB/T 30279 / OWASP Top 10 / SRC 案例） |
| `non-web-targets-methodology` | 云配置、容器/K8s、IoT、协议等非 Web 非安卓目标 |

## 2. 资产勘探与指纹

| skill | 什么时候用 |
|---|---|
| `sec-recon` | 授权资产一次性全量枚举（子域/IP/端口/服务/技术栈/JS 线索），生成唯一资产待办清单 |
| `recon-and-methodology` | 资产映射、端点发现、指纹识别的通用方法论 |
| `recon-for-sec` | 枚举方法论参考指针；不作为独立入口 |
| `sec-fingerprint` | 技术栈指纹 + 版本→CVE 多源检索（NVD 2.0 / OSV，离线优先） |
| `spa-readonly-recon` | SPA/JS 重渲染目标：读 JS 包提取后端 API，再做未授权访问探针（只读、无害） |
| `insecure-source-code-management` | 发现 `.git` / `.svn` / `.env` / 备份文件等源码与配置泄露 |
| `subdomain-takeover` | CNAME 指向第三方服务的子域接管 |
| `api-recon-and-docs` | API 端点、Schema、OpenAPI 文档发现 |
| `afrexai-cybersecurity-engine` | 完整安全评估、威胁建模与加固体系 |
| `self-ent-tech-cybersecurity` | 攻防实战技术体系参考 |

## 3. Web / API 漏洞 playbook

| skill | 什么时候用 |
|---|---|
| `api-auth-and-jwt-abuse` | Bearer、API Key、JWT 声明信任与伪造 |
| `api-authorization-and-bola` | API 对象级越权（BOLA / 嵌套资源 / 隐藏参数） |
| `authbypass-authentication-flaws` | 登录、密码重置、账号找回流程绕过 |
| `business-logic-vulnerabilities` | 业务逻辑：竞态、价格篡改、流程跳跃 |
| `business-risk-control-bypass` | 验证码、风控、防重放、频次与配额限制绕过 |
| `clickjacking` | 页面可被 iframe 嵌套，X-Frame-Options / CSP 缺失 |
| `client-side-template-injection` | 前端模板引擎注入（AngularJS / Vue 等） |
| `cmdi-command-injection` | 输入进入 shell、转换器、导入导出等命令执行点 |
| `cookie-attributes` | Set-Cookie 缺少 Secure / HttpOnly / SameSite |
| `cors-cross-origin-misconfiguration` | CORS 信任配置错误、带凭证跨域读取 |
| `crlf-injection` | 输入进入响应头、Location、Set-Cookie |
| `csrf-cross-site-request-forgery` | 状态变更流程缺少 CSRF 防御 |
| `csv-formula-injection` | CSV / 表格导出公式注入（DDE、IMPORT*） |
| `dependency-confusion` | 依赖混淆：内部包名被公网恶意包抢占 |
| `deserialization-insecure` | Java / PHP / Python 不安全反序列化 |
| `dns-rebinding` | DNS 重绑定绕过 SSRF 限制访问内网 |
| `expression-language-injection` | Java EL / SpEL / OGNL / MVEL 表达式注入 |
| `file-access-vuln` | 文件下载、路径遍历、上传流程的 P1 入口路由 |
| `graphql-and-hidden-parameters` | GraphQL introspection、批量查询、隐藏字段 |
| `http-parameter-pollution` | 同名参数多值解析差异 |
| `http2-attacks` | HTTP/2 Rapid Reset、CONTINUATION flood、H2→H1 降级 |
| `idor-broken-object-authorization` | IDOR / 对象级越权（含 A/B 对比） |
| `jndi-injection` | JNDI 查找注入（Log4Shell 类） |
| `jwt-oauth-token-attacks` | JWT / OAuth 令牌信任、算法、密钥处理 |
| `ldap-injection` | LDAP 过滤器注入（目录认证登录、AD 查询） |
| `mass-assignment` | 批量赋值 / 属性覆盖 |
| `nosql-injection` | MongoDB 操作符等 NoSQL 查询注入 |
| `oauth-oidc-misconfiguration` | OAuth / OIDC 重定向 URI、state、nonce 配置错误 |
| `open-redirect` | URL 参数、表单 action 控制跳转目标 |
| `privacy-pii-disclosure` | PII 泄露：字段越权、批量导出、日志/URL、前端硬编码 |
| `prototype-pollution` | JavaScript 原型链污染 |
| `race-condition` | 竞态 / TOCTOU：一次性操作、并发滥用 |
| `request-smuggling` | HTTP 请求走私与去同步 |
| `saml-sso-assertion-attacks` | SAML 签名校验、断言包装、受众限制 |
| `security-headers` | HSTS / CSP / X-Frame-Options 等响应头审计 |
| `sqli-sql-injection` | SQL 注入：认证、排序、过滤、报表 |
| `ssrf-server-side-request-forgery` | 服务端请求伪造：URL 抓取、主机名解析、远程导入 |
| `ssti-server-side-template-injection` | 服务端模板注入与预览功能 |
| `tls-configuration` | TLS 弱协议、弱套件、证书配置 |
| `type-juggling` | PHP 弱比较（`==`）与类型转换绕过 |
| `upload-insecure-files` | 上传校验、存储路径、预览处理流水线 |
| `web-cache-deception` | Web 缓存欺骗：缓存区返回敏感响应 |
| `web-cache-poisoning` | 缓存投毒：未键控输入被反射进缓存 |
| `websocket-security` | WebSocket 握手、CSWSH、帧操作 |
| `xpath-injection` | XPath 查询注入（XML 登录、XML 数据库） |
| `xslt-injection` | XSLT 注入：XXE、document() SSRF、EXSLT 写原语 |
| `xss-cross-site-scripting` | XSS：HTML、属性、JS、DOM sink、上传 |
| `xxe-xml-external-entity` | XXE：XML / SVG / OOXML / SOAP 外部实体 |

## 4. 安卓与非 Web 专项

| skill | 什么时候用 |
|---|---|
| `android-cleartext-transmission` | APK 明文 HTTP 传输、缺少证书校验 |
| `android-component-exposure` | 导出组件暴露（Activity / Service / Receiver / Provider） |
| `android-crypto-misuse` | 弱加密（DES/3DES/RC4）、硬编码密钥 |
| `android-insecure-storage` | 明文存储、SharedPreferences、SD 卡泄露 |
| `android-intent-deeplink` | Intent / deeplink 攻击面 |
| `android-permission-privacy` | 过度权限与隐私数据访问 |
| `android-webview-jsbridge` | WebView / JSBridge 滥用 |
| `frida-android-ui-driver` | 用 Frida 驱动 App UI 触发登录、点击、填表 |
| `xml-bomb` | XML 实体膨胀 DoS（Billion Laughs / 二次膨胀） |
| `vuln-analysis-hub` | CVE 查询、IDA 逆向、静态分析、PoC 构建 |

## 5. AI、供应链与新兴目标

| skill | 什么时候用 |
|---|---|
| `ai-llm-security` | AI 问答、智能客服、RAG、Agent 工具调用：提示注入、越狱、语料投毒、工具越权 |
| `security-sentinel-skill` | 检测提示注入、越狱、角色劫持、系统提示提取 |
| `owasp-zap-security-scanner-agent` | OWASP ZAP 主动/被动扫描，导出 SARIF 结构化结果 |
| `snyk-vulnerability-scanner-agent` | Snyk 扫描依赖 CVE 与许可合规，生成修复路径 |
| `nexus-security-auditor` | 红蓝队审计、CVE 扫描、OWASP 分析 |
| `phantom-attack` | Linux 内核 syscall 监控绕过分析（Falco / Tracee） |

## 6. 报告、命令与维护

| skill | 什么时候用 |
|---|---|
| `cnnvd-cve-report-generator` | 生成 CNNVD 报告表与 CVE 描述 |
| `vulbox-report` | 漏洞盒子提交页自动填写报告 |
| `pentest-commands` | nmap / Metasploit / hydra / john / nikto / gobuster 命令速查 |
| `awesome-pentest` | 渗透测试资源与漏洞库导航 |
| `sec-skills-audit` | skill 体系巡检、路由疏通、去重优化（维护套件自身时用） |

## 随附应用（默认不安装）

`apps/` 下是四个执行底座源码，需要时用 `.\install.ps1 -Components all` 一并复制，或按各自 README 单独构建：

| 应用 | 用途 |
|---|---|
| `apps/SecBrowser` | 网页流 RPC 底座（C#/.NET，需自行构建，不含 CEF 二进制） |
| `apps/reconbot` | 一次性资产枚举器（Python） |
| `apps/VulnShot` | 证据截图与标注工具（Python + PowerShell） |
| `apps/SecDroid` | 安卓动态测试底座（Python） |

外部二进制（SecBrowser CEF、adb / frida-server / MuMu、CLI 工具）需按 `README.md`「外部依赖」自备，安装器不会替你下载或运行。
