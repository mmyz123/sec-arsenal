# 资产类型模板库（M1 · sec-workflow 核心依赖）

> 每个资产按 `sec-recon` 标注的类型，先查下方「类型 → 文件映射」读对应子文件，得到标准对象 / 角色 / 不变量 / 业务流。
> 未知类型 → 读 `generic.md`。新增类型 → 回灌对应子文件（带版本号，记入模板版本日志）。
> 模板只列「应有什么对象/流」，**不可见 ≠ 安全**（见 E1：不可见对象标 `not_tested(端点不可见)`）。

---

## 资产分级（O6 · 防过度工程）

| 级别 | 判定 | 跑哪些机制 |
|---|---|---|
| **轻量** | 静态页 / 单接口 / 无业务流 | M1 + M3 最小矩阵 + L0 |
| **标准** | 普通 Web 应用 | M1–M4 + M7 |
| **高价值** | 钱 / 身份 / 权限 / 多步流（商城 / 密码系统 / 支付 / 仓库） | 全量 M1–M7 + 状态机 + 表外假设≥1 |

预算按级分配；高价值资产才强制状态机（M5）与表外假设（O5）。

---

## 非破坏分级白名单（L0–L3 · 与 §0.2 一致，硬约束）

- **L0** 只读 / `HEAD` / `OPTIONS`（无副作用，必做）
- **L1** 对自己名下数据写（最小副作用，写前快照记录）
- **L2** 错参 `id=0/-1` 观察归属校验顺序、对自己数据操作、写后读链
- **L3 禁止**：真删 / 改他人数据、批量导出、造成资源消耗 / 中断

判据：L0–L2 可对任意写端点执行（含「他人」角色列的错误响应观察）；L3 永不执行。证据门禁（§5.1）要求每格附请求指纹。

---

## 类型 → 文件映射（按需读取，避免整库载入）

| 资产类型 | 模板文件 |
|---|---|
| 商城 / Web 应用 | `web.md` |
| 密码系统 / 账户安全 | `web.md` |
| API 服务 / 微服务 | `web.md` |
| 论坛 / UGC 社区 | `web.md` |
| SSO / OAuth / 认证门户（含 ADFS/SAML） | `web.md` |
| CMS 驱动站 | `web.md` |
| 管理后台 / OA / 内部系统 | `web.md` |
| SaaS / 多租户 | `web.md` |
| 金融 / 支付 / 银行 | `web.md` |
| B2B 企业采购门户 | `web.md` |
| UAT / 测试 / 遗留环境 | `web.md` |
| 镜像仓库（Harbor/Artifactory） | `cloud.md` |
| 代码仓库（GitLab/Gitea） | `cloud.md` |
| 对象存储（S3/OSS/MinIO/COS） | `cloud.md` |
| 云配置 / IAM 身份 | `cloud.md` |
| 容器 / K8s | `cloud.md` |
| CD/CI 流水线（GH Actions/GitLab CI/Jenkins） | `cloud.md` |
| 移动端 / 安卓 / iOS App | `mobile_special.md` |
| 微信 / 支付宝小程序 | `mobile_special.md` |
| IoT / 固件 / 智能设备 | `mobile_special.md` |
| 二进制 / 桌面客户端 | `mobile_special.md` |
| ICS / 工控 | `mobile_special.md` |
| Web3 / 智能合约 | `mobile_special.md` |
| 内网 / AD | `mobile_special.md` |
| AI / LLM 应用 | `mobile_special.md` |
| 基础服务未授权访问（Redis/Mongo/ES/ZooKeeper/Hadoop/Docker/Kibana/Solr/RPCBind/Rsync/NFS/CouchDB/Spark/Memcached） | `infra_services.md` |
| 数据库管理面板（phpMyAdmin/MySQL/PostgreSQL/MSSQL/Mongo Express/Adminer） | `infra_services.md` |
| 应用服务器/中间件（WebLogic/Tomcat/WebSphere/Axis2/JBoss/SpringBoot Actuator） | `infra_services.md` |
| 监控/可观测性（Grafana/Prometheus/Zabbix/Nagios/Kibana/Cacti/MRTG） | `infra_services.md` |
| 邮件系统（SMTP/Webmail/IMAP/POP3 + SPF/DKIM/DMARC） | `infra_services.md` |
| DNS 基础设施（权威 DNS / 域传送 / 子域接管） | `infra_services.md` |
| 虚拟化/云平台管理（vCenter/ESXi/OpenStack） | `infra_services.md` |
| 网络/安全设备管理面（路由器/交换机/防火墙/WAF/IDS/IPS/堡垒机/4A） | `infra_services.md` |
| 备份系统（Veeam/Commvault/NBU） | `infra_services.md` |
| 文档协作（Confluence/SharePoint/Wiki/知识库） | `infra_services.md` |
| 大数据平台（Hadoop/Spark/Hive/HBase/Yarn） | `infra_services.md` |
| 低代码/零代码平台 | `infra_services.md` |
| ERP/CRM 企业应用（SAP/Oracle EBS/Salesforce/用友/金蝶） | `infra_services.md` |
| BI/报表系统（帆软/Superset/Tableau/自研） | `infra_services.md` |
| 信息泄露暴露面（Swagger/phpinfo/备份/.git/目录遍历/robots/报错/枚举） | `infra_services.md` |
| 未知类型（保底） | `generic.md` |

> 读取规则：测某资产时**只读对应子文件**（约 30–50 行），不要整库载入。

---

## §不变量 → playbook 路由总表（集中路由，零回归）

> 本表由 `scripts/render_routes.py` 从五个模板文件的不变量定义行生成，**不要手改**（改模板，再 `--write` 渲染；`verify_consistency.py` 的 C20 守卫生成一致）。
> 每条不变量只在其模板里维护一份「描述 + CWE + 路由」，总表是渲染产物——避免同一批路由两处手写漂移。

<!-- ROUTES:BEGIN（本区块由 scripts/render_routes.py 生成，勿手改） -->

| 不变量 | CWE | 路由 playbook | 定义于 |
|---|---|---|---|
| I1 | CWE-639 | `idor-broken-object-authorization` | web.md / cloud.md / mobile_special.md / infra_services.md / generic.md |
| I2 | CWE-640 | `authbypass-authentication-flaws` + `race-condition` | web.md |
| I3 | CWE-602 | `business-logic-vulnerabilities` | web.md |
| I4 | CWE-284 | `authbypass-authentication-flaws` + `idor-broken-object-authorization` | web.md / cloud.md / mobile_special.md / generic.md |
| I-acl | CWE-639 | `idor-broken-object-authorization` | cloud.md |
| I-actuator | CWE-200 | `non-web-targets-methodology` | infra_services.md |
| I-agent | CWE-285 | `ai-llm-security` | mobile_special.md |
| I-anon-push | CWE-284 | `non-web-targets-methodology` | cloud.md |
| I-apikey | CWE-639/522 | `idor-broken-object-authorization` + `privacy-pii-disclosure` | web.md |
| I-apiserver | CWE-284 | `non-web-targets-methodology` | cloud.md |
| I-approval | CWE-840 | `business-logic-vulnerabilities` | web.md |
| I-approve | CWE-639 | `non-web-targets-methodology` | mobile_special.md |
| I-artifact | CWE-494 | `non-web-targets-methodology` | cloud.md |
| I-atk | CWE-287 | `authbypass-authentication-flaws` | web.md |
| I-auth | — | `authbypass-authentication-flaws` | web.md |
| I-auth-dev | CWE-287 | `non-web-targets-methodology` | mobile_special.md |
| I-backup | CWE-312/215 | `android-insecure-storage` | mobile_special.md |
| I-bastion | CWE-285 | `non-web-targets-methodology` | infra_services.md |
| I-bind | CWE-284 | `non-web-targets-methodology` | infra_services.md |
| I-bizflow | CWE-840 | `business-logic-vulnerabilities` | web.md |
| I-bizrace | CWE-362 | `race-condition` + `business-logic-vulnerabilities` | web.md |
| I-cache | CWE-444 | `security-headers` | web.md |
| I-cache-cicd | CICD-SEC-3 | `non-web-targets-methodology` | cloud.md |
| I-captcha | CWE-799 | `business-risk-control-bypass` | web.md |
| I-cert | CWE-269 | `non-web-targets-methodology` | mobile_special.md |
| I-cicd | CICD-SEC-1 | `non-web-targets-methodology` | cloud.md |
| I-cleartext | CWE-319 | `android-cleartext-transmission` | mobile_special.md |
| I-cloud | CWE-639 | `idor-broken-object-authorization` + `non-web-targets-methodology` | mobile_special.md |
| I-config | CWE-798 | `privacy-pii-disclosure` | mobile_special.md |
| I-configmap | CWE-312 | `non-web-targets-methodology` + `privacy-pii-disclosure` | cloud.md |
| I-contract | CWE-602 | `business-logic-vulnerabilities` | web.md |
| I-cors | CWE-942 | `security-headers` | web.md / cloud.md / infra_services.md / generic.md |
| I-cred | CWE-798 | `non-web-targets-methodology` + `privacy-pii-disclosure` | cloud.md / infra_services.md |
| I-crlf | CWE-93 | `crlf-injection` | web.md |
| I-csrf | CWE-352 | `csrf-cross-site-request-forgery` | web.md / generic.md |
| I-currency | CWE-682 | `business-logic-vulnerabilities` | web.md |
| I-cve | CWE-94 | `sec-fingerprint` + `non-web-targets-methodology` | web.md / infra_services.md |
| I-dead | CWE-641 | `non-web-targets-methodology` | web.md / infra_services.md |
| I-debug | CWE-215 | `insecure-source-code-management` | web.md |
| I-default | CWE-1392 | `authbypass-authentication-flaws` + `non-web-targets-methodology` | web.md / cloud.md / infra_services.md |
| I-default-cred | CWE-1392 | `authbypass-authentication-flaws` | web.md |
| I-defi | CWE-841 | `non-web-targets-methodology` | mobile_special.md |
| I-dep | CICD-SEC-3 | `non-web-targets-methodology` | cloud.md |
| I-deploy | CWE-94 | `non-web-targets-methodology` | infra_services.md |
| I-deser | CWE-502 | `deserialization-insecure` | infra_services.md / generic.md |
| I-dll | CWE-427 | `non-web-targets-methodology` | mobile_special.md |
| I-dns | CWE-345 | `non-web-targets-methodology` | mobile_special.md |
| I-doc | CWE-200 | `privacy-pii-disclosure` | infra_services.md |
| I-ds | CWE-639 | `idor-broken-object-authorization` + `privacy-pii-disclosure` | infra_services.md |
| I-enum | CWE-200 | `authbypass-authentication-flaws` | cloud.md / infra_services.md |
| I-enum-mail | CWE-200 | `non-web-targets-methodology` | infra_services.md |
| I-env | CWE-538 | `non-web-targets-methodology` | web.md |
| I-err | CWE-209 | `insecure-source-code-management` + `security-headers` | infra_services.md |
| I-escape | CWE-269 | `non-web-targets-methodology` | cloud.md |
| I-etcd | CWE-284 | `non-web-targets-methodology` | cloud.md |
| I-exfil | CWE-639 | `ai-llm-security` | mobile_special.md |
| I-exp | CWE-926 | `android-component-exposure` | mobile_special.md |
| I-export | CWE-200 | `privacy-pii-disclosure` | infra_services.md |
| I-expose | CWE-200 | `non-web-targets-methodology` | infra_services.md |
| I-fed | CWE-639 | `idor-broken-object-authorization` | web.md |
| I-fileread | CWE-22 | `non-web-targets-methodology` | infra_services.md |
| I-frontend | CWE-345 | `non-web-targets-methodology` | mobile_special.md |
| I-function | CWE-91 | `ai-llm-security` | mobile_special.md |
| I-git | CWE-538 | `non-web-targets-methodology` | web.md |
| I-graphql | — | `graphql-and-hidden-parameters` + `idor-broken-object-authorization` | web.md |
| I-hardcode | CWE-798 | `non-web-targets-methodology` | mobile_special.md |
| I-hdfs | CWE-639/284 | `non-web-targets-methodology` | infra_services.md |
| I-header | CWE-1021/319 | `security-headers` | generic.md |
| I-historian | CWE-639 | `non-web-targets-methodology` + `privacy-pii-disclosure` | mobile_special.md |
| I-iam | CWE-269 | `non-web-targets-methodology` | cloud.md |
| I-imds | CWE-918 | `non-web-targets-methodology` | cloud.md |
| I-implicit | CWE-522 | `authbypass-authentication-flaws` | web.md |
| I-import | CWE-611/502 | `xxe-xml-external-entity` + `deserialization-insecure` + `upload-insecure-files` | web.md |
| I-info | CWE-200/538/548 | `insecure-source-code-management` + `api-recon-and-docs` | infra_services.md |
| I-int | CWE-91 | `android-intent-deeplink` | mobile_special.md |
| I-integration | CWE-639 | `idor-broken-object-authorization` + `non-web-targets-methodology` | web.md |
| I-inventory | CWE-489 | `api-recon-and-docs` | web.md |
| I-invite | CWE-639 | `business-logic-vulnerabilities` | web.md |
| I-ios-ats | CWE-319 | `android-cleartext-transmission` | mobile_special.md |
| I-job | CWE-94 | `non-web-targets-methodology` | infra_services.md |
| I-jwt | CWE-347 | `authbypass-authentication-flaws` | web.md / generic.md |
| I-kms | CWE-269 | `non-web-targets-methodology` | cloud.md |
| I-kubelet | CWE-284 | `non-web-targets-methodology` | cloud.md |
| I-lateral | CWE-269 | `non-web-targets-methodology` | mobile_special.md |
| I-ldap | CWE-287 | `non-web-targets-methodology` | mobile_special.md |
| I-mail-auth | CWE-307 | `business-risk-control-bypass` | infra_services.md |
| I-mass | CWE-915 | `business-logic-vulnerabilities` | web.md |
| I-merge | CWE-840 | `business-logic-vulnerabilities` | cloud.md |
| I-metadata | CWE-200 | `privacy-pii-disclosure` | cloud.md |
| I-mirror | CWE-798 | `non-web-targets-methodology` | cloud.md |
| I-mqtt | CWE-284 | `non-web-targets-methodology` | mobile_special.md |
| I-neg | CWE-602 | `business-logic-vulnerabilities` | web.md |
| I-networkpolicy | CWE-269 | `non-web-targets-methodology` | cloud.md |
| I-ntlm | CWE-294 | `non-web-targets-methodology` | mobile_special.md |
| I-opc | CWE-287 | `non-web-targets-methodology` | mobile_special.md |
| I-oracle | CWE-829 | `non-web-targets-methodology` | mobile_special.md |
| I-ota | CWE-494 | `non-web-targets-methodology` | mobile_special.md |
| I-otp | CWE-640 | `authbypass-authentication-flaws` + `race-condition` | web.md |
| I-passrole | CWE-269 | `non-web-targets-methodology` | cloud.md |
| I-perm | CWE-285 | `android-permission-privacy` | mobile_special.md |
| I-pinning | CWE-295 | `android-webview-jsbridge` | mobile_special.md |
| I-pipe | CWE-269 | `non-web-targets-methodology` | mobile_special.md |
| I-pkce | CWE-639 | `authbypass-authentication-flaws` | web.md |
| I-policy | CWE-732 | `non-web-targets-methodology` | cloud.md |
| I-presign | CWE-639 | `idor-broken-object-authorization` | cloud.md |
| I-prompt | CWE-200 | `ai-llm-security` | mobile_special.md |
| I-proto | CWE-287 | `non-web-targets-methodology` | mobile_special.md |
| I-quota | CWE-770 | `business-logic-vulnerabilities` + `race-condition` | web.md / cloud.md |
| I-race | CWE-362 | `race-condition` | web.md |
| I-rag | CWE-1427 | `ai-llm-security` | mobile_special.md |
| I-rate | CWE-307 | `business-risk-control-bypass` | web.md |
| I-rbac | CWE-269 | `non-web-targets-methodology` | cloud.md |
| I-re | CWE-841 | `non-web-targets-methodology` | mobile_special.md |
| I-redirect | CWE-601 | `open-redirect` | web.md / infra_services.md |
| I-referer | CWE-200 | `cookie-attributes` | web.md |
| I-registry | CWE-312 | `non-web-targets-methodology` | mobile_special.md |
| I-relay | CWE-93/285 | `non-web-targets-methodology` | infra_services.md |
| I-report | CWE-639 | `privacy-pii-disclosure` | infra_services.md |
| I-restore | CWE-639 | `idor-broken-object-authorization` + `non-web-targets-methodology` | infra_services.md |
| I-robot | CWE-269 | `non-web-targets-methodology` | cloud.md |
| I-runner | CWE-269 | `non-web-targets-methodology` | cloud.md |
| I-sa | CICD-SEC-2 | `non-web-targets-methodology` | cloud.md |
| I-saml | CWE-347 | `authbypass-authentication-flaws` | web.md |
| I-scope | CWE-285 | `authbypass-authentication-flaws` | web.md |
| I-search | CWE-639 | `idor-broken-object-authorization` | web.md / infra_services.md |
| I-secret | CWE-639 | `privacy-pii-disclosure` + `non-web-targets-methodology` | cloud.md |
| I-session | CWE-522 | `authbypass-authentication-flaws` | mobile_special.md |
| I-sig | CWE-640 | `non-web-targets-methodology` | mobile_special.md |
| I-space | CWE-639 | `idor-broken-object-authorization` | infra_services.md |
| I-spf | CWE-345 | `non-web-targets-methodology` | infra_services.md |
| I-sql | CWE-89/94 | `sqli-sql-injection` + `non-web-targets-methodology` | infra_services.md |
| I-ssrf | CWE-918 | `non-web-targets-methodology` | web.md / infra_services.md |
| I-state | CWE-352 | `oauth-oidc-misconfiguration` + `csrf-cross-site-request-forgery` | web.md |
| I-statement | CWE-639 | `privacy-pii-disclosure` | web.md |
| I-store | CWE-312 | `android-insecure-storage` + `non-web-targets-methodology` | mobile_special.md |
| I-sub | CWE-639 | `idor-broken-object-authorization` + `authbypass-authentication-flaws` | web.md |
| I-telnet | CWE-798 | `non-web-targets-methodology` | mobile_special.md |
| I-template | CWE-799 | `business-risk-control-bypass` | mobile_special.md |
| I-tenant | BOLA | `idor-broken-object-authorization` | web.md |
| I-tenant-conf | CWE-639 | `idor-broken-object-authorization` | web.md |
| I-tls | CWE-326 | `tls-configuration` | generic.md |
| I-tool | CWE-285 | `ai-llm-security` | mobile_special.md |
| I-trigger | CICD-SEC-1 | `non-web-targets-methodology` | cloud.md |
| I-trust | CWE-639 | `non-web-targets-methodology` | cloud.md |
| I-unauth | CWE-284/306 | `non-web-targets-methodology` | infra_services.md |
| I-unsafe | CWE-20 | `business-logic-vulnerabilities` | web.md |
| I-upd | CWE-494 | `non-web-targets-methodology` | mobile_special.md |
| I-upload | CWE-434 | `upload-insecure-files` + `file-access-vuln` | web.md / infra_services.md / generic.md |
| I-url-hijack | CWE-926 | `android-intent-deeplink` | mobile_special.md |
| I-usage | CWE-770 | `business-logic-vulnerabilities` | web.md |
| I-user-enum | CWE-200 | `authbypass-authentication-flaws` | web.md |
| I-variable | CWE-94 | `non-web-targets-methodology` | cloud.md |
| I-vbac | CWE-269 | `authbypass-authentication-flaws` + `idor-broken-object-authorization` | web.md / infra_services.md |
| I-vector | CWE-639 | `ai-llm-security` + `privacy-pii-disclosure` | mobile_special.md |
| I-version | CWE-639 | `non-web-targets-methodology` | cloud.md |
| I-vuln-endpoint | CWE-489 | `insecure-source-code-management` + `sec-fingerprint` | web.md |
| I-waf | CWE-290 | `security-headers` + `non-web-targets-methodology` | infra_services.md |
| I-weak | CWE-798 | `authbypass-authentication-flaws` | web.md |
| I-web | CWE-79 | `android-webview-jsbridge` | mobile_special.md |
| I-webhook | SSRF | `non-web-targets-methodology` | web.md / cloud.md |
| I-webmail | CWE-639 | `idor-broken-object-authorization` | infra_services.md |
| I-wf | CWE-840 | `business-logic-vulnerabilities` | infra_services.md |
| I-wiki | CWE-200 | `privacy-pii-disclosure` | cloud.md |
| I-ws | — | `websocket-security` + `cors-cross-origin-misconfiguration` | web.md |
| I-xss | CWE-79 | `xss-cross-site-scripting` | web.md |
| I-xxe | CWE-611 | `xxe-xml-external-entity` | web.md / generic.md |
| I-zone | CWE-200 | `non-web-targets-methodology` | infra_services.md |

<!-- ROUTES:END -->

> 路由用法：构建矩阵/状态机时，每格挂的不变量按上表 `Skill` 加载对应 playbook，照其 checklist 与「网页流执行适配」段执行；上表未覆盖的不变量，按业务形态查 `references/logic_vuln.md` §0（Web）/ `references/mobile_logic_vuln.md` §0（App）/ `non-web-targets-methodology` §3.5（非 Web）。
>不变量覆盖：配置/传输层（CORS/JWT/响应头/TLS/XXE/反序列化/GraphQL/WebSocket）、业务逻辑长尾（负量/并发/流程绕过/精度/审批）、SSO 专项（SAML/OAuth scope/PKCE/隐式流/Referer）、云提权链（PassRole/IMDS/K8s 逃逸）、移动专项（backup/cleartext/pinning/URL 劫持/iOS ATS）、Web3/ICS/内网/AI 新面。

---

## §5 分钟上手模板（填空式 · 新 agent 速用）

> 拿任意资产，照填五栏即可，不必先读七机制全文。填完即得到可执行的测试计划。
> 完整机制见 SKILL.md §1.3；本模板只是把「类型 → 对象 → 角色 → 不变量 → 写格 → 序列」变成填空。类型取值见上方「类型 → 文件映射」。

```
资产: <host>
类型: <映射表任一类 / 未知→generic.md>    判定依据: <为什么是这个类型>
级别: <轻量/标准/高价值>

① 对象(行):   order / address / ...            （从对应子文件抄，未知则按业务推断）
② 角色(列):   匿名 / 低权 / 自己 / 他人 / 管理员
③ 不变量:     I1 只能操作自己数据 / I2 token单次有效 / I4 匿名不可达 / ...
④ 写格(必做):  address.delete[他人] / order.cancel[他人]  → 发 L0–L2 请求
⑤ 序列(高价值): 找回密码 同token两次校验 / 下单 写后读

→ 逐格测，每格附 curl 或 packetList request-id + 响应 hash，四态之一落账，门禁过标 [x]。
```

> 反例（旧版踩坑，勿犯）：只测 detail 不测 delete＝漏越权删除；只发单请求不复用 token＝漏 token 重用；自造词表漏三级域＝漏 Harbor 匿名拉取。新结构靠「他人 del 写格 + I1 证伪 + 状态机序列边 + 类型模板」强制覆盖这三类。

---

## 模板版本日志

| 版本 | 日期 | 变更 |
|---|---|---|
| v1.0 | 2026-10-06 | 初建 5 类（通用/商城/密码系统/镜像仓库/代码仓库）+ 资产分级 + L0–L3 + 路由总表 + 上手模板 |
| v2.0 | 2026-10-07 | 补齐 21 类缺口模板（Web 9 / 云原生 4 / 移动专项 8）；路由总表新增 12 条不变量→playbook 映射 |
| v3.0 | 2026-10-07 | 拆库：单文件 → 类簇目录（_index.md 索引 + web/cloud/mobile_special/generic 四子文件），按需加载降 token 成本 |
| v3.1 | 2026-10-07 | 全模板扩充（查资料）：每类补齐配置/传输层（CORS/JWT/响应头/TLS/XXE/反序列化/GraphQL/WebSocket）+ 业务逻辑长尾（负量/并发/流程绕过/精度/审批/重定向）+ SSO 专项（SAML/OAuth scope/PKCE/隐式流/Referer）+ 云提权链（PassRole/IMDSv1/K8s 逃逸/webhook SSRF）+ 移动专项（backup/debuggable/cleartext/pinning/URL 劫持/iOS ATS）+ Web3/ICS/内网/AI 新面（预言机/无限授权/闪电贷/NTLM 中继/AD CS/RAG 投毒/向量库）；路由总表新增 90+ 条不变量→playbook 映射；generic 保底加配置/传输层基线 |
| v3.2 | 2026-10-07 | 新增 `infra_services.md` 子文件（15 类）：基础服务未授权访问/数据库面板/应用服务器中间件/监控可观测性/邮件系统/DNS 基础设施/虚拟化云管理/网络安全管理面/备份系统/文档协作/大数据平台/低代码/ERP-CRM/BI报表/信息泄露暴露面；补齐真实 SRC 高频但原 27 类未覆盖的运维与暴露面资产。每个模板新增 ⑥ 证伪观测点（M4 落地：给出"什么观测会证伪该不变量"）。路由总表新增 34 条不变量→playbook 映射；类型→文件映射增至 42 类。 |
| v3.3 | 2026-10-07 | 一致性修复（脚本核验发现）：①18 条落空到「logic_vuln L 类」泛指的路由全部补具名 playbook，落空 0/153；②下游 28 处已禁用 skill 名 `business-logic-vuln` 统一改为 canonical `business-logic-vulnerabilities`；③补「安卓目标」路由行，使 SKILL.md §3.4 可完全收敛为指针 |
