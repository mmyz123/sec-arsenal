# E 列路由触发条件表（什么时候调哪个 playbook）

> **为什么有这张表**：§3.2 E 列给的是「**有哪些**」，本表给「**什么时候调**」。缺了触发条件，agent 面对具体目标时会卡在"我知道有 SSRF 这个 playbook，但这个站点哪些入口算 SSRF 入口、要不要现在去试"。
> **用法**：B 阶段收集完数据、C 阶段动手前，**照本表逐行过一遍**。命中行 → `Skill` 加载对应 playbook → 照其「本类 secbrowser 验证思路」执行。**别自己现编 payload。**
> **与另三张表的关系（四表互补，勿只查一张）**：
> - **`logic_vuln.md` §0 业务形态路线图**（infra 型资产改查 `non-web-targets-methodology` §3.5）：**通道 B 的正式入口，第一张要过的表**——它产出"业务上成立"的假设；本表产出"技术上匹配"的假设，两者互补、不可相互替代
> - **本表**：目标特征 → 调什么（**最直接**，特征明确的类先过这张）
> - `logic_vuln.md` §0.5：业务形态 → 技术环节 → 调什么（**主动联想**，本表没命中时用它开脑）
> - `logic_vuln.md` L-01~31：抓到特征 → 调什么（**逻辑漏洞类的细化触发特征**，含止损上限）

---

## 一、注入与客户端（看到输入被拼接/渲染/解析 → 这 9 类）

| 触发条件（满足任一即命中） | 加载 |
|---|---|
| 参数拼进 SQL 查询（排序/分页/筛选/搜索/报表参数尤甚）；参数拼进 ORM 过滤条件 | `sqli-sql-injection` |
| 请求体是 JSON/Mongo 风格对象，参数直接当查询条件（`{"user":{"$ne":null}}`、`$regex`/`$gt` 可见） | `nosql-injection` |
| 用户输入被回显到页面，且可能进 HTML/属性/JS 上下文；或前端把接口数据写进 DOM | `xss-cross-site-scripting` |
| 有状态变更的操作（改密码/转账/删资源）且用 Cookie 会话；表单无 token 或 token 不随会话绑定 | `csrf-cross-site-request-forgery` |
| 参数能提交一个 URL 让服务端去取（图片加载/预览/转码/Webhook/导入 URL/PDF 生成/物流查询） | `ssrf-server-side-request-forgery` |
| 请求体是 XML / SOAP / SVG / DOCX-XLSX / SAML；或出现 `<!DOCTYPE`、`<svg` | `xxe-xml-external-entity` |
| 参数可能进系统命令（文件转换/压缩/预览/诊断工具/文件名/路径；或错误信息里出现 shell 报错） | `cmdi-command-injection` |
| 用户输入被拼进模板并由服务端渲染（邮件/通知/报表/PDF/BI 公式/错误页；参数值含 `{{` `${` `<%` `#{`） | `ssti-server-side-template-injection` |
| 跨域请求能读到响应（`Origin`/`Access-Control-*` 配置）；或 GraphQL/多租户前后端分离 | `cors-cross-origin-misconfiguration` |
| 关键操作（下单/转账/改密/发布）页面可被第三方站点 `iframe` 嵌入；或页面缺 `frame-ancestors`/`X-Frame-Options` | `clickjacking` |
| 登录/退出/支付/跳转的参数可控（`redirect`/`next`/`returnUrl`/`goto`/`return_to`/`callback`） | `open-redirect` |
| 用户输入拼进 XPath 查询（XML 登录/XML 数据库查询/SOAP 过滤，错误含 XPathException） | `xpath-injection` |
| 用户输入拼进 LDAP 过滤器（`(uid=$u)` 类 AD/目录登录、目录查询） | `ldap-injection` |
| 用户输入被前端模板引擎回显并求值（Angular/Vue/Handlebars `{{ }}`，`{{7*7}}` 变 49） | `client-side-template-injection` |

## 二、协议与传输层

| 触发条件 | 加载 |
|---|---|
| 参数既被服务端拿去拼命令、又能控制出站（URL 参数直接进 `curl`/`wget`）→ **两个都要看** | `cmdi-command-injection` + `ssrf-server-side-request-forgery` |
| CDN/WAF/反代/多实例链路；CDN 缓存了带用户标识的页面；URL 路径含敏感段 | `web-cache-deception` |
| 目标有 CDN 或反代（可能前后端解析不一致）→ **需明确授权才推进** | `request-smuggling` |
| 实时通信：WebSocket / 长连接 / 聊天 / 通知 / WS 支撑的 API | `websocket-security` |
| CRLF：参数可能进 HTTP 头/重定向头/邮件头；可控 `Location`/`Set-Cookie` | `crlf-injection` |
| 同一参数名可传多个值（`a=1&a=2`）、数组参数、框架对重复参数解析不一致 | `http-parameter-pollution` |
| 数据要导出成 Excel/CSV 供下载；用户可控内容进单元格 | `csv-formula-injection` |
| **全站基础加固**（几乎每站都要过一遍，成本低） | `security-headers` + `cookie-attributes` + `tls-configuration` |
| 响应回显未参与 cache key 的输入（`X-Forwarded-Host`/`Accept-Language`/任意头）且前置缓存层（CDN/反代）——**公共缓存投毒，区别于 `web-cache-deception`** | `web-cache-poisoning` |
| 服务端请求用户提供的域名（预览/Webhook/URL 导入）且只解析一次做 IP 校验（直接内网 IP 被拒但域名放行） | `dns-rebinding` |
| 边缘支持 HTTP/2（ALPN h2）且前置反代/负载均衡，需测 Rapid Reset/CONTINUATION flood/H2→H1 降级边界（**DoS 类，仅授权测试环境低速率**） | `http2-attacks` |

## 三、认证 / 授权 / API（越权是 2026 最高频，必须主动做）

| 触发条件 | 加载 |
|---|---|
| 请求带资源标识（`id`/`order_id`/`user_id`/`uuid`/`externalId`/`documentId`），且能改 | `idor-broken-object-authorization` |
| 接口返回了本不该返回的字段（`role`/`ownerId`/`tenantId`/`balance`/`passwordHash`/他人 PII） | `privacy-pii-disclosure` |
| **写接口**（`PUT`/`PATCH`/`POST`）提交 JSON，字段由客户端控制；注册/资料更新/下单 | `api-auth-and-jwt-abuse` |
| 写接口（PUT/PATCH/POST）提交 JSON，且字段由客户端控制、**客户端可覆盖服务端属性**（`role`/`isAdmin`/`balance`/`verified`）；注册/资料更新/下单 | `mass-assignment` |
| 有 JWT/OAuth/OIDC/SSO/第三方登录；令牌在 `Authorization`/Cookie；单点登录 | `api-auth-and-jwt-abuse` + `jwt-oauth-token-attacks` |
| 登录→2FA→会话→刷新→鉴权 任一段；密码重置；会话/令牌生命周期 | `authbypass-authentication-flaws` |
| 纯前端鉴权（`if(role==='admin')` 才显示菜单）；接口不校验身份即返回数据 | `api-authorization-and-bola` |
| 接口多、文档未知、需摸面（无 `/swagger` 也要摸） | `api-recon-and-docs` |
| OAuth/OIDC：第三方登录、授权码、`redirect_uri`、`state` | `oauth-oidc-misconfiguration` |
| 企业 SSO：SAML 登录、SSO 跳转、收到 `SAMLResponse` | `saml-sso-assertion-attacks` |
| 出现 `.env`/配置文件路径、源码映射、`debug` 端点、密钥硬编码、第三方 SDK 泄露 | `insecure-source-code-management` |

## 四、业务 / 资金 / 风控（有交易态就必须过）

| 触发条件 | 加载 |
|---|---|
| **多步业务流程**（下单-支付-确认、注册-认证-激活、申请-审批）；金额/数量/状态/优惠可改 | `business-logic-vulnerabilities` |
| 有额度/次数/频率/库存/优惠券/秒杀；并发提交可重复享受 | `race-condition` |
| 验证码/短信验证/频次限制/实名/设备指纹/行为验证/风控决策接口 | `business-risk-control-bypass` |
| 处理用户个人信息（手机号/身份证/银行卡/住址/健康/生物特征） | `privacy-pii-disclosure` |
| 用户可自定义内容并被他人查看（评论/私信/工单/昵称/文件名） | `xss-cross-site-scripting`（存储型为主） |

## 五、文件与解析面

| 触发条件 | 加载 |
|---|---|
| 有上传点（头像/附件/导入/编辑器）；或能控制服务端文件名/路径 | `upload-insecure-files` |
| 参数可控文件路径/文件名/目录（下载、预览、导出、静态资源） | `file-access-vuln` |
| 导入/解析外部文档（XML/Office/PDF/SVG/压缩包） | `xxe-xml-external-entity` + `deserialization-insecure` |
| 解析 XML 且未禁用 DTD/实体展开（SOAP/XML-RPC/SAML/XML 上传）——**实体展开 DoS（十亿笑声），区别于 `xxe-xml-external-entity` 读文件** | `xml-bomb` |

## 六、代码/依赖/架构级（白盒或暴露面才测）

| 触发条件 | 加载 |
|---|---|
| 可见源码/JS 源码；`source.*` 能索引到；前后端分离 SPA | `insecure-source-code-management` + `api-recon-and-docs` |
| 引用了外部 registry 的依赖；构建配置/锁文件可见；CDN 资源缺 SRI；暴露 CI/CD 页 | `dependency-confusion` |
| 出现 `__proto__`/`constructor`/`prototype` 等可控合并；Node/Express 应用 | `prototype-pollution` |
| 参数做类型判断（数字/字符串/布尔）；登录密码/令牌/金额比较；Node/PHP 应用 | `type-juggling` |
| GraphQL 端点；或 REST 接口存在未声明的隐藏字段/多余参数 | `graphql-and-hidden-parameters` |
| 出现 EL/OGNL/SpEL 表达式（`${}`/`#{`/`T(...)`/SpEL）；表达式可被外部配置 | `expression-language-injection` |
| 有 LDAP/JNDI/RMI 相关；日志中出现用户输入；Java 技术栈 + 日志组件 | `jndi-injection` |
| 接口/功能处理 XML 转换（XSLT/XSL-FO） | `xslt-injection` |
| Cookie/令牌是序列化格式（Base64 长串、`rO0AB`/`aced0005` 头、rememberMe）；Java/.NET 栈 | `deserialization-insecure` |

## 七、AI / Agent 面

| 触发条件 | 加载 |
|---|---|
| 站点有 AI 问答/智能客服/内容生成/文档总结 | `ai-llm-security` |
| 有 RAG/知识库问答/向量检索 | `ai-llm-security`（RAG 专项） |
| 目标是 **Agent / 智能体**：有工具调用、长期记忆、自定义技能、定时任务、多智能体编排 | `ai-llm-security` §8（工具描述投毒/沉睡通道/记忆投毒/跨工具注入/参数枚举外带/混淆代理/供应链） |

## 八、基础设施 / 资产类型面（infra 资产走网页流时必过）

> **为什么单列一节**：上面七节全是「功能特征 → playbook」，默认目标是个业务系统。但资产清单里常混着**基础设施型资产**——镜像仓库（Harbor/Nexus）、代码仓库（GitLab/Gitea）、CI-CD（Jenkins/ArgoCD）、对象存储（OSS/S3/MinIO）、K8s 面板、DB/中间件面板、配置中心（Nacos/Apollo）、监控面板（Grafana/Prometheus）。它们**浏览器可达、走网页流**，可功能特征表几乎命中不到，于是被当作"没什么可测"跳过。
> **第一步永远是形态表不是本节**：infra 型的**假设来源**在 `non-web-targets-methodology` 的 **§3.5**（该表可被网页流引用）。**先照 §3.5 的对应行写假设**，再按下表加载 leaf playbook 去验证。

| 触发条件（资产类型特征） | 加载 |
|---|---|
| 资产是镜像仓库 / 代码仓库 / CI-CD / 对象存储 / K8s 面板 / DB 面板 / 配置中心 / 监控面板（**infra 型**，浏览器可达） | 先过 `non-web-targets-methodology` **§3.5** 对应行写假设，再按其指向加载 leaf |
| 对象存储 / 网盘目录可匿名访问、返回 XML 桶列表或 `?list-type=2` | `file-access-vuln` + `privacy-pii-disclosure` |
| 面板类登录页（Grafana/Jenkins/Kibana/phpMyAdmin/Nacos/Zabbix） | `authbypass-authentication-flaws` + `api-authorization-and-bola` |
| 代码仓库 / CI 页面可见，构建日志或 job 配置可读 | `insecure-source-code-management` + `dependency-confusion` |
| 镜像仓库 API 可匿名调用、镜像 tag/manifest 可枚举 | `privacy-pii-disclosure` + `insecure-source-code-management` |
| 编排/监控面板暴露 API（K8s API server、Rancher、Grafana `/api/datasources`）且认证弱 | `api-authorization-and-bola` + `ssrf-server-side-request-forgery`（经面板打内网） |
| recon 发现 CNAME 指向第三方平台（GitHub Pages/S3/CloudFront/Heroku/Azure/Shopify…）且返回 NXDOMAIN/默认页（资源已释放、DNS 记录未删） | `subdomain-takeover` |

---

## 四表使用顺序（照这个走，不漏）

0. **先按资产类型分流**：infra 型（镜像仓库/代码仓库/CI-CD/对象存储/K8s/面板/配置中心）→ 过 `non-web-targets-methodology` **§3.5**；业务系统 → 过 `logic_vuln.md` **§0**（26 种业务形态，**通道 B 的正式入口**）
1. **再过本表**（目标特征最明确）→ 命中即加载
2. **本表没命中 → 过 `logic_vuln.md` §0.5**（按业务形态主动联想技术面）
3. **涉及钱/身份/流程 → 必问通用三问**（`logic_vuln.md` §0 末：钱 / 身份 / 流程）
4. **抓到具体特征 → 查 L-01~31 明细**（含每类的**止损上限**，超限即停）
5. **同一资产命中多行 → 逐行过，别只挑一个**

> **诚实性要求**：本表是**联想起点不是清单**。表外猜到同样有效、反而更值钱——但要显式标注「playbook 未覆盖，自行处理」。**不得为凑覆盖率对明显不适用的类强行构造测试**，判不适用就记 `not_tested` + reason（见 §5.1）。

---

## 近义 playbook 消歧（加载前必读 · 治"加载错孪生类"）

E 列有多组**名字相近、边界重叠**的 playbook，agent 凭印象加载极易加载错孪生类——测了 A 以为覆盖了 B，实际 B 的测试面整个漏掉。判定规则：

| 近义组 | 什么时候调哪个 | 边界 |
|---|---|---|
| `idor-broken-object-authorization` vs `api-authorization-and-bola` | 请求**带资源标识且能改**（`id`/`order_id`/`uuid`…遍历他人资源）→ 前者；**功能级/前端鉴权缺失**（不校验身份即返回数据、纯前端藏菜单、缺功能级授权 BFLA）→ 后者 | 前者=对象级（BOLA 水平越权），后者=功能级（BFLA）+ 授权模型缺失；同一资产两类都可命中，别只加载一个 |
| `api-auth-and-jwt-abuse` vs `jwt-oauth-token-attacks` vs `oauth-oidc-misconfiguration` | **API 层认证滥用**（批量赋值/参数 Tampering/认证头缺失）→ 前者；**令牌本身的结构与验证缺陷**（alg none/kid 注入/弱密钥/过期不验）→ 中者；**OAuth/OIDC 流程缺陷**（`redirect_uri`/`state`/授权码泄露/第三方登录链路）→ 后者 | 令牌三角：API 层用法 / 令牌本体 / 授权流程，三层互不覆盖；有第三方登录时中者+后者通常都要 |
| `authbypass-authentication-flaws` vs `jwt-oauth-token-attacks` | **认证流程绕过**（登录→2FA→重置→会话固定，服务端逻辑缺陷）→ 前者；**令牌密码学与验证缺陷**（上述）→ 后者 | 前者治"怎么登进去的流程"，后者治"登进去之后令牌怎么被伪造/复用" |
| `business-logic-vuln` vs `business-logic-vulnerabilities` | **只认后者**——前者是已禁用的旧名（指针），引用它 `Skill()` 即加载失败（C2 机检） | 唯一真相源=后者 |
| `web-cache-poisoning` vs `web-cache-deception` | 未 keyed 输入影响**公共**缓存、投毒所有用户 → 前者；攻击者诱导**已登录用户**访问特定 URL、污染其**个人**缓存 → 后者 | 前者打公共 CDN 缓存，后者打用户态缓存；同一资产两类都可能，别只加载一个 |
| `xml-bomb` vs `xxe-xml-external-entity` | 嵌套实体**指数级展开耗尽资源**（DoS）→ 前者；外部实体**读文件/打内网** → 后者 | 同是 XML 解析面，前者只耗资源后者读数据；payload 形态相近但危害与红线完全不同 |
| `xpath-injection` vs `sqli-sql-injection` | 输入进 **XPath 查询**（XML 登录/XML DB）→ 前者；输入进 **SQL 查询** → 后者 | 都是查询语言未转义，但目标存储/错误信号不同（XPath 无注释无 UNION）；别用 SQLi 探针套 XPath |
| `client-side-template-injection` vs `ssti-server-side-template-injection` | 输入被**前端**模板引擎求值（浏览器 JS 上下文）→ 前者；输入被**服务端**模板渲染 → 后者 | 执行上下文不同（浏览器 vs 服务器）；`{{7*7}}`→49 两处都可能是信号但危害链不同 |
| `ldap-injection` vs `jndi-injection` | 输入进 **LDAP 过滤器**（`(uid=$u)` AD/目录登录）→ 前者；Java 栈 **JNDI/RMI/日志** lookup 外部输入 → 后者 | 都带 LDAP/JNDI 字眼但攻击面不同：前者是过滤器注入绕过认证，后者是 Java 命名接口远程加载 |
| `mass-assignment` vs `idor-broken-object-authorization` | 同一对象上**客户端改服务端属性**（`role`/`balance`/`isAdmin`）→ 前者；**换他人对象 ID** 越权 → 后者 | 字段级 vs 对象级提权；注册/资料更新接口两者都可能同现 |
| `mass-assignment` vs `api-auth-and-jwt-abuse` | 批量赋值（字段越权）→ 前者；API 认证头缺失/令牌滥用/参数篡改 → 后者 | 前者治"字段被客户端覆盖"，后者治"认证/令牌层"；写接口常需两者同看 |
| `dns-rebinding` vs `ssrf-server-side-request-forgery` | 重绑定绕过 **resolve-once** allowlist（域名两次解析不一致）→ 前者；直接提交内网 URL/IP 打内网 → 后者 | 前者是 SSRF 的绕过技术而非独立类；直接内网 IP 被拒但域名放行时想起前者 |
| `http2-attacks` vs `request-smuggling` | H2 **DoS/降级边界**（Rapid Reset/CONTINUATION/伪头异常）→ 前者；**H1↔H2 分帧走私**（CL.TE/TE.CL）→ 后者 | 都涉及 H2，但前者测实现缺陷抗性、后者测消息边界走私；H2→H1 降级走私链见 `request-smuggling` |
| `subdomain-takeover` vs `insecure-source-code-management` | **DNS 悬空**（CNAME 指向已释放第三方资源）→ 前者；**源码/配置泄露**（.env/.map/debug）→ 后者 | 不同根因：前者 DNS 记录未清理，后者代码管理疏漏；recon 阶段都靠枚举发现 |
| `auth-sec` / `api-sec` / `injection-checking` | **三个都是已精简指针，不是可加载路由**——命中具体类时直接加载对应 leaf playbook（如 `sqli-sql-injection`），不经指针中转 | 指针只保留「执行契约+速查」，详细路由表已删（唯一真相源=§3.2 + 本表） |

**纪律**：①加载前若对选哪个有疑问，**两个都加载**比猜一个安全（加载成本 << 漏测成本）；②台账 `tested` 记录写**实际加载的 playbook 名**，不得把孪生类互相顶替（E8 机检 `tested`/`not_tested` reason 非空与占比失衡；playbook 名真实性由 `verify_consistency.py` C9 对专家 prompt 引用间接把关，台账条目本身无按名核对）。

---

## 反向索引（playbook → 通常在什么时候该想起它）

> **为什么需要反向**：上面八节是「**目标特征 → 调哪个**」（单向）。漏测往往不是"不知道这个 playbook 存在"，而是"**看到这个业务形态时没想到它**"——看到"批量导出"没想到 `csv-formula-injection`、看到"头像上传"只想到 `upload-insecure-files` 而漏了 `file-access-vuln`。本节给每个 leaf playbook 一句「**什么场景该把它想起来**」，用来在假设清单写完后**反向扫一遍**：我的资产里有没有命中这些场景，却一条假设都没写？
> **用法**：假设清单定稿后逐行扫本表 → 命中场景而清单缺对应假设 → **补一条**（来源标 `反向索引`）；判明确实不适用 → 记 `not_tested` + reason（**不得静默跳过**）。
> **与 §3.2 的关系**：playbook 名以 §3.2 E 列为唯一真相源（C6/C9 守卫），本节只是「什么时候想起」的检索面，**不新增也不改名**。

| playbook | 什么场景该被想起 |
|---|---|
| `sqli-sql-injection` | 任何可能进 SQL 的输入：搜索/排序/分页/报表/filter 参数、登录框、HTTP 头 |
| `nosql-injection` | JSON 请求体直接当查询条件、Mongo 风格 `$ne`/`$regex`/`$gt` |
| `xss-cross-site-scripting` | 用户内容会回显（评论/昵称/文件名/私信/工单）、前端把接口数据写进 DOM |
| `csrf-cross-site-request-forgery` | 状态变更操作 + Cookie 会话 + 表单无 token / token 不绑会话 |
| `ssrf-server-side-request-forgery` | 任何"服务端去取一个 URL"：图片加载/预览/转码/Webhook/导入/PDF 生成/物流查询 |
| `xxe-xml-external-entity` | 解析 XML/SOAP/SVG/DOCX/XLSX/SAML，或响应里出现过 `<!DOCTYPE` |
| `cmdi-command-injection` | 输入可能进系统命令：文件转换/压缩/预览/诊断工具/文件名 |
| `ssti-server-side-template-injection` | 输入进模板由服务端渲染：邮件/通知/报表/PDF/BI 公式（值含 `{{` / `${` / `<%`） |
| `cors-cross-origin-misconfiguration` | 跨域能读到响应、出现 `Access-Control-*` 配置、前后端分离 |
| `clickjacking` | 关键操作页（下单/转账/改密/发布）可被第三方 iframe、缺 `frame-ancestors` |
| `open-redirect` | 跳转参数可控：`redirect`/`next`/`returnUrl`/`goto`/`callback` |
| `web-cache-deception` | CDN/反代缓存了带用户标识的页面、URL 路径含敏感段 |
| `request-smuggling` | 有 CDN/反代且前后端解析可能不一致（**需明确授权才推进**） |
| `websocket-security` | 实时通信/长连接/聊天/通知/WS 支撑的接口 |
| `crlf-injection` | 参数可能进 HTTP 头/重定向头/邮件头，或可控 `Location`/`Set-Cookie` |
| `http-parameter-pollution` | 同一参数名可传多值（`a=1&a=2`）、框架对重复参数解析不一致 |
| `csv-formula-injection` | 数据要导出成 Excel/CSV 且单元格内容用户可控（**最常被忘**） |
| `security-headers` | 全站基础加固（几乎每站都过一遍，成本低） |
| `cookie-attributes` | 会话 Cookie 缺 HttpOnly/Secure/SameSite，或 Cookie 承载敏感态 |
| `tls-configuration` | 全站 TLS 配置（证书链/协议版本/弱套件/明文跳转） |
| `idor-broken-object-authorization` | 请求带资源标识（`id`/`order_id`/`uuid`/`documentId`）且能改 → 对象级水平越权 |
| `privacy-pii-disclosure` | 接口返回了本不该返回的字段（`role`/`ownerId`/`balance`/手机号/身份证） |
| `api-auth-and-jwt-abuse` | 写接口（PUT/PATCH/POST）提交 JSON、字段由客户端控制 → 批量赋值/参数篡改 |
| `jwt-oauth-token-attacks` | 令牌**本体**缺陷：alg none/kid 注入/弱密钥/过期不验/可无限续期 |
| `authbypass-authentication-flaws` | 登录→2FA→会话→刷新→密码重置 任一段的流程绕过 |
| `api-authorization-and-bola` | 功能级鉴权缺失：纯前端藏菜单、接口不校验身份即返回数据（BFLA） |
| `api-recon-and-docs` | 接口多、文档未知、需摸面（无 `/swagger` 也要摸） |
| `oauth-oidc-misconfiguration` | OAuth/OIDC 流程缺陷：`redirect_uri`/`state`/授权码泄露/第三方登录链路 |
| `saml-sso-assertion-attacks` | 企业 SSO/SAML 登录、SSO 跳转、收到 `SAMLResponse` |
| `insecure-source-code-management` | 源码或 JS 可见、`.env`/`.map`/`debug` 端点/密钥硬编码/第三方 SDK 泄露 |
| `business-logic-vulnerabilities` | 多步业务流程（下单-支付-确认）、金额/数量/状态/优惠可改 |
| `race-condition` | 有额度/次数/频率/库存/券/秒杀，并发提交可重复享受 |
| `business-risk-control-bypass` | 验证码/短信/实名/设备指纹/风控决策接口、频次限制 |
| `upload-insecure-files` | 有上传点（头像/附件/导入/编辑器），或能控制服务端文件名/路径 |
| `file-access-vuln` | 参数可控文件路径/文件名/目录（下载/预览/导出/静态资源） |
| `deserialization-insecure` | Cookie/令牌是序列化格式（`rO0AB`/`aced0005`/rememberMe）、Java/.NET 栈 |
| `dependency-confusion` | 引用外部 registry 的依赖、锁文件可见、CDN 资源缺 SRI、暴露 CI/CD 页 |
| `prototype-pollution` | 出现 `__proto__`/`constructor`/`prototype` 可控合并、Node/Express 应用 |
| `type-juggling` | 参数做类型判断、密码/令牌/金额比较、PHP/Node 应用 |
| `graphql-and-hidden-parameters` | GraphQL 端点，或 REST 存在未声明的隐藏字段/多余参数 |
| `expression-language-injection` | 出现 EL/OGNL/SpEL 表达式（`${}`/`#{`/`T(...)`）且可被外部配置 |
| `jndi-injection` | 有 LDAP/JNDI/RMI 相关、日志中出现用户输入、Java 栈 + 日志组件 |
| `xslt-injection` | 接口/功能处理 XML 转换（XSLT/XSL-FO） |
| `ai-llm-security` | 站点有 AI 问答/智能客服/内容生成/文档总结，或 RAG/知识库，或目标是 Agent（工具调用/长期记忆/多智能体） |
| `xpath-injection` | XML 登录/XML 数据库查询/SOAP 过滤，错误含 XPath 解析异常（expected ]） |
| `ldap-injection` | AD/LDAP 登录、目录查询（`(uid=`/`objectClass`），`*` 能列举全部 |
| `client-side-template-injection` | 前端模板引擎回显（Angular/Vue/Handlebars `{{ }}`），`{{7*7}}` 变 49 |
| `web-cache-poisoning` | 响应回显未 keyed 输入（X-Forwarded-Host/Accept-Language）且前置缓存层 |
| `dns-rebinding` | 服务端请求用户域名且只解析一次做校验（直接内网 IP 被拒、域名放行） |
| `http2-attacks` | 边缘支持 HTTP/2 且前置反代/负载均衡，需测 Rapid Reset/CONTINUATION/降级边界 |
| `mass-assignment` | 写接口（PUT/PATCH/POST）JSON 字段由客户端控制，注册/资料更新/下单 |
| `xml-bomb` | 解析 XML 且未禁用 DTD/实体展开（SOAP/XML-RPC/SAML/XML 上传） |
| `subdomain-takeover` | recon 发现 CNAME 指向第三方平台且返回 NXDOMAIN/默认页（资源已释放） |
