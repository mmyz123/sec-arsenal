# 逻辑漏洞预判：业务形态路线图 + 31 类验证明细（按需读取）

> **两条假设通道，缺一不可**（B 阶段必做，产出统一写 `tmp/逻辑漏洞预判.md`）：
> - **通道 A · 特征匹配**（本文件下方 31 类表）：抓到接口/参数命中「触发特征」→ 记一条预判。快、准，但受限于"参数长什么样"。
> - **通道 B · 业务语义推理**（下方 §0 路线图）：先看业务形态与数据流 → **反推这里可能有什么问题**。产出"看着不像漏洞、但业务上成立"的假设——这类才是逻辑漏洞的主体，特征匹配抓不到。
> - **硬要求**：每个资产预判中，**至少 1 条须来自通道 B**（高价值资产 ≥3 条）。只写"这个参数像 ID 所以测 IDOR"不算通道 B；写"这里有邀请码且注册无验证码 → 猜可枚举 → 自邀请 → 提权"才算。
>
> 预判格式：`L-XX | 类型 | URL | 理由 | 来源(A/B) | 状态(待验证)`。资产测完前全部条目必须更新状态（不得留「待验证」）。
> 状态枚举：待验证 / 验证中 / 已证实 / 已排除 / 需账号 / 无效(工具未覆盖) / 已暂弃。

## §0 业务形态 → 假设路线图（通道 B 入口，先看这里）

> 用法：拿到一个资产，先问「这系统是干什么的、有哪些角色、能改什么钱和数据」，然后对照下表**主动猜**。下表左边是业务形态，右边是优先猜的假设方向与典型绕过点。**不是清单，是联想起点**——猜出表外的假设同样有效，反而更值钱。

> **⚠ 三类必测模式（防系统性漏测 · 填表前先刻进脑子）**
> 历史复盘证明，下面三类是「预判列了、却没真测出漏洞」的重灾区——不是表没覆盖，是**只列了读端点 / 只按模块外推 / 只单请求看响应**：
> 1. **写端点必测归属校验**：每个业务形态都单独测其 `create/update/delete`（`cancel`/`remove`/`transfer`）端点的归属鉴权，**不只测 read**。越权删除/修改类漏洞几乎都长在写端点（订单/评论/资料/文件/邀请的取消·删除·改他人）。红线禁的是**破坏性动作**，不是测写接口——写端点照做非破坏性鉴权探测（错参 `id=0/-1/99999999` 看是否先校验归属、对自己名下数据操作）。
> 2. **端点级结论，不按模块外推**：测了某端点的 `detail` 有归属校验 ≠ 同模块的 `delete`/`cancel`/`export`/`update` 有校验——**不同端点不同鉴权代码路径**。逐端点标 `tested`/`not_tested`，禁止「这个模块安全」式外推。
> 3. **序列 / 状态型必须连起来测**：凡出现「A 无鉴权且 A 修改了 B 的鉴权字段」「同一 token/验证码用两次（重置/邀请/验证）」「先删后读篡改归属」「状态可回退/并发改（已发货改地址、已退款重开）」——必须把相关端点**串成一条链测**，单请求看响应测不出。命中这类假设在预判里用 `链:` 列串起来（见下方「序列 / 状态型」行与 §0.5）。

**前置分流（先做这一步 · 防「业务形态表对 infra 资产几乎为空」）**

> 下表 26 种形态**全是业务系统形态**（注册/登录/下单/支付/退款/优惠券/会员/工单/导出/报表/多租户…）。但资产清单里常混着**基础设施型资产**——镜像仓库、代码仓库、CI-CD、对象存储、K8s 面板、DB/中间件面板、配置中心、监控面板。这类资产**走网页流**（浏览器可达），却几乎不在下表命中——照下表过完会得出"没什么可猜的"。
> **做法**：填下表**之前**先按**资产类型**分流。infra 型 → 直接查 `non-web-targets-methodology` 的 **§3.5 攻击面/业务形态路线图**（该表**可被网页流引用**，不是非 Web 流的专属）；那张表的形态（公共桶列举、AK/SK 泄露、RBAC 过宽、构建未签名、CI 密钥在日志、跨租户读写）正是这类资产的漏洞主体。

| 资产类型（识别特征） | 优先猜的方向（→ `non-web-targets-methodology §3.5` 对应行） |
|---|---|
| 镜像仓库（Harbor/Nexus/registry API；端口 5000/8082） | 镜像 / 供应链（匿名拉取、镜像层含凭据、project 越权删镜像）· 云 / 对象存储 |
| 代码仓库（GitLab/Gitea/自建 Git；`/-/`、`/api/v4/`） | 镜像 / 供应链（CI 密钥在构建日志、仓库可见性误配、裸仓库打包下载）· 云 / IAM 身份 |
| CI-CD（Jenkins/ArgoCD/Drone；`/job/`、`/blue`） | 镜像 / 供应链（构建未签名、凭据在构建日志、参数化构建脚本注入） |
| 对象存储 / 网盘（OSS/S3/MinIO；`?list-type=2`、XML 桶列表） | 云 / 对象存储（公共桶列举/直读、预签名 URL 可枚举、桶策略只挡写不挡读） |
| 容器编排面板（K8s/Rancher/OpenShift 控制台） | 容器 / K8s（RBAC 过宽、Secret 明文挂载、exec 进 Pod） |
| DB / 中间件面板（phpMyAdmin/Redis Commander/Kibana/Elastic） | 认证绕过 · 云 / IAM 身份（默认口令、未授权直读、数据源凭据明文） |
| 配置中心（Nacos/Apollo/Consul；`/v1/cs/configs`） | 认证绕过 · 云 / IAM 身份（未授权读配置、AK/SK 明文下发） |
| 监控 / 可观测面板（Grafana/Prometheus/Zabbix；`/api/datasources`） | 认证绕过 · 云 / IAM 身份（未授权 API 读、数据源凭据泄露、SSRF 经面板打内网） |
| **业务应用 / 门户 / 商城 / 后台 / API 服务** | **下表 26 种业务形态**（本表的正题） |
| 混合（门户 + infra 子域入口） | 逐资产分流——同一清单里两类都会出现，**别只过一张表** |

> infra 型资产还要过通道 A：`route-triggers.md` 第八节「基础设施 / 资产类型面」给了「目标特征 → 调哪个 playbook」的对应行。

| 业务形态 | 优先猜的假设方向与典型绕过点 |
|---|---|
| 注册 / 邀请码注册 | 邀请码可枚举 → 自邀请拉新刷奖励；注册可自定义 uid/手机号/角色；同手机号重复注册顶号；邮箱/短信验证码可重放 |
| 登录 / 多因子 | 验证码错误不锁定、旧码复用、响应泄露明文；短信轰炸；登录前可指定 sessionId（会话固定）；登出后旧 token 仍可用 |
| 找回密码 / 重置 | reset token 可预测/可枚举/不过期；重置链接二次使用；安全问答可猜解（≤5 次）；`uid` 可篡改改他人 |
| 实名 / 证件 / 审核 | 审核状态客户端可控（`status=1` 直提交）；证件号校验可绕过；未实名也能用受限功能 |
| 下单 / 购物车 | 改 `price`/`amount`/`total`（负数、0、小数）；订单 id 可遍历；删库存校验直接下单；SKU 归属可改；越权删订单项/取消他人单；订单状态回退改字段 |
| 支付 / 收银台 | 支付回调可伪造（`pay_status=success`）；**不重复发起支付**；订单金额与实付不符仍发货；支付跳转 URL 可改（跳自己收款码） |
| 退款 / 售后 | 超额退款（退 > 原单）、重复退款、越权退他人单；退款状态回退；退款后不扣库存/不回收券；退款后额度/券不回收可二次使用 |
| 优惠券 / 积分 / 余额 | 重复领券、券叠加互斥绕过、面额客户端可控；积分负数/溢出；余额直接改；过期券仍可用；余额消费/积分扣减写端点的越权（不只查余额） |
| 邀请 / 助力 / 裂变 | 邀请码归属可改；助力次数可重放（删 cookie）；自己邀请自己达标；奖励领取不校验达标 |
| 抽奖 / 签到 / 秒杀 | 删 cookie / 改 deviceId 重放绕过次数；`activity_id` 可遍历领他人奖；并发≤5线程超卖；中奖项不校验 |
| 会员 / 等级 / 权限 | 等级/积分客户端可传（`role`/`level`/`vip`）；到期时间可改；试用后不降级；多账号共用权益 |
| 客服 / 工单 / 留言 | 工单可遍历看他人；状态可越权关闭；附件 file_id 遍历；客服内部备注可见 |
| 文件上传 / 下载 / 分享 | 上传后返回可预测路径 → 路径穿越；`file_id` 遍历下他人文件；`share_token` 长期有效不失效；扩展名/Content-Type 不校验 |
| 批量导出 / 下载中心 | `ids:[...]` 数组插入他人 ID 批量导出；导出无二次鉴权；异步任务结果链接可猜；导出含超出权限字段 |
| 报表 / 数据看板 | 前端隐藏列在导出里全量返回；聚合接口可传任意维度穿权限；分页 `total` 泄露真实数据量 |
| 搜索 / 筛选 / 排序 | 排序参数注入改写查询；搜索结果含已下架/未授权商品；分页越界（负数/超大 page）；filter 参数任意字段 |
| 站内消息 / 通知 | 消息 id 遍历读他人；已读状态可篡改；推送内容可注入；未读数可越权查询他人 |
| 评论 / 帖子 / 社区 | 发帖人 uid 可伪造（冒充他人）；评论/点赞越权改他人；审核状态客户端可控；富文本 XSS（落 `xss-cross-site-scripting`） |
| Webhook / 开放接口 | 回调 URL 可改（SSRF）；签名可重放/无签名；回调不验来源；开放接口无鉴权或密钥可猜 |
| 管理后台 | 前后端分离只做了前端隐藏（直调 API）；`is_admin` 客户端可传；后台复用普通用户鉴权；操作日志可删 |
| 配置 / 开关类接口 | 开关/灰度/白名单可客户端改；测试环境接口在生产可达；调试接口残留（`/debug`/`/test`） |
| 跨租户 / 多商户 | `tenant_id`/`shop_id` 客户端可传 → 跨店/跨租户读写；导出未隔离；消息串店；写端点（改/删/转账）跨租户，不只读 |
| 第三方对接 | 回调 IP 白名单可绕过；对接密钥在前端 JS；沙箱与生产共用密钥；对接接口无频率限制 |
| 联合登录 / SSO / OAuth | 授权码可被截获/重放（同 `code` 换两次 token）；`redirect_uri` 可篡改指向攻击者域名；绑定流程可越权绑定他人账号（把攻击者账号绑到受害者会话）；logout 不失效旧 token；token 交换/刷新无绑定点（refresh 跨账号用）；隐式流 token 泄露在 URL fragment；ID 令牌未校验 `audience` |
| 限额 / 额度 / 配额 | 单笔/日累计/月上限可并发冲（竞态超发）；改数量级（0/负数/超大）绕过下限校验；子账户拆分累积突破总额度；额度与实名/等级解耦（低等级用高额度）；退款/撤销后额度不回收；次数限制只在前端或只按设备不按账号 |
| 序列 / 状态型业务（多步、有状态流转） | 同一 token/验证码/邀请码**用两次**（重置/领取/验证可重放）→ 绕过一次性语义；**先删后读**：写操作改掉 B 的鉴权字段后 B 被绕过（三步组合序列）；状态可**回退/跳步**（已发货→改地址、已退款→重开再发起、已取消→改回待支付）；并发改状态穿越（竞态+状态）；A 无鉴权且 A 改了 B 的鉴权字段 → A、B 必须连测。命中用预判 `链:` 列串成攻击链 |

**没命中上表时的通用三问**（每个资产都问一遍）：
1. **钱**：有没有能改金额、数量、优惠、余额、状态的地方？
2. **身份**：有没有能改 uid、role、tenant、owner、status、deviceId 的地方？
3. **流程**：多步业务能不能跳步、能不能回退、能不能并发重放？

## §0.5 技术类联想起点（通道 B 入口 · 补齐非逻辑漏洞类）

> **为什么要这一节**：上方 §0 是**业务形态**路线图，产出的假设主要落在逻辑漏洞类（L-01~31）。但 E 列 44 个可测实体里 **41 个是技术类**（注入/配置/认证/协议/文件/架构），它们**不在 §0 的联想起点里**——只能靠通道 A（抓到特征才匹配）被动命中，而通道 A 正是 §2 定义为"不够"的那条。
> **与触发表的关系**：`references/route-triggers.md` 是「**目标特征 → 调哪个**」，本节是「**业务形态 → 技术环节 → 调哪个**」。**先用触发表过一遍，没命中再用本节开脑**，两张表互补。
> **用法**：照 §0 问完业务形态后，**再按"这个业务形态会经过哪些技术环节"过一遍下表**，主动猜技术类假设。表是联想起点，不是清单。

| 业务形态涉及… | 技术环节 | 主动猜的技术类假设（→ 对应 playbook） |
|---|---|---|
| 用户提交文本并回显 | 输入渲染 | XSS（存储/反射/DOM）`xss-cross-site-scripting` · 模板注入 `ssti-server-side-template-injection` · 公式注入（导出到 Excel）`csv-formula-injection` |
| 后端把输入拼进查询 | 数据访问层 | SQL 注入 `sqli-sql-injection` · NoSQL 注入 `nosql-injection` · 表达式注入 `expression-language-injection` · 参数覆盖 `http-parameter-pollution` |
| 后端把输入交给系统 | 命令执行 | 命令注入 `cmdi-command-injection` · 反序列化 `deserialization-insecure` · JNDI 注入 `jndi-injection` · XSLT 处理 `xslt-injection` |
| 服务端要"取资源" | 出站请求 | SSRF `ssrf-server-side-request-forgery` · XXE 外部实体 `xxe-xml-external-entity` |
| 前端要调后端接口 | 跨域与会话 | CORS 配错 `cors-cross-origin-misconfiguration` · CSRF `csrf-cross-site-request-forgery` · 点击劫持 `clickjacking` · 开放重定向 `open-redirect` · 令牌缺陷 `jwt-oauth-token-attacks` |
| 前端路由/参数 | 客户端信任 | 仅前端鉴权 `api-authorization-and-bola` · 隐藏参数 `graphql-and-hidden-parameters` · 原型污染 `prototype-pollution` · 类型混淆 `type-juggling` |
| 上传/下载/导出 | 文件面 | 任意文件上传 `upload-insecure-files` · 路径遍历 `file-access-vuln` · 缓存欺骗 `web-cache-deception` · CSV 注入 `csv-formula-injection` |
| 导入/解析外部文档 | 解析器 | XXE `xxe-xml-external-entity` · XSLT `xslt-injection` · 反序列化 `deserialization-insecure` · SVG 嵌入脚本 `upload-insecure-files` |
| 多方对接/回调 | 集成面 | Webhook 签名与来源校验 `ssrf-server-side-request-forgery` · OAuth/OIDC `oauth-oidc-misconfiguration` · SAML `saml-sso-assertion-attacks` · 第三方 SDK 泄露 `insecure-source-code-management` |
| 前后端分离/管理后台 | 架构级 | 源码暴露 `insecure-source-code-management` · 硬编码密钥 `insecure-source-code-management` · 依赖投毒 `dependency-confusion` · 原型污染 `prototype-pollution` |
| 依赖与构建 | 供应链 | 依赖混淆 `dependency-confusion` · 源码仓库暴露 `insecure-source-code-management` |
| 实时通信/长连接 | 通道 | WebSocket 鉴权与 CSWSH `websocket-security` · 消息注入 `websocket-security` |
| 网关/代理/多实例 | 传输层 | 请求走私 `request-smuggling` · 缓存投毒 `web-cache-deception` · CRLF 注入 `crlf-injection` |
| 全站响应头 | 基础加固 | 安全响应头缺失 `security-headers` · Cookie 属性 `cookie-attributes` · TLS 配置 `tls-configuration` · 认证绕过 `authbypass-authentication-flaws` |
| 业务有额度/次数/频率 | 状态竞争 | 竞态超卖 `race-condition` · 限流绕过 `race-condition` |
| 使用第三方登录/SSO | 联合认证 | OAuth/OIDC `oauth-oidc-misconfiguration` · SAML `saml-sso-assertion-attacks` · JWT `jwt-oauth-token-attacks` |
| 站点有 AI/智能问答/内容生成 | **AI 应用面** | 提示注入与越狱、系统提示泄露、RAG 语料投毒、模型工具调用越权 → `ai-llm-security` |
| 目标是 **Agent / 智能体**（有工具调用、长期记忆、自定义技能、定时任务或多智能体编排） | **Agent 代理面** | 工具描述投毒 · 沉睡通道（跨会话持久化触发）· 记忆/知识库投毒 · 跨工具注入 · 参数枚举外带系统提示 · 低权限编排者驱动高权限子 Agent（混淆代理）· MCP/插件供应链 → `ai-llm-security` §8 |
| 站点处理用户个人信息 | **数据合规面** | PII 越权返回、字段级泄露、日志/URL 泄露、第三方出境 → `privacy-pii-disclosure` |
| 站点有验证码/风控/设备指纹 | **风控对抗面** | 验证码可绕过、设备指纹伪造、代理池绕过、频次限制绕过 → `business-risk-control-bypass` |

> **用法提醒**：命中上表某行 → 加载对应 playbook，照其「本类 secbrowser 验证思路」段执行（**不要自己现编 payload**）。同一资产可能要命中多行，**逐行过，别只挑一个**。
> 最后一列带 `**` 的三个类是新补的高价值面，若目标站点具备对应特征，**列为优先**（漏洞类型新、公开材料少、收录倾向高）。

## 31 类验证明细（通道 A：特征命中即查，按需读取）

| 编号 | 触发特征（抓到就记预判） | 对应 playbook（`Skill` 加载） | 验证动作 | 止损 |
|---|---|---|---|---|
| L-01 越权 BOLA/IDOR | 请求带 user_id/order_id/goods_id/id/uid 等资源ID；存在普通/管理员两角色 | `idor-broken-object-authorization` | 准备两账号，改 ID 对比响应 | 单接口遍历≤10次 |
| L-02 验证码缺陷 | 获取/提交验证码接口；验证码登录/找回密码场景 | `auth-sec` | 多次错误是否锁定、旧码复用、响应是否泄露明文 | 最多8次尝试 |
| L-03 流程绕过 | 多步业务（下单-支付-确认）可跳过中间步 | `business-logic-vulnerabilities` | 直接调后续接口、删流程校验参数 | 每流程≤3次 |
| L-04 金额篡改 | 下单/支付带 price/amount/total/money | `business-logic-vulnerabilities` | 改 0/负数/小数（**禁真实支付**） | 无支付环境标「需账号」 |
| L-05 并发竞态 | 库存/余额/抽奖 读-改-提交模式 | `race-condition` | 并发≤5线程对比超卖/重复领取 | 轮次≤10，异常即停 |
| L-06 重置密码 | 找回密码/重置 token/链接 | `auth-sec` | token 可预测/可枚举、可篡改重置他人 | token枚举≤10次 |
| L-07 会话缺陷 | 登录/登出/JWT | `auth-sec` | 登出后旧 token 仍可用；解析 exp | 用 secbrowser `codec.decode {"op":"jwt"}` 本地解析 |
| L-08 签名缺陷 | 请求带 sign/signature/sig | `business-logic-vulnerabilities` | 删签名重放、改未签名参数、JS 逆密钥 | JS逆向≤30分钟 |
| L-09 客户端可控参数 | status/role/num/state 前端传入 | `business-logic-vulnerabilities` | 改业务参数观察后端响应 | 单接口≤5次 |
| L-10 短信/邮件轰炸 | 发短信/邮件接口无限频 | `business-logic-vulnerabilities` | 重放看是否无限下发；旧码复用 | 超5次无拦截即停 |
| L-11 注册缺陷 | 注册可自定义 uid/邀请码 | `business-logic-vulnerabilities` | 重复注册同手机、注册 admin/root | 注册3次后停 |
| L-12 换绑越权 | 绑手机/绑邮箱 | `business-logic-vulnerabilities` | 无旧凭证直接换绑、越权改他人 | 缺第二账号标「需账号」 |
| L-13 资料篡改 | 改资料带 role/is_admin/balance | `idor-broken-object-authorization` | 改 role/balance/user_id 为他人 | 最多5次 |
| L-14 文件业务 | 下载/导出/分享带 file_id/share_token | `file-access-vuln` | 遍历 file_id 下他人文件、token 复用 | 遍历≤10次 |
| L-15 优惠券/积分 | 领券/兑换带 coupon_id/point | `business-logic-vulnerabilities` | 重复领取、改面额、互斥券叠加 | 重放≤8次 |
| L-16 订单逻辑 | 创建/取消订单带 price/order_id | `business-logic-vulnerabilities` | 改 price、越权取消他人订单 | 无法支付标「需账号」 |
| L-17 退款逻辑 | 申请退款带 refund_amount | `business-logic-vulnerabilities` | 超额退款、重复退款、越权 | 无订单标「需账号」 |
| L-18 活动/抽奖/签到 | 签到/抽奖/助力带 activity_id | `business-logic-vulnerabilities` | 删 cookie 重放绕过次数限制 | 重放≤10次 |
| L-19 Token 缺陷 | 登录/刷新 token | `jwt-oauth-token-attacks` | token 无过期/可预测/可无限续期 | `codec.decode {"op":"jwt"}` + `repeater.send` 重放 |
| L-20 仅前端鉴权 | 前端隐藏菜单/按钮 | `api-authorization-and-bola` | 普通用户直调管理员 API | 每接口≤3次 |
| L-21 批量操作 | ids:[...] 数组 | `idor-broken-object-authorization` | 插入他人 ID 批量操作 | 最多5个外部ID |
| L-22 审核绕过 | status=0/1 客户端可控 | `business-logic-vulnerabilities` | 直提交已发布状态 | 无第二账号标「需账号」 |
| L-23 邀请链接 | invite_code/share_uid | `business-logic-vulnerabilities` | 改 invite_code 刷奖励归属 | 枚举≤10次 |
| L-24 IP/设备绕过 | device_id/client_ip 前端传 | `business-logic-vulnerabilities` | 篡改绕过风控次数限制 | 最多5组设备标识 |
| L-25 支付回调 | 回调带 pay_status/amount | `business-logic-vulnerabilities` | 伪造回调标记已支付（**禁发真实网关**） | 无密钥标「需账号」 |
| L-26 重置问答 | 安全问题重置 | `auth-sec` | 猜解问答、链接可遍历 | 最多5次猜解 |
| L-27 会话固定 | 登录前可指定 session | `auth-sec` | 登录后 session 不变 | 需两账号标「需账号」 |
| L-28 竞态超卖 | 购买/转账 读-改-提交 | `race-condition` | 并发≤5线程造成超卖/余额异常 | 轮次≤10，异常即停 |
| L-29 状态机/流程状态篡改 | 状态字段/流程状态变更接口（`status`/`state`/`phase`） | `business-logic-vulnerabilities` | 直提交终态/回退状态、并发改状态、改状态即变更业务结果不二次鉴权 | 无第二账号标「需账号」 |
| L-30 联合登录/SSO/OAuth 缺陷 | 授权码/`redirect_uri`/token 交换/绑定流程 | `oauth-oidc-misconfiguration` | 同 `code` 换两次、改 `redirect_uri`、越权绑定、refresh 跨账号；`codec.decode {"op":"jwt"}` 看绑定 | 枚举≤10次 |
| L-31 限额/额度绕过 | 限额/次数/额度字段（`quota`/`limit`/`count`） | `race-condition` + `business-logic-vulnerabilities` | 并发冲额度、改数量级、子账户拆分；与 L-05/L-24 互补 | 轮次≤10，异常即停 |

**验证顺序（强制）**：① secbrowser RPC 改包重放/表单操作（`repeater.send`/`intruder.run`/`repeater.race`/`idr.*`/`codec.*`）→ ② 需 CLI 工具走 F9 `handoff.tool {mode:"detect"}` → ③ 仅业务链串联/签名复现才 Python 兜底。**各 L 类对应的 playbook 已内建「网页流执行适配」段**，加载即照其 RPC 段落执行，勿临场选工具。
