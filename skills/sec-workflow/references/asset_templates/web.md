# Web 侧资产类型模板（商城 / 密码系统 / API / 论坛 / SSO / CMS / 后台 / SaaS / 金融 / B2B / UAT）

> 本文件收录 Web 侧 11 类模板。按 `references/asset_templates/_index.md` 的「类型 → 文件映射」读取对应类型。
> v3.1 扩充：每类补齐「配置/传输层（CORS / JWT / 响应头 / TLS / XXE / 反序列化 / GraphQL / WebSocket）+ 业务逻辑长尾（负量 / 并发 / 流程绕过 / 重定向）」等原模板未列的漏洞出现位置。不变量路由统一见 `_index.md` 路由总表。
> 模板只列「应有什么对象/流」，**不可见 ≠ 安全**；新增的不变量若不在通用路由表，按其业务形态查 `references/logic_vuln.md` §0 / `non-web-targets-methodology` §3.5。

---

## §商城 / Web 应用模板

```
对象:   order / address / cart / coupon / payment / user-profile / refund / review
        [+v3.1] inventory / price / product / shipment / activity(营销) / invoice
角色:   匿名 / 低权 / 自己 / 他人 / 管理员
必测写端点(delete/update 必列):
        address: delete / update
        order:   cancel / update / delete
        cart:    delete / modify
        coupon:  redeem / rebind
        [+v3.1] price: tamper(改价) / inventory: deduct(负量) / coupon: 并发 redeem(叠加)
不变量:
  I1      只能操作自己数据          (CWE-639)  → idor-broken-object-authorization
  I3      金额/数量服务端校验       (CWE-602)  → business-logic-vulnerabilities
  I4      匿名不可达受保护资源      (CWE-284)  → authbypass-authentication-flaws + idor-broken-object-authorization
  I-PII   地址/手机号不越权返回     (CWE-639)  → privacy-pii-disclosure
  [+v3.1] I-neg     负库存/负余额/数量为负不被接受        (CWE-602)  → business-logic-vulnerabilities
  [+v3.1] I-bizrace 优惠券并发叠加 / 库存预约耗尽(DoS)     (CWE-362)  → race-condition + business-logic-vulnerabilities
  [+v3.1] I-bizflow 业务流程不可跳过(如跳过支付直接确认收货) (CWE-840)  → business-logic-vulnerabilities
  [+v3.1] I-cache   价格/库存响应不被缓存投毒             (CWE-444)  → security-headers
流:
  下单:   选地址 → 提交 → 支付 → 收货          （写边: 提交/支付）
  退款:   申请 → 审核 → 打款                  （状态机, 跨边）
  [+v3.1] 营销: 领券 → 并发 redeem(叠加) → 结算(负价/0元)
```

---

## §密码系统 / 账户安全模板

```
对象:   resetToken / login / register / mfa / emailVerify / phoneVerify / changePwd
        [+v3.1] otp / captcha / sms / mfa-device / login-attempt / lockout / backup-code / jwt
角色:   未授权申请者 / 自己 / 管理员
必测写端点:
        resetPwd（重置密码）
        reuse（token 重用 — 序列, 同 token 连调两次）
        register（无验证自注册 / 自邀请）
        [+v3.1] otp(暴力/重用) / sms(重发轰炸) / captcha(绕过) / lockout(绕过) / jwt(alg:none 改写)
不变量:
  I2      重置 token 单次有效     (CWE-640)  → authbypass-authentication-flaws + race-condition
  I1      只能操作自己账户        (CWE-639)  → idor-broken-object-authorization
  I-auth  认证面≠功能面（forgetPassword/resetPwd/getVerifyCode 按设计未授权可调）  → authbypass-authentication-flaws
  [+v3.1] I-otp     OTP 不可绕过/重用/暴力枚举        (CWE-640)  → authbypass-authentication-flaws + race-condition
  [+v3.1] I-captcha 验证码可识别/可绕过/可轰炸         (CWE-799)  → business-risk-control-bypass
  [+v3.1] I-rate    登录失败锁/限速不可绕过            (CWE-307)  → business-risk-control-bypass
  [+v3.1] I-jwt     JWT 不允 alg:none/alg 混淆/密钥弱   (CWE-347)  → authbypass-authentication-flaws
  [+v3.1] I-weak    凭证填充/弱口令未被拦              (CWE-798)  → authbypass-authentication-flaws
流:
  找回密码: 发token → 校验token → 改密
           路径A 同 token 两次校验（违反 I2）
           路径B 写后读归属篡改（A 改 B 鉴权字段）
  [+v3.1] 注册: 自注册 → 凭证填充撞库 / 短信轰炸(违反 I-captcha/I-rate)
  [+v3.1] 登录: 截 JWT → 改 alg:none → 提权(违反 I-jwt)
```

---

## §API 服务 / 微服务模板（REST / GraphQL / gRPC / WebSocket）

```
对象:   user / order / resource / file / config / graphql-field / batch
        [+v3.1] graphql-query / graphql-mutation / websocket / introspection / rate-limit /
                deprecated-api / staging-api / enum / sensitive-field / jwks
角色:   匿名 / 低权 / 自己 / 他人 / 管理员（多租户: 租户A / 租户B）
必测写端点(delete/update 必列):
        PATCH/PUT 改对象归属
        DELETE 批量删除 / 单删
        POST 批量创建(mass assignment 字段注入)
        GraphQL mutation(越权字段写入)
        [+v3.1] graphql introspection(枚举schema) / websocket send(消息注入) / batch(批量越权)
不变量:
  I1       只能操作自己/本租户数据    (CWE-639)  → idor-broken-object-authorization
  I-tenant 跨租户隔离(BOLA)          (CWE-639)  → idor-broken-object-authorization
  I-mass   服务端校验可写字段白名单   (CWE-915)  → business-logic-vulnerabilities
  I4       匿名不可达受保护 API       (CWE-284)  → authbypass-authentication-flaws
  [+v3.1] I-graphql  GraphQL  introspection 未关 / 批量查询越权字段 / 深度 DoS / field-BOLA  → graphql-and-hidden-parameters + idor-broken-object-authorization
                                                     (CWE-639/400) → references/logic_vuln.md(L 类) + idor
  [+v3.1] I-ws       WebSocket 握手 origin 绕过 / upgrade 前未鉴权 / 消息注入  → websocket-security + cors-cross-origin-misconfiguration
                                                     (CWE-352/918) → references/logic_vuln.md(L 类)
  [+v3.1] I-cors     CORS 配置错误(可任意域/凭证泄露) (CWE-942)  → security-headers
  [+v3.1] I-jwt     JWT alg 混淆/none/弱密钥          (CWE-347)  → authbypass-authentication-flaws
  [+v3.1] I-quota    API4 无限制资源消耗/频控          (CWE-770)  → business-logic-vulnerabilities + race-condition
  [+v3.1] I-inventory 影子/废弃/Staging API 仍可达    (CWE-489)  → api-recon-and-docs
  [+v3.1] I-unsafe  下游第三方 API 不安全消费(信任外部输入) (CWE-20)  → business-logic-vulnerabilities
流:
  OAuth/SSO 回调(带 token) → 同 token 复用(违反 I2)
  GraphQL 批量查询 → 越权字段枚举(违反 I1)
  [+v3.1] introspection → 全字段枚举 → field-BOLA 越权读
  [+v3.1] WebSocket 握手伪造 origin → 认证绕过 → 注入
```

---

## §论坛 / UGC 社区模板（Discuz! / 自建社区）

```
对象:   thread / post / comment / user / avatar / attachment / message
        [+v3.1] feed / notification / report / like / group / search / poll
角色:   匿名 / 低权会员 / 自己 / 他人 / 版主/管理员
必测写端点:
        post/comment delete/edit（改他人内容 — 写格强制）
        avatar/attachment upload（文件上传 RCE）
        message send（伪造/越权发信）
        [+v3.1] group create(越权建群) / report(滥用举报) / poll(篡改投票)
不变量:
  I1     只能改自己帖子/资料         (CWE-639)  → idor-broken-object-authorization
  I-xss  存储型 XSS(发帖/签名/评论)  (CWE-79)  → xss-cross-site-scripting
  I-upload 上传类型/路径校验         (CWE-434)  → upload-insecure-files + file-access-vuln
  I-csrf 敏感操作 formhash/state 校验 (CWE-352)  → csrf-cross-site-request-forgery
  I4     匿名不可达受保护资源        (CWE-284)  → authbypass-authentication-flaws + idor-broken-object-authorization
  [+v3.1] I-redirect 头像/外链 open redirect          (CWE-601)  → open-redirect
  [+v3.1] I-xxe     XML 导入/上传触发 XXE             (CWE-611)  → xxe-xml-external-entity
  [+v3.1] I-crlf   响应头注入/CRLF 拆分               (CWE-93)  → crlf-injection
  [+v3.1] I-cache   UGC 缓存投毒/出洞                 (CWE-444)  → security-headers
流:
  发帖 → 编辑 → 删除（写边）
  [+v3.1] 发帖(存储XSS) → 其他用户浏览触发 → 蠕虫/盗 cookie
```

---

## §SSO / OAuth / 认证门户模板（含 ADFS / SAML 联邦）

```
对象:   authorize / token / callback / loginToRp / saml-assertion / session / bind(三方绑定)
        [+v3.1] openid-config / jwks / redirect-uri / scope / pkce / nonce /
                client-secret / id-token / logout / saml-metadata
角色:   未授权申请者 / 自己 / 跨 realm 用户 / 管理员
必测写端点:
        token 端点（重放/复用）
        bind 三方账号绑定（越权绑他人）
        loginToRp（IdP-initiated 绕过 SP 校验）
        [+v3.1] logout(CSRF 注销他人) / scope(越权提 scope) / redirect-uri(开放重定向)
不变量:
  I2     令牌单次有效/不可重用       (CWE-640)  → authbypass-authentication-flaws + race-condition
  I-auth 认证面≠功能面  → authbypass-authentication-flaws
  I-fed   跨 realm 会话不割裂/不越权 (CWE-639)  → idor-broken-object-authorization
  I-state OAuth state/nonce 防 CSRF   (CWE-352)  → oauth-oidc-misconfiguration + csrf-cross-site-request-forgery
  [+v3.1] I-saml     SAML 签名包裹/重用/去签         (CWE-347)  → authbypass-authentication-flaws
  [+v3.1] I-scope    scope 不被越权提升/校验不严      (CWE-285)  → authbypass-authentication-flaws
  [+v3.1] I-redirect redirect_uri 开放重定向          (CWE-601)  → open-redirect
  [+v3.1] I-pkce    PKCE/nonce 缺失致授权码劫持       (CWE-639)  → authbypass-authentication-flaws
  [+v3.1] I-jwt     id_token alg:none/密钥混淆        (CWE-347)  → authbypass-authentication-flaws
  [+v3.1] I-referer token 经 Referer 泄露             (CWE-200)  → cookie-attributes
  [+v3.1] I-tenant-conf 跨账号租户混淆(aud 绑定缺失)   (CWE-639)  → idor-broken-object-authorization
  [+v3.1] I-implicit 隐式流 token 落 URL/Referer       (CWE-522)  → authbypass-authentication-flaws
流:
  授权码: authorize → token → callback（同 code/state 复用 → 违反 I2）
  IdP-initiated: 直接 loginToRp（绕过 SP 校验）
  [+v3.1] SAML: 截断言 → 去签/改 NameID 重放 → 伪登录(违反 I-saml)
  [+v3.1] OAuth: 控 redirect_uri → 授权码泄露 → PKCE 缺失换 token(违反 I-pkce)
```

---

## §CMS 驱动站模板（WordPress / 织梦 / 自研 CMS）

```
对象:   admin-panel / plugin / upload / backup / theme / api/oauth/token / user
        [+v3.1] xmlrpc / rest-api / comment / media / cron / theme-editor /
                user-enum / login / .env / wp-config
角色:   匿名 / 低权 / 管理员(默认口令)
必测写端点:
        upload（文件上传 RCE — 写格强制）
        plugin install（任意插件 RCE）
        backup 下载（源码/配置泄露）
        [+v3.1] theme-editor(写文件 RCE) / xmlrpc( Pingback  SSRF/暴力) / user-enum
不变量:
  I4       后台/管理面不可匿名达     (CWE-284)  → authbypass-authentication-flaws
  I-default 默认口令/路径不存在      (CWE-1392)  → authbypass-authentication-flaws
  I-upload  上传类型校验             (CWE-434)  → upload-insecure-files + file-access-vuln
  I-cve    已知插件 CVE 利用         (CWE-94)  → sec-fingerprint + non-web-targets-methodology
  [+v3.1] I-xxe     XML/备份导入触发 XXE           (CWE-611)  → xxe-xml-external-entity
  [+v3.1] I-user-enum 用户枚举/撞库不被限            (CWE-200)  → authbypass-authentication-flaws
  [+v3.1] I-redirect 前台/评论 open redirect         (CWE-601)  → open-redirect
  [+v3.1] I-env     .env/wp-config 可读/泄露         (CWE-538)  → non-web-targets-methodology
流:
  登录后台 → 装插件 → RCE（写边）
  [+v3.1] 登录页 → 用户枚举 → 撞库/弱口令(违反 I-user-enum)
  [+v3.1] xmlrpc → Pingback SSRF → 内网探测(违反 I4 延伸)
```

---

## §管理后台 / OA / 内部系统模板

```
对象:   dashboard / user-mgmt / role / config / batch-api / export
        [+v3.1] audit-log / integrations / webhook / api-key / import / api-token
角色:   匿名 / 低权员工 / 自己 / 管理员
必测写端点:
        user-mgmt 增删改（垂直越权）
        role 提权
        export 批量导出(PII)
        [+v3.1] import(恶意导入→XXE/反序列化) / api-key(越权读) / webhook(SSRF)
不变量:
  I-vbac  垂直越权(低权达管理功能)   (CWE-269)  → authbypass-authentication-flaws + idor-broken-object-authorization
  I1      只能操作自己/本职数据      (CWE-639)  → idor-broken-object-authorization
  I-PII   批量导出不越权             (CWE-639)  → privacy-pii-disclosure
  I-default 默认口令                 (CWE-1392)  → authbypass-authentication-flaws
  [+v3.1] I-apikey  API Key/Token 不过度暴露/可越权读 (CWE-639/522)  → idor-broken-object-authorization + privacy-pii-disclosure
  [+v3.1] I-webhook  Webhook 目标可达内网(SSRF)       (CWE-918)  → non-web-targets-methodology
  [+v3.1] I-import  导入文件触发 XXE/反序列化          (CWE-611/502)  → xxe-xml-external-entity + deserialization-insecure + upload-insecure-files
流:
  登录 → 访问管理功能（垂直越权探测）
  [+v3.1] 管理员 → 读 API Key → 低权复用(违反 I-apikey)
```

---

## §SaaS / 多租户模板

```
对象:   tenant / resource / invite / setting / billing
        [+v3.1] webhook / integration / usage / metered / search / audit / api-key
角色:   租户A / 租户B / 匿名 / 管理员
必测写端点:
        resource 跨租户访问（改租户ID前缀）
        invite 自邀请/枚举
        setting 越权改他租户配置
        [+v3.1] webhook(跨租户回调) / search(跨租户检索) / usage(越量计费)
不变量:
  I-tenant 租户隔离(BOLA)            (CWE-639)  → idor-broken-object-authorization
  I1      只能操作本租户数据  → idor-broken-object-authorization
  I-invite 邀请码不可枚举/自邀请     (CWE-639)  → business-logic-vulnerabilities
  [+v3.1] I-search   跨租户检索不过滤租户        (CWE-639)  → idor-broken-object-authorization
  [+v3.1] I-integration  跨租户 Webhook/集成越权      (CWE-639)  → idor-broken-object-authorization + non-web-targets-methodology
  [+v3.1] I-usage    跨租户资源消耗/计费越权      (CWE-770)  → business-logic-vulnerabilities
流:
  跨租户: 改 resourceId 租户前缀 → 读他租户（违反 I-tenant）
  [+v3.1] 搜索: 跨租户关键词 → 命中他租户记录(违反 I-search)
```

---

## §金融 / 支付 / 银行模板

```
对象:   account / transfer / payment / card / balance / transaction / statement
        [+v3.1] loan / invoice / settlement / forex / coupon(营销) / refund-request
角色:   匿名 / 低权 / 自己 / 他人 / 管理员
必测写端点:
        transfer（并发/重放 → 竞态）
        payment 金额篡改
        card 绑定（越权绑他人卡）
        [+v3.1] refund(并发重复退款) / loan(伪造申请) / settlement(结算篡改)
不变量:
  I3     金额/余额服务端校验         (CWE-602)  → business-logic-vulnerabilities
  I-race 交易并发一致性(竞态)        (CWE-362)  → race-condition
  I1     只能操作自己账户/卡         (CWE-639)  → idor-broken-object-authorization
  I-ssrf 服务端请求(打云元数据拿 IAM) (CWE-918)  → non-web-targets-methodology
  I-atk  账户接管(凭证填充/会话)     (CWE-287)  → authbypass-authentication-flaws
  [+v3.1] I-bizrace 重复退款并发/双花             (CWE-362)  → race-condition
  [+v3.1] I-neg     负余额/透支/负额不被接受       (CWE-602)  → business-logic-vulnerabilities
  [+v3.1] I-currency 币种/精度四舍五入套利         (CWE-682)  → business-logic-vulnerabilities
  [+v3.1] I-bizflow 支付流程不可跳过/重放          (CWE-840)  → business-logic-vulnerabilities
  [+v3.1] I-statement 对账单/流水 PII 不越权返回   (CWE-639)  → privacy-pii-disclosure
流:
  转账: 发起 → 并发两次(竞态) → 余额核验
  支付: 改金额 → 服务端校验（违反 I3）
  [+v3.1] 退款: 并发两笔退款申请 → 余额双花(违反 I-bizrace)
```

---

## §B2B 企业采购门户模板

```
对象:   employee(ITCode+OTP) / member(企业会员) / order / approval / sub-account
        [+v3.1] contract / invoice / catalog / rfq / otp / role(企业内部)
角色:   匿名 / 员工 / 企业会员 / 子账号 / 管理员
必测写端点:
        sub-account 企业子账号越权
        approval 审批绕过
        order 越权看他人企业订单
        [+v3.1] contract(合同篡改) / rfq(询价操纵) / role(企业内垂直提权)
不变量:
  I1     双身份域隔离(员工≠会员)     (CWE-639)  → idor-broken-object-authorization
  I-sub  子账号不越权父账号数据       (CWE-639)  → idor-broken-object-authorization + authbypass-authentication-flaws
  I-otp  OTP 不可绕过/重用           (CWE-640)  → authbypass-authentication-flaws + race-condition
  [+v3.1] I-vbac   企业内部角色垂直越权          (CWE-269)  → authbypass-authentication-flaws + idor-broken-object-authorization
  [+v3.1] I-approval 审批流不可绕过/跳步          (CWE-840)  → business-logic-vulnerabilities
  [+v3.1] I-contract 合同/报价参数不可篡改        (CWE-602)  → business-logic-vulnerabilities
流:
  企业下单: 员工认证 → 提交 → 审批（审批绕过序列）
  [+v3.1] 审批: 改 order 状态直达"已批"跳过上级(违反 I-approval)
```

---

## §UAT / 测试 / 遗留环境模板

```
对象:   test-api / staging-db / debug-console / dead-domain(接管) / swagger
        [+v3.1] graphql-playground / phpinfo / .env / backup-file / .git暴露 /
                adminer / test-account / vuln-endpoint
角色:   匿名 / 低权 / 自己
必测写端点:
        debug-console（未授权命令）
        swagger（接口暴露）
        [+v3.1] adminer(数据库管理) / phpinfo(信息泄露) / git(源码泄露)
不变量:
  I4     测试环境不可达生产数据       (CWE-284)  → authbypass-authentication-flaws
  I-dead 死域名可接管(指向可控)       (CWE-641)  → non-web-targets-methodology
  I-debug 调试接口不暴露敏感          (CWE-215)  → insecure-source-code-management
  [+v3.1] I-env     .env/备份/配置可读泄露          (CWE-538)  → non-web-targets-methodology
  [+v3.1] I-git      .git/.svn 暴露致源码泄露       (CWE-538)  → non-web-targets-methodology
  [+v3.1] I-default-cred 测试账号/默认口令可用       (CWE-1392)  → authbypass-authentication-flaws
  [+v3.1] I-vuln-endpoint 已知漏洞调试端点未下线     (CWE-489)  → insecure-source-code-management + sec-fingerprint
流:
  发现 test 子域 → 试默认口令/调试接口
  [+v3.1] 发现 .git → 拖源码 → 找硬编码密钥(违反 I-git)
```

---

## §M4 证伪观测点（共性 · 适用本文件所有模板）

> v3.2 起新模板在各模板内写 ⑥ 证伪观测点；以下共性观测构建矩阵/状态机时逐格对照：观测到下列现象即证伪对应不变量，须落账为问题并附证据指纹（M4 不变量证伪）。
> - 他人角色对 delete/update 写端点返回 2xx（非 401/403/404）→ 证伪 I1 / I-tenant / I-vbac / 垂直越权
> - 同重置/授权 token 第二次校验仍 2xx → 证伪 I2 / I-saml / I-pkce
> - 匿名访问受保护资源返回 2xx，或返回"参数错误"而非登录跳转 → 证伪 I4 / I-unauth
> - 异常参数触发 SQL 报错/栈/绝对路径回显 → 证伪 I-err（转注入验证）
> - 并发两笔同业务请求（退款/转账/领券）均成功且状态叠加 → 证伪 I-race / I-bizrace
> - 改资源 id / 租户前缀 / 空间 id 读到他人数据 → 证伪 I1 / I-tenant / I-search / I-space
> - 响应缺 CSP/X-Frame-Options/HSTS 或 CORS 任意域带凭据 → 证伪 I-header / I-cors
> - JWT 改 alg:none 或换弱密钥仍可验签通过 → 证伪 I-jwt
> - 流程跳步（直接改状态到终态/跳过支付）成功 → 证伪 I-bizflow / I-approval
