# 通用保底模板（未知类型 / 无法判定类型）

> 当资产类型无法判定或不在 `references/asset_templates/_index.md` 映射表中时，走本模板保底。
> 关键纪律：**不得因无专用模板而跳过资产**。本模板含匿名角色 + I1/I4，至少覆盖越权与匿名可达两类核心盲区。
> v3.1 扩充：保底不再只查业务对象，额外加「配置/传输层基线（CORS / JWT / 响应头 / TLS / XXE / 反序列化 / 上传 / CSRF）」，让未知类型也先扫一遍通用漏洞位置。

```
对象:  [按业务推断，不得因未知而跳过资产]
        [+v3.1] 配置/传输层基线对象: response-header / cors / cookie / tls / jwt / upload-point / xml-input
角色:  匿名 / 自己 / 他人 / 管理员
不变量:
  I1 只能操作自己数据            (CWE-639)  → idor-broken-object-authorization
  I4 匿名不可达受保护资源        (CWE-284)  → authbypass-authentication-flaws + idor-broken-object-authorization
  [+v3.1] I-cors    CORS 不允任意域(凭证泄露)        (CWE-942)  → security-headers
  [+v3.1] I-jwt     JWT 不 alg:none/混淆              (CWE-347)  → authbypass-authentication-flaws
  [+v3.1] I-header  响应头: CSP/X-Frame/HSTS 到位     (CWE-1021/319)  → security-headers
  [+v3.1] I-tls     TLS 不弱协议/弱套件               (CWE-326)  → tls-configuration
  [+v3.1] I-upload  存在上传点则校验类型/路径         (CWE-434)  → upload-insecure-files + file-access-vuln
  [+v3.1] I-xxe     存在 XML 输入则防 XXE            (CWE-611)  → xxe-xml-external-entity
  [+v3.1] I-deser   存在序列化输入则防反序列化         (CWE-502)  → deserialization-insecure
  [+v3.1] I-csrf    有状态写操作带 CSRF 令牌          (CWE-352)  → csrf-cross-site-request-forgery
流:    无预置
```

> 若实测中发现该资产明显属于某专用类型（如暴露 Harbor 登录页 → 镜像仓库型），应在 `_index.md` 记录判定依据并改用对应子文件，同时回灌通用模板未覆盖的不变量。

---

## §M4 证伪观测点（共性 · 适用保底模板）

> v3.2：未知类型也按 M4 证伪，逐格对照（观测即证伪，附证据指纹）：
> - 匿名访问受保护资源返回 2xx 或"参数错误"而非登录跳转 → 证伪 I4 / I-unauth
> - 他人角色对写端点返回 2xx → 证伪 I1
> - 改 id / 租户前缀读到他人数据 → 证伪 I1 / I-tenant
> - 响应缺 CSP/X-Frame-Options/HSTS 或 CORS 任意域带凭据 → 证伪 I-header / I-cors
> - JWT 改 alg:none 仍可验签 → 证伪 I-jwt
> - 异常参数触发报错/栈回显 → 证伪 I-err / I-xxe / I-deser
> - 存在上传点却无类型/路径校验 → 证伪 I-upload
> 判定为专用类型后改读对应子文件，其 ⑥ 证伪观测点更具体。
