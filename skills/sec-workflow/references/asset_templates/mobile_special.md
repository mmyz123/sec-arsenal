# 移动 / 专项资产类型模板（移动端 / 小程序 / IoT / 二进制 / 工控 / Web3 / 内网 / AI）

> 本文件收录移动与专项侧 8 类模板。按 `references/asset_templates/_index.md` 的「类型 → 文件映射」读取对应类型。
> 多数类的「怎么测」路由到 `android-*` 或 `non-web-targets-methodology` / `ai-llm-security`，本模板只定对象/角色/不变量/流壳，避免重复造轮子。
> v3.1 扩充：每类补齐「安卓 backup/debuggable/cleartext/SSL 绕过 / URL scheme 劫持 / iOS ATS / 固件硬编码凭据 / 合约重入之外的新面（预言机/无限授权/闪电贷）/ 内网 NTLM 中继与 AD CS / AI RAG 投毒与向量库泄露」等原模板未列的漏洞出现位置。不变量路由统一见 `_index.md` 路由总表。

---

## §移动端 / 安卓 / iOS App 模板（路由 android-*）

```
对象:   Activity / Service / Receiver / Provider / WebView / SharedPreferences / 文件 / 通讯录
        [+v3.1] deep-link / url-scheme / broadcast / content-provider / backup /
                network / ssl-pin / intent-filter / webview-asset / iOS-ATS
角色:   匿名 / 低权 app / 自己 / 其他 app
必测写端点(导出组件):
        exported Activity/Receiver 调起
        Provider 越权读(他人数据)
        WebView addJavascriptInterface 滥用
        [+v3.1] deep-link(参数注入) / url-scheme(劫持) / backup(提取数据)
不变量:
  I-exp   导出组件不过度暴露          (CWE-926)  → android-component-exposure
  I-store 本地存储不明文密钥          (CWE-312)  → android-insecure-storage
  I-web   WebView JS 桥不过度         (CWE-79)  → android-webview-jsbridge
  I-int   Intent 参数不注入          (CWE-91)  → android-intent-deeplink
  I-perm  权限不越权                 (CWE-285)  → android-permission-privacy
  I1     只能读自己数据  → idor-broken-object-authorization
  [+v3.1] I-backup  allowBackup/debuggable 不暴露数据 (CWE-312/215)  → android-insecure-storage
  [+v3.1] I-cleartext 流量不明文(cleartextTraffic)      (CWE-319)  → android-cleartext-transmission
  [+v3.1] I-pinning  SSL 证书锁定不被绕过               (CWE-295)  → android-webview-jsbridge
  [+v3.1] I-url-hijack URL scheme 不被恶意 App 劫持     (CWE-926)  → android-intent-deeplink
  [+v3.1] I-ios-ats iOS ATS 例外不降级传输             (CWE-319)  → android-cleartext-transmission (iOS ATS 类比)
流:
  deeplink → 调起导出 Activity → 越权操作
  [+v3.1] 恶意 App 抢注 URL scheme → 劫持跳转(违反 I-url-hijack)
> 路由: 具体「怎么测」见 android-* 系列 playbook；本模板只定对象/角色/不变量/流壳。
```

---

## §微信 / 支付宝小程序模板

```
对象:   page / api(后端) / storage / openid / wx-config
        [+v3.1] cloud-func / session / template-msg / access-token
角色:   匿名 / 低权 / 自己 / 他人
必测写端点:
        后端 API 越权(改 openid/uid)
        storage 敏感信息明文
        [+v3.1] cloud-func(云函数越权) / access-token(泄露复用)
不变量:
  I1     只能操作自己 openid 数据     (CWE-639)  → idor-broken-object-authorization
  I-store 本地不存密钥/ token         (CWE-312)  → android-insecure-storage(参考)
  I-config appid/secret 不前端泄露    (CWE-798)  → privacy-pii-disclosure
  [+v3.1] I-cloud   云函数不过度授权/可越权调         (CWE-639)  → idor-broken-object-authorization + non-web-targets-methodology
  [+v3.1] I-session  session_key 不落前端/被解密       (CWE-522)  → authbypass-authentication-flaws
  [+v3.1] I-template 模板消息/订阅滥用(轰炸)          (CWE-799)  → business-risk-control-bypass
流:
  抓包 → 改 openid → 越权读他人
  [+v3.1] 云函数: 改传入 userId → 跨用户读(违反 I-cloud)
```

---

## §IoT / 固件 / 智能设备模板（路由 non-web-targets-methodology）

```
对象:   device / data-generator / upload-chain / oauth-state / firmware / api
        [+v3.1] mqtt / telnet / web-admin / cloud-api / hardcode-cred
角色:   匿名 / 低权设备 / 自己 / 管理员
必测写端点:
        device 数据越权(读他人设备)
        upload-chain 未授权上传
        oauth-state 缺失(CSRF)
        [+v3.1] telnet/ssh(默认口令) / mqtt(匿名 pub/sub) / cloud-api(密钥泄露)
不变量:
  I1     只能操作自己设备数据         (CWE-639)  → idor-broken-object-authorization
  I-ota  固件不未授权刷写             (CWE-494)  → non-web-targets-methodology(§IoT)
  I-auth-dev 设备认证不可绕过             (CWE-287)  → non-web-targets-methodology(§IoT)
  [+v3.1] I-telnet  telnet/ssh 不默认口令/不暴露     (CWE-798)  → non-web-targets-methodology(§IoT)
  [+v3.1] I-mqtt    MQTT 不匿名 pub/sub 越权         (CWE-284)  → non-web-targets-methodology(§IoT)
  [+v3.1] I-hardcode 固件不硬编码云密钥/ROOT 口令     (CWE-798)  → non-web-targets-methodology(§IoT)
流:
  设备绑定 → 数据上报(越权读他人设备)
  [+v3.1] 固件提取 → 找硬编码云 API Key → 控全网设备(违反 I-hardcode)
> 路由: 固件/二进制分析见 non-web-targets-methodology §IoT/FSTM。
```

---

## §二进制 / 桌面客户端模板（路由 non-web-targets-methodology）

```
对象:   binary / config / local-db / update / rpc
        [+v3.1] registry / pipe / dll / memory
角色:   本地用户 / 低权 / 自己
必测:
        反编译/字符串(硬编码密钥)
        本地 DB 明文
        更新劫持
        [+v3.1] DLL 劫持 / 注册表凭据 / 命名管道提权
不变量:
  I-store 本地不存明文密钥            (CWE-312)  → non-web-targets-methodology(§二进制)
  I-upd  更新不未签名                 (CWE-494)  → non-web-targets-methodology(§二进制)
  [+v3.1] I-dll    DLL 搜索顺序不被劫持              (CWE-427)  → non-web-targets-methodology(§二进制)
  [+v3.1] I-registry 注册表不存明文凭据             (CWE-312)  → non-web-targets-methodology(§二进制)
  [+v3.1] I-pipe   命名管道 ACL 不过宽              (CWE-269)  → non-web-targets-methodology(§二进制)
流:
  逆向 → 提权/密钥提取
  [+v3.1] 放恶意 DLL 于可写目录 → 程序加载 → 代码执行(违反 I-dll)
```

---

## §ICS / 工控模板（路由 non-web-targets-methodology）

```
对象:   plc / scada / protocol / hmi
        [+v3.1] opc / modbus / dnp3 / historian / rtu
角色:   匿名 / 低权 / 自己 / 管理员
必测:
        协议未授权访问(Modbus/Profinet)
        写到控制变量(可用性优先, L3 慎)
        [+v3.1] OPC-UA 鉴权 / historian 数据泄露
不变量:
  I4     工控面不可匿名达             (CWE-284)  → authbypass-authentication-flaws + idor-broken-object-authorization
  I-proto 协议不未授权写             (CWE-287)  → non-web-targets-methodology(§ICS)
  [+v3.1] I-opc    OPC-UA 不匿名/弱口令              (CWE-287)  → non-web-targets-methodology(§ICS)
  [+v3.1] I-historian historian 历史数据不越权读      (CWE-639)  → non-web-targets-methodology(§ICS) + privacy-pii-disclosure
流:
  探测协议 → 未授权读/写(谨慎, 不影响可用性)
  [+v3.1] 接 historian → 拖生产/工艺数据(违反 I-historian)
```

---

## §Web3 / 智能合约模板（路由 non-web-targets-methodology）

```
对象:   contract / function / bridge / wallet
        [+v3.1] oracle / approve / nft / defi / frontend
角色:   匿名 / 低权 / 自己
必测:
        reentrancy(重入)
        signature replay(签名重用)
        bridge 共识绕过
        [+v3.1] oracle 操纵 / 无限 approve / 闪电贷价格操纵 / 前端投毒
不变量:
  I-re   重入保护                     (CWE-841)  → non-web-targets-methodology(§智能合约)
  I-sig  签名不可重用                 (CWE-640)  → non-web-targets-methodology(§智能合约)
  [+v3.1] I-oracle  预言机价格不被操纵/单点       (CWE-829)  → non-web-targets-methodology(§智能合约)
  [+v3.1] I-approve 代币无限授权不被诱导           (CWE-639)  → non-web-targets-methodology(§智能合约)
  [+v3.1] I-defi    闪电贷/价格操纵/手续费套利      (CWE-841)  → non-web-targets-methodology(§智能合约)
  [+v3.1] I-frontend 前端合约地址不被替换钓鱼       (CWE-345)  → non-web-targets-methodology(§智能合约)
流:
  调合约函数 → 重入/签名复用
  [+v3.1] 闪电贷 → 操纵预言机 → 低价清算(违反 I-oracle)
```

---

## §内网 / AD 模板（路由 non-web-targets-methodology）

```
对象:   dc / ldap / smb / ad-user / gpo / kerberos
        [+v3.1] ntlm / dns / spn / cert / adcs
角色:   匿名 / 低权域用户 / 自己 / 域管
必测:
        匿名 LDAP/SMB 枚举
        Kerberos 攻击(AS-REP/委派)
        横向移动
        [+v3.1] NTLM 中继 / AD CS 提权 / DNS 欺骗
不变量:
  I1     只能操作本权限资源           (CWE-639)  → idor-broken-object-authorization
  I-lateral 横向移动受限              (CWE-269)  → non-web-targets-methodology(§内网)
  [+v3.1] I-ntlm    NTLM 不被中继/重放              (CWE-294)  → non-web-targets-methodology(§内网)
  [+v3.1] I-cert    AD CS 证书模板不被提权利用       (CWE-269)  → non-web-targets-methodology(§内网)
  [+v3.1] I-dns     DNS 不被投毒/欺骗重定向          (CWE-345)  → non-web-targets-methodology(§内网)
  [+v3.1] I-ldap    LDAP 签名/信道不被中继           (CWE-287)  → non-web-targets-methodology(§内网)
流:
  进入内网 → 枚举 → 提权 → 横向
  [+v3.1] 截 NTLM 协商 → 中继到 LDAP/SMB → 提权(违反 I-ntlm/I-ldap)
```

---

## §AI / LLM 应用模板（路由 ai-llm-security）

```
对象:   chat / prompt / tool / rag / mcp / agent
        [+v3.1] vector-db / function-call / guardrail / memory
角色:   匿名 / 低权 / 自己 / 管理员
必测写端点:
        prompt 注入(直/间接)
        tool 滥用(调越权工具)
        mcp 供应链投毒
        [+v3.1] RAG 投毒 / 向量库越权读 / function-call 注入
不变量:
  I-prompt 提示不泄露系统提示         (CWE-200)  → ai-llm-security
  I-tool  工具调用不越权             (CWE-285)  → ai-llm-security
  I-exfil 不越权数据外泄             (CWE-639)  → ai-llm-security
  [+v3.1] I-rag     RAG 语料不被投毒致错误/越权答  (CWE-1427)  → ai-llm-security
  [+v3.1] I-vector  向量库不越权检索他人文档        (CWE-639)  → ai-llm-security + privacy-pii-disclosure
  [+v3.1] I-function function-call 参数不被注入越权  (CWE-91)  → ai-llm-security
  [+v3.1] I-agent   agent 自主循环不被诱导滥用工具   (CWE-285)  → ai-llm-security
流:
  对话 → 注入 → 调工具/外泄(违反 I-tool/I-exfil)
  [+v3.1] 投毒知识库 → 问敏感文档 → 越权召回(违反 I-rag/I-vector)
```

---

## §M4 证伪观测点（共性 · 适用本文件所有模板）

> v3.2 起新模板在各模板内写 ⑥ 证伪观测点；移动/专项类多为"组件/协议/合约"观测，构建矩阵/状态机时对照：
> - 调起导出组件/deeplink 越权读他人数据或执行高权限操作 → 证伪 I-exp / I-int / I-url-hijack
> - 本地存储/注册表/配置含明文密钥或 token → 证伪 I-store / I-registry
> - 流量明文或 SSL 锁定被绕过仍可抓包 → 证伪 I-cleartext / I-pinning
> - 固件/二进制提取出硬编码云密钥或默认口令 → 证伪 I-hardcode / I-telnet
> - 合约重入/签名复用/闪电贷操纵预言机成功 → 证伪 I-re / I-sig / I-defi / I-oracle
> - NTLM 中继/LDAP 中继/AD CS 提权成功 → 证伪 I-ntlm / I-ldap / I-cert
> - AI：注入致系统提示泄露/调越权工具/RAG 越权召回 → 证伪 I-prompt / I-tool / I-vector
> 详见 `infra_services.md` 各模板 ⑥ 证伪观测点。
