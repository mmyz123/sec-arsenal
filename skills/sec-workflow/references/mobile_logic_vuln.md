# 移动端 / 安卓假设路线图 + 组件验证明细（按需读取）

> **与网页侧对称的第二条通道**。网页侧用 `logic_vuln.md`（§0 业务形态路线图 + 31 类明细）；安卓侧用本文件（§0 攻击面形态路线图 + M 类明细）。
>
> **两条假设通道，缺一不可**（B 阶段枚举完、**进 C 动态验证之前**必做，产出写 `tmp/移动端漏洞预判.md`）：
> - **通道 A · 特征匹配**（本文件下方 M 类表）：`secdroid` 静态枚举命中某类攻击面 → 记一条预判。快，但受限于"工具扫到了什么"。
> - **通道 B · 业务语义推理**（下方 §0 路线图）：先看 App 的**业务形态与数据流**（这 App 干什么、有哪些角色、能改什么钱和数据、能碰什么私有数据）→ **反推这里可能有什么问题**。产出"工具扫不到、但业务上成立"的假设——**安卓侧逻辑漏洞的主体**（工具只能静态匹配，运行时权限组合、状态机、跨组件数据流它看不见）。
> - **硬要求**：每个 App 预判中**至少 1 条须来自通道 B**（多组件/高敏感 App ≥3 条）。判定标准：只写"这个 Provider 没权限保护所以测 SQLi"**不算**通道 B；写"这 App 有导出组件可拉用户私有笔记，且未做二次鉴权 → 猜任意 App 可读他人数据（IDOR），再猜能不能改"**算**。
>
> 预判格式：`M-XX | 类型 | 组件/入口 | 理由 | 来源(A/B) | 状态(待验证)`。状态枚举：待验证 / 验证中 / 已证实 / 已排除 / 需真机 / 需账号 / 无效(底座未覆盖) / 已暂弃。
> **未完成动态验证的一律标 `需真机`**，禁止把静态命中写成已证实（§0 铁律 #3）。

## §0 攻击面形态 → 假设路线图（通道 B 入口，先看这里）

> 用法：`secdroid` 静态枚举完，先问「这 App 是干什么的、能碰什么数据、有哪些角色、数据怎么流动」，然后对照下表**主动猜**。左边是形态，右边是优先猜的假设方向与典型绕过点。**不是清单，是联想起点**——表外猜到同样有效。

> **⚠ 三类必测模式（防系统性漏测 · 填表前先刻进脑子）**
> 历史复盘证明，下面三类是「预判列了、却没真测出漏洞」的重灾区——不是表没覆盖，是**只列了读/查询、只按 App 外推、只单接口看响应**：
> 1. **写操作必测归属校验**：每个形态都单独测其 `insert`/`update`/`delete`（Provider 暴露的写、deeplink 触发写、广播触发写、WebView 调原生写）的归属鉴权，**不只测 query/read**。越权改删类漏洞几乎都长在写操作（改他人资料、删他人数据、越权下单）。红线禁的是破坏性动作，不是测写接口——写操作照做非破坏性鉴权探测。
> 2. **组件级结论，不按 App 外推**：测了某组件（如 Provider `query`）有校验 ≠ 同组件/同 App 的其他入口（`insert`/`update`/`delete`、另一个导出 Activity、另一个 exported 组件）有校验——**多组件各自实现鉴权不一致（一个漏=整体绕过）**。逐入口标 `tested`/`not_tested`，禁止「这个 App 安全」式外推。
> 3. **序列 / 状态型必须连起来测**：凡出现「A 无鉴权且 A 改了 B 的鉴权字段」「同一 token/验证码用两次」「先删后读篡改归属」「状态可回退/并发改（已发货改地址、已取消改回待支付）」——必须把相关入口**串成一条链测**，单接口看响应测不出。命中用预判 `链:` 列串起来。

| 攻击面 / 业务形态 | 优先猜的假设方向与典型绕过点 |
|---|---|
| 登录 / 注册 | 登录态可本地伪造（SharedPreferences 明文存 token/token 可改）→ 任意账号登录；验证码可重放/旧码复用；注册可自定义 role/uid；注销后 token 仍可用 |
| 会话 / Token | token 存明文或存于可被 root/其他 App 读的位置；JWT 无 exp / 可无限续期 / 签名不校验；本地登出只清 UI 未清存储 |
| 账号资料 / 换绑 | 换绑手机/邮箱无旧凭证二次确认；换绑后可绕过原账号风控；资料接口可改 `is_admin`/`balance`/`tenant` |
| 钱包 / 支付 / 充值 | 充值回调可伪造（`pay_status=success`）；**不重复发起真实支付**；余额/金币客户端可传；兑换码可重放重复兑换；订单金额与实付不符仍发货 |
| 会员 / 权益 / 订阅 | 会员状态存本地可改（改 SharedPreferences 即"会员"）；到期时间可改；试用后不降级；权益校验只在客户端；多设备共用权益 |
| 优惠券 / 积分 / 任务 | 领券/兑换接口可重放重复领取；面额客户端可传；任务完成条件可伪造（直接调领奖接口）；积分负数/溢出 |
| 订单 / 物流 | 订单 id 可遍历看他人订单；状态客户端可传（直提交已发货）；取消/确认接口越权操作他人单；地址信息可遍历；状态回退/跳步（已退款重开、已取消改回待支付）；订单状态并发改穿越 |
| 内容社区 / 帖子 / 评论 | 发帖/评论 uid 可伪造（冒充他人）；审核状态客户端可传；点赞/关注越权改他人；富文本 WebView 渲染引 XSS |
| 文件下载 / 预览 | 下载走 `file://` 或自定义协议 → 路径穿越读私有文件；分享链接 token 可枚举/长期有效；预览 WebView 加载外部可控 URL |
| 文件上传 / 拍照上传 | 上传后返回可预测路径 → 覆盖/穿越；类型与扩展名校验不一致（前端改后缀）；上传内容被当可执行（apk/dex 落地） |
| 搜索 / 筛选 | 搜索参数注入改写查询（`order by` 拼接）；客户端直调未鉴权搜索接口；分页越界泄露总量 |
| 通知 / 推送 | 推送 token 可伪造接收他人通知；通知内容可注入；点击通知直接进未鉴权页（deeplink 直达敏感 Activity） |
|  Deeplink / URL Scheme | 自定义 scheme 无域名白名单 → 任意外部 App 可拉起；参数直接驱动 WebView 加载任意 URL；deeplink 直达敏感组件绕过登录；scheme 可被其他 App 抢注（无 `android:exported` 保护） |
| WebView + JSBridge | `addJavascriptInterface` 暴露高权限方法 → 网页侧可调原生方法；`setAllowFileAccess(true)` + file:// → 读私有文件；`setAllowUniversalAccessFromFileURLs(true)` → 跨域读任意域；`loadUrl` 参数可控 → 任意页面加载；缺 `onReceivedSslError` 处理 → 中间人 |
| ContentProvider | 无 `android:permission` / `exported=true` → 任意 App 可读；`query` 直接拼 SQL → SQLi（参数化与否要查 `selection` 处理）；`openFile` 未校验路径 → 路径穿越；`insert/update/delete` 暴露 → 任意改删数据 |
| 导出组件 | 导出无权限组件可被任意 App 拉起 → 读取返回的私有数据（DB/文件/账号信息）；可传 Intent extra 直接进敏感页；导出 Service 可被启动做后台动作 |
| 广播接收器 | 动态注册广播未设权限 → 任意 App 发广播触发；广播接收器直接当数据源用未校验 → 注入；`BOOT_COMPLETED` 启动敏感操作 |
| 本地存储 | SharedPreferences / SQLite / 内部文件 / 外部存储 存明文敏感数据（token/密码/身份证/银行卡）；外部存储无权限（其他 App 可读）；数据库未加密且 `openDatabase` 无密码 |
| 加密误用 | 固定 IV / ECB；硬编码密钥；自研算法；口令直用 MD5/SHA1 无盐；TLS 证书校验被禁用（信任所有 / 自定义 TrustManager / 信任用户 CA） |
| 明文传输 | `usesCleartextTraffic=true` 或 http:// 端点；请求含 token/密码走 http；websocket 明文；证书 pinning 可被绕过或缺失 |
| 权限 / 隐私 | 申请危险权限但功能用不到（过度索权）；`READ_EXTERNAL_STORAGE` 缺 `WRITE` 限制；后台定位持续采集；设备标识符（IMEI/ANDROID_ID）可被第三方关联；隐私政策与实际采集不符 |
| 第三方 SDK | 集成带漏洞的历史版本 SDK（查 OSV/CVE）；SDK 采集设备信息外传且无同意；SDK 自身导出组件/明文传输；广告/统计 SDK 可被本 App 域内劫持（deeplink 抢注） |
| 组件间数据流 | 关键数据经 Intent extra 明文传递（可被导出组件读取）；Provider 写入的数据未做权限隔离；多个组件各自实现鉴权不一致（一个漏=整体绕过） |
| 备份 / 迁移 | `allowBackup=true` → adb backup 可拉私有数据；`debuggable=true` 且 release 遗留 → 可附加调试；`android:debuggable` 在生产包为 true |
| 升级 / 热更新 | 热更新包未签名校验或走 http；热更新可加载任意 dex → 本地代码执行；更新通道可劫持（域名无校验） |
| 逆向 / 反调试 | 关键逻辑在 native（so）→ 需 RE 定位校验点；root 检测可绕过（改名/hook）；Frida 可 hook 绕过本地校验；关键字符串明文在 so 中 |

**没命中上表时的通用四问**（每个 App 都问一遍）：
1. **钱**：余额/额度/会员/权益/订单，哪里能改、能重复领、能跳步？
2. **身份**：账号/uid/role/token/tenant/deviceId，哪里能伪造、能让别人替我操作？
3. **数据**：私有数据（DB/文件/相册/通讯录/剪贴板）通过哪个组件暴露出来？能不能读别人那份？
4. **执行**：WebView / deeplink / Provider / 广播 / 热更新，哪个是"外部输入直通高权限操作"的口子？

## M 类验证明细（通道 A：静态枚举命中即查，按需读取）

| 编号 | 触发特征（枚举命中即记预判） | 对应 playbook（`Skill` 加载） | 验证动作（secdroid 动态层） | 止损 |
|---|---|---|---|---|
| M-01 导出组件 | `exported=true` 且 `permission=null` | `android-component-exposure` | `fuzz_intent(component=...)` 传 extra 拉起；观察是否返回私有数据 | 每组件≤3次 |
| M-02 Provider 暴露 | Provider `exported=true` 无读权限 | `android-component-exposure` | `content query` 拉私有表；验证 `selection` 是否参数化 | 读元数据≤5次 |
| M-03 Provider SQLi | Provider 开放 `query` 且 `selection` 拼接 | `android-component-exposure` | 传 `1=1` / `1=2` 对比返回行数 | 不删改，≤5次 |
| M-04 Provider 路径穿越 | Provider 开放 `openFile` | `file-access-vuln` | 传 `../../databases/xxx.db` 读取私有库 | 只读，≤5次 |
| M-05 WebView JSBridge | `addJavascriptInterface` | `android-webview-jsbridge` | 网页侧 `frida_exec_script` 调桥接方法；看能否触达高权限动作 | 每桥≤3次 |
| M-06 WebView file:// 访问 | `setAllowFileAccess(true)` | `android-webview-jsbridge` | `loadUrl("file:///data/data/pkg/...")` 读私有文件 | 只读，≤3次 |
| M-07 WebView 域校验缺失 | `loadUrl` 参数来自 Intent extra | `android-webview-jsbridge` | 传外部 URL 观察是否加载并执行桥 | ≤3次 |
| M-08 SSL 校验绕过 | 自定义 TrustManager / 信任所有 | `tls-configuration` | 抓包改包走代理；观察是否照常通信 | 仅本地靶机 |
| M-09 Deeplink 拉起 | scheme + `action=VIEW` | `android-intent-deeplink` | `fuzz_deeplink(scheme://...)` 传参；看能否进敏感页或触发 WebView 加载 | ≤5次 |
| M-10 Deeplink 未鉴权 | deeplink 直达需登录组件 | `android-intent-deeplink` | 未登录态直接拉起；观察是否泄露数据 | ≤3次 |
| M-11 广播暴露 | 动态注册无权限 | `android-component-exposure` | 发广播触发接收器；观察是否产生副作用 | ≤3次 |
| M-12 明文存储 | SharedPreferences/DB/文件存敏感值 | `android-insecure-storage` | `run-as` 拉取样本（需 debuggable 或 root）；确认是否可读明文 | 只读，≤3文件 |
| M-13 外部存储泄露 | 写 `getExternalStorage` | `android-insecure-storage` | 检查是否落明文到公共目录 | 只读 |
| M-14 加密误用 | ECB/固定 IV/硬编码密钥/自研 | `android-crypto-misuse` | `detect_crypto_misuse` 静态定位 + 复核代码；本地构造验证 | 本地 |
| M-15 明文传输 | `usesCleartextTraffic` / http 端点 / ws:// | `android-cleartext-transmission` | `proxy_rewrite_start` 抓包；看是否明文携带 token | 仅授权靶机 |
| M-16 过度索权 | 危险权限与功能不匹配 | `android-permission-privacy` | 对照权限用途逐项判必要性 | 静态 |
| M-17 隐私采集 | IMEI/ANDROID_ID/定位/通讯录采集 | `android-permission-privacy` | 静态定位采集点 + 是否有同意机制 | 静态 |
| M-18 库 CVE | 依赖命中 OSV/CVE | `non-web-targets-methodology`(供应链) | 查 CVE 影响版本与调用可达性 | 静态 |
| M-19 allowBackup | `android:allowBackup=true` | `android-insecure-storage` | `adb backup` 验证（需授权） | 仅授权靶机 |
| M-20 debuggable 遗留 | 生产包 `debuggable=true` | `android-insecure-storage` | `run-as` 读私有文件验证 | 仅授权靶机 |
| M-21 组件间明文传递 | 敏感数据经 Intent extra | `android-component-exposure` | 从导出组件读 extra 内容 | ≤3次 |
| M-22 鉴权不一致 | 多组件各自实现鉴权 | `business-logic-vulnerabilities` | 逐入口验证鉴权；找漏的那个 | ≤5次 |

**验证顺序（强制）**：① 先静态（`audit_apk` / `detect_*` 复核，零副作用） → ② 动态 `ui_crawl` / `fuzz_intent` / `fuzz_deeplink` / `replay_request` → ③ `frida_exec_script` 绕过本地校验 → ④ 抓包改包（`proxy_rewrite_start`）。**装包/代理/Frida 属动态动作，须用户二次确认**（`sec-workflow` §2.1）。

**止损总则**：安卓侧动作会真在设备上留痕，**一律无破坏**：不删数据、不改他人数据、不真实支付、不发真实短信。导出组件最多读自己包内数据，涉及他人数据的只验证"能否访问到"。`run-as` / `adb backup` 仅授权靶机。

## 与静态枚举的衔接（`sec-recon` §7 / `secdroid` 输出 → 本文件）

`secdroid` 静态枚举给出的每一项攻击面（组件/deeplink/provider/WebView/库/端点）**都要过一遍 §0 路线图**：这个 App 的业务形态是什么 → 优先猜哪几类 → 记入 `tmp/移动端漏洞预判.md`。**枚举结果只作候选**（通道 A 的原料），业务语义联想（通道 B）才是安卓侧逻辑漏洞的主体。

**未覆盖情形显式标注**：无真机 / 无 Frida / 无抓包环境时，相关条目标 `需真机` 或 `无效(底座未覆盖)`，**禁止写成"无漏洞"**（`sec-workflow` §3.4 reason 枚举 + §4 未测≠安全）。
