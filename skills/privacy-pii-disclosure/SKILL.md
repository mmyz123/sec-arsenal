---
name: privacy-pii-disclosure
description: >-
  个人信息（PII）泄露与数据合规测试 playbook。适用于目标处理用户手机号/身份证/银行卡/住址/健康/生物特征等个人信息时。覆盖字段级越权返回、接口批量导出、日志与 URL 泄露、前端源码硬编码、第三方出境、缓存与备份残留、同意与删除机制缺失。核心思路是"数据一旦离开后端就可能被复制"——因此判定标准是"不该拿到的人拿到了"，而不是"接口返回了字段"。
status: active
version: "v1.0.0"
---

# 个人信息（PII）泄露与数据合规测试 — 专家攻击 Playbook

> **网页流执行适配（落实 sec-workflow §0.1 铁律 #2 · 强制）**：完整约束见 `sec-workflow/references/playbook_contract.md` §网页流适配（secbrowser 唯一底座、RPC 单一真相源 `secbrowser-agent/references/api.md`、禁止手拼重放）。


> **本类 secbrowser 验证思路**：① **先做数据资产盘点，不要盲测**：抓包后 `packet.search {"keyword":"mobile|idcard|phone|email|bank|idNo","scope":"response"}` 把站点实际返回的 PII 字段列出来，`browser.getDom` 看页面展示了哪些，再对照"哪些字段本不该给当前角色"。**没见过的字段无法测泄露**。② **核心判定是"角色-字段矩阵"**：手机号/身份证/住址这类字段，设计上常有"本人可见、管理员可见、客服脱敏可见"三档。用 `idr.matrix {"url":…,"sessions":["A","B","C"]}` 一次跑出不同角色拿到的字段差异——**多出来的字段就是越权返回**。③ **四种泄露路径并行查**：接口层（越权返回他人 PII）、导出层（批量导出含超权限字段、日志/URL 携带 PII、第三方出境即 PII 出境）、存储层（前端源码/JS 硬编码、缓存、备份文件、注释残留）、合规层（未取得同意即采集/共享、同意可撤回、删除机制失效、`隐私政策` 与实际不符）。④ **"URL 携带 PII"是高频真实漏洞**：`/api/orders?mobile=13800138000`、`/api/invoice?email=a@b.com`、`/share/verify?token=<含手机号>`——这类 PII 会进服务器日志、Nginx access log、浏览器历史、Referer 泄漏给第三方。用 `browser.packetList` + `browser.packetDetail` 逐条看 URL 与 Referer 头。⑤ **前端源码残留**：`packet.search {"scope":"response"}` 搜 11 位手机号/18 位身份证正则命中处；`source.search {"keyword":"idcard"}` 在已捕获响应里搜；关键页面开 `browser.openDevTools {"panel":"sources"}` 看 JS 里有没有硬编码的 PII 或真实 token。⑥ **判成功信号**：**当前角色拿到了设计外应脱敏/不应返回的 PII 字段**（如普通用户看到完整 18 位身份证、非本人看到他人手机号）。仅"接口返回了手机号"若本就该本人返回，不算。⑦ **导出与批量**：优先用**字段级**判定（导出文件里多了不该有的列），不批量拉取他人数据做对比（§0.2 红线 2）。⑧ **失败换维度**：换**维度**——不换字段数值。换：换角色（普通↔会员↔代理↔管理员）→ 换接口（详情↔列表↔导出↔搜索↔统计）→ 换状态（已实名↔未实名、脱敏态↔实名字段、正常↔异常态）→ 换租户（多商户站点换 `tenant_id`）→ 换响应格式（加 `Accept`/`.csv`/`.xlsx` 后缀）。⑨ **红线**：只证明"存在泄露"并记**一个样例**；**不得批量下载、不得用他人真实敏感数据做载体**、不扩散到第三方平台；发现大规模泄露立即停止并上报。

# SKILL: Privacy / PII Disclosure — 个人信息泄露与数据合规

> **AI LOAD INSTRUCTION**: 目标处理个人信息（手机号/身份证/银行卡/住址/健康/生物特征）时加载本 playbook。覆盖字段级越权返回、批量导出越权、日志与 URL 泄露、前端源码硬编码、缓存/备份残留、第三方出境、同意与删除机制缺失。**Base models 常犯的错**：把"接口返回了手机号"直接当漏洞（若本人可见则不算）；把"接口能返回 PII"与"越权能拿到他人 PII"混同——**后者才是漏洞**。

## 1. 判定原则（先立规矩，避免误报）

| 判定 | 结论 |
|---|---|
| 本人访问自己的完整 PII | ✅ 正常，非漏洞 |
| **普通用户访问他人完整 PII** | ❌ **漏洞**（水平越权 + PII 泄露） |
| 普通用户看到他人**脱敏** PII（`138****8000`） | ✅ 正常 |
| 普通用户看到他人**完整** PII 但业务确需（如客服核身） | ⚠️ 需评估是否**记录了访问日志 + 有审批**，无则仍为缺陷 |
| 管理员可见全部 PII | ✅ 通常正常（除非管理员权限本身应分离） |
| 接口返回了 PII 但前端未展示 | ⚠️ **仍算泄露**（攻击者直接调接口即可，不依赖 UI） |
| 前端 JS 里硬编码 PII | ❌ 漏洞（任何人可看源码拿到） |
| PII 出现在 URL 查询串 | ⚠️ 进日志/历史/Referer，按"设计不当 + 需脱敏"记 |
| 脱敏规则不一致（列表脱敏、详情不脱敏） | ❌ 缺陷（绕过路径） |

> **红线**：本 playbook 只验证"泄露存在"，**任何情况下不得批量拉取、导出、扩散他人 PII**；所有样例**只留一条**，且在报告中**脱敏**（如 `138****8000`、`110***********1234`）。

## 2. PII 数据资产盘点（第一步，不做这步后面全是盲测）

**用 `packet.search` 建立字段清单**（对每个高价值页面都做一遍）：

```
packet.search {"keyword":"mobile","scope":"response","limit":100}
packet.search {"keyword":"phone","scope":"response"}
packet.search {"keyword":"idcard","scope":"response"}   # 身份证/idcard/idNo/id_number
packet.search {"keyword":"bank","scope":"response"}     # bankCard/cardNo
packet.search {"keyword":"email","scope":"response"}
packet.search {"keyword":"address","scope":"response"}
packet.search {"keyword":"realName","scope":"response"}  # 真实姓名/实名
packet.search {"keyword":"health","scope":"response"}    # 健康/病历/体检
packet.search {"keyword":"face","scope":"response"}      # 人脸/生物特征
```

对每个字段记录：**哪个接口返回 → 哪个角色可见 → 是否脱敏 → 是否本人可见**。

**同时从 DOM 侧对照**：`browser.getDom {}` 看页面实际展示了哪些 PII（DOM 隐藏但接口返回的，同样是泄露面）。

## 3. 攻击面一：接口层越权返回（P0，最高危）

### 3.1 越权返回他人 PII

1. **准备两个账号**：`session.save "A"`（受害者）→ `session.save "B"`（攻击者）。
2. **找带用户标识的接口**：`packet.search {"keyword":"userId|uid|memberId","scope":"request"}`。
3. **只改 ID 重放**：`repeater.send {"useBrowserSession":true}` 把 `userId` 换成 B 的 ID 去看 **A 的数据**（或以 B 身份请求 A 的 ID）。
4. **一键出矩阵**：`idr.matrix {"url":"/api/user/profile","sessions":["A","B","C"]}` 一次看穿各角色能拿到的字段。
5. **判据**：**非本人拿到了完整 PII**，且**未脱敏**。

### 3.2 列表接口的字段级越权（更隐蔽）

列表接口常"为了前端方便"返回全字段（DTO 过度绑定）：

1. 同一列表接口，分别以不同角色请求，对比**字段差集**。
2. 用 `match.replace` 的 `responseBody` 匹配，或 `assert.check {"actual":响应,"expect":"idcard","op":"exists"}` 断言字段是否出现。
3. **特别测**：管理后台的列表接口是否对**前台用户**也开放（只隐藏菜单没隐藏接口 → 这同时是 `idor-broken-object-authorization` 的"仅前端鉴权"形态，需双标签落库）。

### 3.3 详情接口 vs 列表接口脱敏不一致（常见缺陷）

- 列表返回脱敏 `138****8000`，**详情接口返回完整 `13800138000`** → 绕过路径成立。
- 手段：拿到 `id` 后直接调详情接口 `repeater.send`，用 `match:"138"` 之类只回命中片段确认。

## 4. 攻击面二：批量导出越权（数据出境）

导出是 PII 泄露的最大单点，因为一次能带走成千上万条：

| 检查点 | 方法 |
|---|---|
| 导出是否限本人 | 以 B 身份导出，看是否含 A 的数据 |
| 导出字段是否超权限 | 导出 CSV 落地后看**列头**，是否有本角色不该看到的完整 PII 列 |
| 导出是否无限量 | 看能否 `ids:[...]` 数组批量传（只测传 2 个，§0.2） |
| 异步导出结果链接是否可猜 | 抓包看导出任务 ID 与下载链接，`intruder.run` 测相邻 ID（≤5 次） |
| 导出结果是否带签名/过期 | 无签名无过期 = 链接泄露即长期泄露 |

**判据**：导出内容含**超出当前角色权限的完整 PII 列**，或**含他人记录**。

## 5. 攻击面三：URL / 日志 / Referer 泄露（PII 进日志）

PII 放在 URL 里会同时进入：服务器访问日志、CDN 日志、浏览器历史与书签、**Referer 头泄露给第三方站点**、监控/埋点平台。

| 场景 | 检测 |
|---|---|
| 查询串含 PII | `browser.packetDetail {id}` 逐条看 URL：`?mobile=`/`?email=`/`?idcard=`/`?token=`（token 里含 PII 也算） |
| 路径含 PII | `/user/13800138000/profile`、`/order/202401011234` |
| 分享链接含 PII | `/share/verify?code=<base64 含手机号与姓名>` → 用 `codec.decode {"op":"base64"}` 解开看 |
| 外链 Referer 泄漏 | 页面若引用第三方域名/图片/CDN，浏览器会自动带 Referer → `browser.packetDetail` 看 `referer` 头 |
| 报错页回显 | URL 里的 PII 出现在报错/调试页 → `browser.renderHtml {"packetId":N}` 看渲染结果 |

**判据**：**PII 出现在 URL 且该页面会加载第三方资源**（Referer 出站）或**可被分享**，即构成泄露。

**修复建议**（写进报告）：改用 POST body / 服务端 session 传参；Referer 加 `no-referrer`。

## 6. 攻击面四：前端源码与静态资源残留

```
# 已捕获响应里搜 PII 特征（脚本/内联 JSON/注释）
packet.search {"keyword":"1[3-9]\\d{9}","scope":"response","matchScope":"regex"}
packet.search {"keyword":"\\d{17}[\\dXx]","scope":"response","matchScope":"regex"}

# 源码侧（走 HTTP 响应来源）
source.search {"keyword":"idcard"}
source.search {"keyword":"token"}
```

- `.js` / `.map` / 内联 JSON 里常见硬编码：真实用户 PII（测试数据没清干净）、内部接口密钥、调第三方 SDK 的 `accessKey/secret`。
- **判定**：源码里出现**真实 PII 样例**（可对上真实用户）→ 泄露；只有字段名或格式占位 → 不算。
- 同时用 `browser.openDevTools {"panel":"sources"}` 目检关键页面脚本。
- **联动**：若源码暴露的是服务端源码（`insecure-source-code-management` 命中），PII 可能直接躺在配置文件里。

## 7. 攻击面五：缓存与备份残留

| 面 | 方法 |
|---|---|
| 缓存 | `browser.navigateAndCapture` 后看响应头 `Cache-Control`/`Vary`；带 PII 的接口是否被 CDN 缓存（配合 `web-cache-deception`：匿名态能否命中他人 PII 缓存） |
| 备份文件 | `intruder.run` 带 `.bak`/`.sql`/`.dump`/`.zip`/`~`/`.old` 清单探，看能否下载到含 PII 的库备份 |
| 日志 | 常见 `/logs/`、`/debug`、`/actuator/env`、`phpinfo` 页面（仅读取，**不下载大文件**） |
| 下拉/共享目录 | 未授权可访问的导出目录 |

**红线**：命中含 PII 的备份文件时，**只记录"文件存在且含 PII 字段"**，**不得下载整个库**。

## 8. 攻击面六：第三方出境与 SDK

- 页面引用的第三方域名（统计/客服/广告/地图/客服组件）**自动携带 Referer** → 上文 §5 的外泄路径。
- 前端 SDK 配置里常带站点标识、用户 ID：`packet.search {"scope":"response"}` 搜第三方 SDK 初始化参数，看是否传了用户标识（`uid`/`openid`/`phone` 明文传给第三方 = 共享给第三方）。
- 判定：把**用户 PII 标识**（非脱敏 UID）传给第三方统计/客服，且未见用户同意 → 数据合规缺陷。
- 隐忧测试：**CORS**（第三方能否读回本地数据）、`webhook` 不适用（是出站不是入站）。

## 9. 攻击面七：合规机制缺失（用户可见权）

不是技术漏洞，但国内 SRC 与监管关注度高，**扫到就记录**：

| 检查 | 方法 |
|---|---|
| 未登录/未同意即采集 | 打开页面看是否有隐私同意门槛；`browser.newTab` 干净会话直接访问带 PII 功能的页面 |
| 同意可撤回 | 撤回后是否仍持续采集与上报（看后续请求体里 PII 是否仍带） |
| 注销/删除生效 | 账号注销/删除后，PII 是否仍可被查到（`repeater.send` 用旧 `userId` 请求 → 若仍返回即删除失效，高危） |
| 隐私政策与实际一致 | 政策声明的用途/范围/第三方 vs 实际抓包看到的不一致 |
| 超范围收集 | 是否收集与功能无关的 PII（如只用聊天功能却要通讯录/位置） |
| 未脱敏的内部可见 | 客服/运营后台是否全量明文展示 PII（无脱敏 + 无操作日志 = 缺陷） |

## 10. 报告要求（PII 类特有）

1. **字段级清单**：哪些 PII 字段、哪些接口、哪些角色可见、是否脱敏。
2. **最小样例**：每类泄露**只留一条**样例，报告中**强制脱敏**（`138****8000`、`1101**********1234`、姓名用 `张*`）。
3. **规模推断**：说明"该接口无鉴权限制、理论上可遍历 N 条"——**用参数类型与 ID 规则推断规模，不实际遍历**。
4. **合规影响**：是否涉及未同意采集、是否出境第三方、是否有大范围（≥万条）迹象。
5. **建议**：字段级脱敏（中间位掩码）、最小必要字段裁剪、URL 不带 PII、Referer `no-referrer`、脱敏与明细双权分离、日志脱敏、注销后物理删除。
6. **不要**在报告里附完整 PII 数据集，**不要**附可直接批量拉取的攻击脚本作为 PoC（写"可遍历"即可）。
7. **发现大规模泄露**：标注"建议立即停止对外服务并启动合规评估"，避免在报告里扩散具体数据。

## 11. 七条红线

1. 不批量下载/导出/遍历他人 PII（只验证一条）。
2. 不用他人真实 PII 作为测试数据（除必要的"确认可越权"外，用自有双账号）。
3. 不把"接口返回了 PII"直接写成漏洞（先判"谁该看到"）。
4. 报告里 PII 强制脱敏，**不附完整数据集、不附批量拉取脚本**。
5. 不扩散发现的数据到第三方平台（如上传到公开检测站）。
6. 命中大规模泄露立即停止验证并上报，不继续扩大。
7. 不访问除 PII 外的任何业务数据（发现密码/密钥另记为独立 finding，不顺带读取）。
