# 路线图新形态候选（CP5 表外条目回流）

> **本文件由 `scripts/harvest_cp5.py` 生成**（勿手改正文——下次运行会覆盖）。
> 来源：各台账 `coverage.md` 的 CP5「模板外对象/流」段 + 预判清单中通道为「表外」的假设。
> 判据：**状态 = 已证实/部分证实 且 已落 finding**（`status` 含 `F-NNN` 正向引用或
> `finding_id` 直连，且该 finding 真实存在）→ 新形态候选，应升级为路线图表行
> （`logic_vuln.md §0` / `mobile_logic_vuln.md §0` / `non-web-targets-methodology §3.5`）
> 或对应 playbook 的假设种子段；合并动作走 `references/field_findings.md` 的合并纪律
> （只加假设种子 / 触发特征，不动别家 skill 内部结构）。
> **「已落 finding」而非「多台账复现」作门槛**：finding 是已验证结论的落地实体，
> 「已落 finding」＝ 该形态在目标侧真的产出了可报告的问题；我方测试手段的坑不会落
> finding，故不污染形态表。复现台账数作**置信度**（多台账复现 → 排序靠前）。
> **归并是精确匹配**（去标点空白后全等）——措辞不同的同一形态会各算一次，「待复现」列表也须人工过目。

扫描台账 **5** 份 · 表外条目 **22** 条 · 归一后 **22** 个键。

## 一、候选：已证实且已落 finding（可升级路线图）

| 形态 | 承接 finding | 复现台账 | 说明 |
|---|---|---|---|
| service 参数解析健壮性 | F-001 | 1（src8） | 畸形 service 触发未捕获异常，异常页绕过 RASP 泄露应用内部信息 |
| 信息泄露（源码级堆栈） @ https://{target}/cas/login?service=%2F%2Fexample.org | F-001 | 1（src8） | `getRootDomainURL()` 对无点号输入 `indexOf('.')` 返回 -1，`substring( |
| 前端密钥盗用 / 配额消耗 @ https://{target}/ | F-007 | 1（src8） | 前端 bundle 硬编码第三方 API Key，若未绑 referer 白名单可被第三方站点盗用产生配额与费用 |
| 空参数 vs 缺参数语义差 | F-002 | 1（src8） | 仅"参数缺失"触发异常，"参数为空"不触发——说明 `getParameter` 返回 null 未做兜底 |

## 二、待复现：已证实但无 finding 承接（多为方法论坑，不进路线图）

| 形态 | 台账 | 说明 |
|---|---|---|
| S3 website 模式的 catch-all 掩盖 | src9 | 静态站配 catch-all 后无关路径均返回首页 |
| SPA 构建产物的"环境矩阵"泄露 | src9 | app.js 内硬编码 sdev/test/uat/prod 起址与内网 IP |
| robots.txt 作为敏感路径情报源 | src9 | CMS 的 robots 常精确列出后台/数据/编辑器路径 |
| 测试环境与生产的"同源不同构建" | src9 | 两主机共用同一部署流水线但产物不同步 |
| 登录不构成安全边界 | pikachu39 | 靶场把「需登录」当安全边界，但登录后端点沿用同一不可信入参，且部分页面 `header()` 后缺 `exit()` 导 |
| 空名 cookie 注入 | src8 | `Set-Cookie: ; Secure; SameSite=None` 畸形形态可能被中间件误解析 |
| 第三方 IdP 授权面信息泄露 | src9 | 门户把数据访问委托给 Google，授权入口未授权可达 |
| 跨主机 404 响应体同哈希 | src8 | 不同主机（openresty/nginx 同族）的默认 404 响应体可能逐字节相同，用响应体哈希做"存在性 oracl |
| 高德地图 Key 前端硬编码 | src8 | 若该 Key 为开发者 Key 且未做域名白名单，他人可盗用产生配额消耗与费用 |

## 三、未终结（未测 / 开放 / 已排除）

| 形态 | 出现 | 说明 |
|---|---|---|
| 7 位数字 access key 的可枚举性 | 1 | 校验接口无频率限制 → 可爆破接管会话 |
| 后端上游可用性 | 1 | 上游曾 502（瞬时），若可稳定触发则属可用性缺陷 |
| 明文 scheme 传输票据 @ https://{target}/ | 1 | CAS 回跳 `service` 为 `http://` 明文；若 STS 未强制且站点明文可达，S |
| 明文 scheme 回跳（http://ipgkms） | 1 | `service` 允许 `http://` scheme，登录票据可能经明文 HTTP 传输 |
| 统一认证链（nuwa SSO） | 1 | 701 的 data 指向 {target}/sso/login.html?siteCode=LC |
| 缓存投毒 @ https://{target}/ | 1 | openresty 缓存键若含 Host 或未规范化查询参数，可投毒他人响应 |
| 表外·redirect_uri 校验 @ {target}/oauth2/idpresponse | 1 | **playbook 未覆盖，自行处理**：门户把数据权限委托给 Google（bigquery+d |
| 表外·会话接管链 @ crdt 会话建立链 | 1 | **playbook 未覆盖，自行处理**：access key 校验通过后是否可直接接入会话、是否 |
| 静态资源内嵌敏感信息 | 1 | 前端静态资源（JS/JSON/map）常内嵌 API 端点、密钥或内部主机名，可作情报与下轮入口 |
