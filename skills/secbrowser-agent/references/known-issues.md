# 已知问题与环境限制（known-issues）

> 维护约定：新发现的行为边界/环境限制**追加到下表**，修复后把状态改为"已修复"并注明日期；与 [api.md](api.md) 错误处理节互为引用，不重复展开字段语义。

> 状态判定纪律：先归一化（剥 `**`、反引号、`（日期 复核）` 尾注）再按前缀匹配。落在词表外是 **FAIL** 而不是 WARN——归不了类说明判据没生效，不许靠继续加词兜住。新增状态词必须**同时**改本行与 `scripts/verify_references.py`，任一边单独改动即 R6 FAIL。

| 状态词表（唯一真相源，verify_references.py R6 机读同一份）：已修复 / 已解决 / 已关闭 / 不修复 / 无法复现 / 作废 / 已缓解 / 已规避 / 待补 / 未修 / 未落地 / 静默无效 / 待复核 / 规划中 / 未实现 |
|---|
| 已修复 / 已解决 / 已关闭 / 不修复 / 无法复现 / 作废 | 已了结：不再探针 |
| 已缓解 / 已规避 | 根因未修但已可感知或已可规避：必须探到缓解证据，且状态须含 `根因` 或 `剩余风险` |
| 待补 / 未修 / 未落地 / 静默无效 / 待复核 / 规划中 / 未实现 | 仍是隐患：跑探针，命中即状态过期（WARN） |

## 问题清单

| # | 现象/问题 | 状态 |
|---|---|---|
| 1 | **`verdict=refused` 在本机不可故障注入**：所有"应拒绝"的端口表现为 timeout | **判读纪律：本机 timeout ≠ refused** |
| 2 | **navigate 假 complete（读到上一页 URL）**：`ok:true` 但 `finalUrl` 是旧地址 | **已修复（2026-10-08）** |
| 3 | **挂起 Promise 被 GC（CDP `Promise was collected`）** | **已修复（2026-10-08）** |
| 4 | **CDP `returnByValue:true` 预序列化丢 `subtype`** | **已修复（2026-10-08）** |
| 5 | **慢站/大页 `state:timeout` 但 `ok:true`** | 按需传大 `timeoutMs` |
| 6 | **`redirectedCrossHost` hint 依赖登录页识别** | hint 仅作提醒 |
| 7 | **PowerShell 5.1 读无 BOM 脚本按本地代码页（GBK）解码** | **带 BOM** |
| 8 | **publish 时文件锁（MSB3027/MSB3021）** | 先 `Stop-Process -Name SecBrowser-Agent -Force` 再 publish，然后 `launch.ps1 -WaitStable 3` 拉起并复验 READY |
| 9 | **本环境 shell 外网链路高丢包（原记「无外网」已修正）** | 外网命令一律宽松超时（curl `--max-time 60+`、navigate `timeoutMs:60000+`）+ 失败重试 1–2 次 |
| 10 | **`ratelimit.probe` 结果不自动写回 throttle（S9）** | **已核实（2026-10-12 零号靶实测）** |
| 11 | **TLS/HTTP2/WebGL 指纹不可仿真（S10）**，`agent.fingerprint.tlsJa3` 恒 null | **已声明限制（2026-10-09）** |
| 12 | **stealth 注入无关闭开关（S10）** | 换标签（每标签独立上下文）或重启应用 |
| 13 | **`browser.extractParams` 返回 wrapper 而非裸数组（S11）** | **已按落地形态记录（2026-10-09）** |
| 14 | **test_server 有计数器状态，复跑全套前清零** | **已交付 `/__reset`** |
| 15 | **CEF 会话恢复旧 tab 污染 packet store（应用代码无恢复逻辑；`--no-restore` 已交付）** | **根除手段（C5 交付）** |
| 16 | **`sequence.run` capture 未命中报错（已定位：复现脚本路径失配，引擎无缺陷；已加诊断增强）** | **已交付** |
| 17 | **应用短窗口退出（已定位排查路径，取证基建已交付；本期未复现）** | **现行取证基建（本批交付）** |
| 18 | **非交互会话窗口模式不可用（headless 已交付；schtasks 端到端 2026-10-15 已验收；SYSTEM/session-0 被 WinUI3 平台性拒绝）** | **已交付 `--headless`** |
| 19 | **自动化 agent 工具编排场景：进程树随调用边界被回收，`-KeepAlive` 保活不成立** | **规避（本场景）** |
| 20 | **`evidence.export` 缺 `format:"json"`（B2）** | **已修复（2026-10-13）** |
| 21 | **mitmproxy 在本机（Windows + 高丢包链路）的三个实测坑** | ① 启动必带 `--set check_updates=false`，并以 `Get-NetTCPConnection -LocalPort <p> -State Listen` 确认监听 |
| 22 | **navigate 未完成时页面 body 停在部分加载态（读到 1024/2048 截断体）** | **实测修正（2026-10-12）** |
| 23 | **`whitebox.map` 传全 URL 时路由匹配静默失败** | **已修复（2026-10-13）** |
| 24 | **本机 refused 信号恒 ~2s 延迟，navigate 预检 1.5s/次会误判 timeout** | **出路（2026-10-13 P1-c 已交付）** |
| 25 | **项目硬隔离是 opt-in：agentId 是参数声明而非连接身份，未打戳资源不受校验** | **纪律（2026-10-13 交付口径）** |
| 29 | **O1 拆分后 AgentActions 为 17 个 partial 文件** | **已交付并验收（2026-10-14）** |
| 30 | **O3 标签回收池仅 headless 默认启用** | Cookie/Storage 走全局 jar/全局 context，复用不破隔离语义（已跑隔离回归） |
| 31 | **O5 getDom 缓存为 opt-in（useCache:true）** | 参数已登记 MethodCatalog |
| 32 | **O7 eager 导航默认超时 5s** | opt-in |
| 33 | **O4 per-tab 环形上限默认关闭** | 未暴露 RPC（进程内静态） |
| 34 | **O9 锁粒度 per-project 未做** | **分析后推迟** |
| 35 | **~~**O6 launch.ps1 -Warmup 未落地**~~ **（已落地 2026-10-14 第二轮）**** | **已交付** |
| 36 | **O11 WsMitmProxy 上游改进程级共享 HttpClient + 整链真异步** | O17 一并交付：转发失败必 `LogService.Error`+502（实测裸 socket 打死端口 → 502 + 日志行） |
| 37 | **O15 截图并发闸门 `ScreenshotGate=3`（SemaphoreSlim）** | headless 实测仅结构化 `SCREENSHOT_HEADLESS_UNSUPPORTED` 不挂（闸门实义在窗口模式） |
| 38 | **O16 零散 `new Regex` 全部进 RegexCache（新增 matchTimeout 重载）** | 缓存无淘汰（键=pattern/options/timeout，进程内模式数有限） |
| 39 | **O18 `--Warmup` 启动预热 + launch.ps1 `-Warmup`（O6 收口）** | CreateBrowser 增 `tab_pool hit/miss` 追踪（TabPoolMax>0 才记 miss） |
| 40 | **Chromium 对 loopback 隐式绕过代理（pre-existing，O11 验收口径）** | **代理裸 socket** |
| 41 | **run_regression `post_default.packetList_empty` 结构性失败（不在 round2 枚举门内）** | **2026-10-17 复测翻转注记** |
| 42 | **race.distributed 8 路并发偶发 status:0（ReplayEngine 自路径同现，pre-existing）** | 复现须用线程化测试服（8777/8778 已升级 ThreadingTCPServer） |
| 43 | **O19 LogService 后台批写：失败批次先出队、硬杀最多丢 200ms 窗口** | **`repeater.send` 无 per-call 日志** |
| 44 | **O21 crash-dump 幂等：移除「每开标签重注册置顶」语义** | 验收：启动日志仅 1 行 installed（开 5 标签后仍 1 行） |
| 45 | **O20：RunOnCefThread 单 STA 串行（结构性，本轮不改）** | 受 WinForms STA 约束属结构性限制 |
| 46 | **O15-残：chrome:true 整窗 `Bitmap` LOH 未做（P3 不阻塞交付）** ~~（已收口）~~ | **已收口（2026-10-15 plan轮，commit e62ed03）** |
| 47 | **JSON-RPC over WebSocket 传输层实际不可用（pre-existing，round4 实测定性）** | **一律使用 HTTP POST** |
| 48 | **`session.export`/`session.import` 的 `path` 参数是目录漂移（pre-existing）** | **export 取 result JSON 自行落盘** |
| 49 | **`macro.run {name}` 直通未实现（pre-existing catalog 漂移）** | **用 `macro.runSaved {name}`** |
| 50 | **O24 两处判定证伪：`JsonNode.Parse(outcome.Value)` 是必要的** | **不改（证伪）** |
| 51 | **O39 部分证伪 + O36/O40/O41 不做（round4 逐项实读结论）** ~~（O36/O40/O41 已翻转落地）~~ | **O36/O40/O41 已落地（2026-10-15 plan轮，commit 696217f）** |
| 53 | **`evidence.export` json 条目缺 `method` 字段（下游门禁需要）** | **已修复（2026-10-24 复核）** |
| 54 | **`evidence.export` 的 `path` 参数不落盘** | **已修复（2026-10-24 复核）** |
| 55 | **`req#` 跨实例复用** | 已修复（2026-10-24）：计数器跨进程单调，同号不再撞车 |
| 56 | **实例随启动命令结束约 1 分钟内静默死亡（`breakaway=False`）** | 已缓解（2026-10-24）：根因在宿主 Job，agent 侧无法自修；剩余风险=降级仍发生，仅从静默变可感知 |
| 52 | **O22 实现取舍：`ListenLoop` 保留同步 `GetContext()`** | 交付口径：O22=分发链 async 化（不含 ListenLoop 收取环节） |
| 57 | **headless 不再嵌入 hwnd + 关 tab 清理补齐（2026-10-15 plan轮行为记录）** | 行为契约记录 |
| 58 | **PowerShell 5.1 调原生 exe 时内嵌双引号被剥离（测试工具陷阱，非产品缺陷）** | **规避（已验证）** |
| 59 | **WS 代理/握手链路 5 处既有缺陷（pre-existing，2026-10-17 冒烟发现并修复）** | **已修复（2026-10-17，commit ac583ac）** |
| 26 | **packet store 纯内存，进程退出即全丢（无持久化）** ~~（已修复）~~ | **已修复（2026-10-14 P0-1）** |
| 27 | **大响应体单次拉取可打死 agent（无大小保护）**（已修复） | **已修复（2026-10-14 P0-2）** |
| 28 | **失败探针（status=0/timeout）仍生成合法 fpLine，逃过形态校验**（已修复） | **已修复（2026-10-14 P0-3）** |

## 详情节

> 索引表只给「是什么 / 修没修」，排查细节看下面对应小节；触发条件、影响、规避三列原文保留，逐条一一对应。

### #1 **`verdict=refused` 在本机不可故障注入**：所有"应拒绝"的端口表现为 timeout

- **触发条件**：本机（Windows + 防火墙/AV）**静默丢弃全部入站 SYN、不回 RST**——127.0.0.1 任一关闭端口、本机 LAN IP（如 192.168.1.7）、网关、甚至 `repeater`/服务停止后的端口，一律连接超时
- **影响**：`TARGET_UNREACHABLE`(refused) 分类路径无法在本机用"关端口"正向验证；误把 timeout 当 refused 会导致重试策略判错
- **规避 / 状态**：代码路径保留（审查通过）；本机测试以 `transient_failure`/`TARGET_TIMEOUT` 覆盖超时类，`dns_fail` 用 `.invalid` 域名覆盖；`refused` 需在会回 RST 的网段/容器里实测。**判读纪律：本机 timeout ≠ refused**；**双栈差异（2026-10-12 零号靶实测细化）**：同一 `127.0.0.1:1`，.NET `TcpClient` 直连**立即 refused-rst（WSAECONNREFUSED 10061）**，而 secbrowser `browser.navigate` 预检 **3 次全 timeout（TARGET_TIMEOUT/transient_failure）**——端口级探针结论**不可外推**到浏览器级预检（两栈对同一目标给出相反 verdict）；Test-RefusedTarget.ps1 的候选分级只作初筛，可用性以 E2E navigate 的 `diagnostics.verdict` 为准；**实测指引（候选注入点，用前先各自验证）**：① WSL2——从 Windows 连 WSL IP 的关闭端口（`Test-NetConnection <wsl-ip> -Port <closed>`），若回显 explicitly refused/reset（而非 timeout）即可作 refused 靶；② 远端容器/非 Windows 实验机（docker 起服务后停掉监听进程，或 `nc -lk` 关闭），跨网段由对端内核回 RST；③ 本机起一个 accept 后 `SO_LINGER(0)` 硬关的诱饵端口——注意这只覆盖“已建连被 RST”，**不等于** SYN 阶段 refused，仅可用于校验错误归类分支，不可用于 TARGET_UNREACHABLE(refused) 正向注入；每个候选先用 `Test-NetConnection`/`nc -zv` 判定该环境确实回显 refused（明确 refused/reset 文案而非超时）再纳入验收，验证脚本一律 dot-source tests/Invoke-SecAgent.ps1 保持 UTF-8 BOM/绕代理口径；**自动化判定**（候选分级 + 端到端 RPC verdict 校验）用 [../tests/Test-RefusedTarget.ps1](../tests/Test-RefusedTarget.ps1)

### #2 **navigate 假 complete（读到上一页 URL）**：`ok:true` 但 `finalUrl` 是旧地址

- **触发条件**：旧实现 `WaitForLoadAsync` 首次查 `IsLoading` 早于 CEF 提交导航（`LoadUrl` 异步生效），直接走 300ms settle 返回 complete
- **影响**：导航结果"成功"是假的，后续所有基于当前页的操作打在旧页面上（跨网段/慢启动时更易复现）
- **规避 / 状态**：**已修复（2026-10-08）**：LoadUrl 后先等 `IsLoading` 置位或 URL 变化（≤1s、不超总超时）再进入完成判定；回归测试 T7-28（`/api/slow` 慢页端点）。旧版本症状可作识别特征

### #3 **挂起 Promise 被 GC（CDP `Promise was collected`）**

- **触发条件**：`browser.eval {awaitPromise:true}` 等待的 Promise 无任何引用（如 `new Promise(function(){})`），CEF 垃圾回收先于兑现
- **影响**：原逃逸成 `EVAL_PROMISE_UNSUPPORTED`（-32603，"CDP 通道不可用"），误导排障方向
- **规避 / 状态**：**已修复（2026-10-08）**：命中该消息归入 `EVAL_TIMEOUT`（hint 注明"Promise 被垃圾回收"）。表达式内引用住 Promise（挂到 `window.__p`）可降低触发概率

### #4 **CDP `returnByValue:true` 预序列化丢 `subtype`**

- **触发条件**：`Runtime.evaluate` 传 `returnByValue:true` 时 Promise 被提前转成 `{type:object,value:{}}`
- **影响**：裸 Promise 无法识别，eval 返回 `{}` 假结果（S2 症状根源）
- **规避 / 状态**：**已修复（2026-10-08）**：主路径 `returnByValue:false`（保留 subtype/description），对象值用 `callFunctionOn("function(){return this;}", returnByValue:true)` 按需序列化（只序列化结果，不重跑表达式）

### #5 **慢站/大页 `state:timeout` 但 `ok:true`**

- **触发条件**：`browser.navigate` 默认 `timeoutMs:15000`，慢 CDN、SSR 大页、等待型页面超窗
- **影响**：请求成功（拿到 finalUrl）但加载未完成，以 `state` 判读勿以 `ok` 判读
- **规避 / 状态**：按需传大 `timeoutMs`；`state:timeout` 时页面多已可交互，复核 finalUrl 后继续

### #6 **`redirectedCrossHost` hint 依赖登录页识别**

- **触发条件**：跨 host 落点未被 loginGuard 判为登录页时 hint 提示"登录态失效/风控"
- **影响**：正常业务跳转（多域名 CDN、SSO 中转）可能提示过度
- **规避 / 状态**：hint 仅作提醒；以 `finalUrl`/`finalHost` 人工复核，SSO/中转链属预期

### #7 **PowerShell 5.1 读无 BOM 脚本按本地代码页（GBK）解码**

- **触发条件**：测试/工具脚本以 UTF-8 无 BOM 保存且含中文字符串
- **影响**：中文断言模式全量失配（"假 FAIL"根因之一）
- **规避 / 状态**：落盘 UTF-8 **带 BOM**（写完用 `[byte[]](0xEF,0xBB,0xBF)+$bytes` 前置），断言尽量 ASCII 化

### #8 **publish 时文件锁（MSB3027/MSB3021）**

- **触发条件**：`dotnet publish` 输出目录正被运行中的 SecBrowser-Agent 占用
- **影响**：publish exit=1
- **规避 / 状态**：先 `Stop-Process -Name SecBrowser-Agent -Force` 再 publish，然后 `launch.ps1 -WaitStable 3` 拉起并复验 READY

### #9 **本环境 shell 外网链路高丢包（原记「无外网」已修正）**

- **触发条件**：2026-10-12 实测：shell 可直连外网（curl/py/pip 均通），但链路丢包严重——TLS 握手耗时 3–6s 且间歇失败（curl exit=35 / handshake timeout / asyncio connect 超时均为该症状；历史"无外网"结论源于把这类瞬时失败当成了永久不可达）
- **影响**：依赖外网的验证偶发失败；并发/短超时探测几乎必挂
- **规避 / 状态**：外网命令一律宽松超时（curl `--max-time 60+`、navigate `timeoutMs:60000+`）+ 失败重试 1–2 次；外部依赖用例仍可标 INFO 级不计入主判定（如 t7 T7-26），属韧性措施而非可达性结论；本机 shell 可直接 pip 安装（mitmproxy/curl_cffi 已装）

### #10 **`ratelimit.probe` 结果不自动写回 throttle（S9）**

- **触发条件**：期望 probe 探到的窗口自动喂给 `agent.setThrottle` 的 perHostState
- **影响**：若 autoFeed 实际未生效，probe 后仍需手工 `agent.setThrottle` 兜底（保守做法）
- **规避 / 状态**：**已核实（2026-10-12 零号靶实测）**：① `ratelimit.probe` 打 429 端点后 `autoFeed:true, fed:true, fedHost/fedWindowSec` 如实回显，且 `agent.status.throttle` 自动变 `enabled:true, perHost:true, perHostState/probeWindows` 出现该 host 窗口——**无需手工 setThrottle**；② throttle enabled 时 `repeater.send` 遇 429 自动退避（实测 `throttled:true, retries:2, waitedMs:2000` 后拿到 200）；③ **`autoFeed` 是 `ratelimit.probe` 的参数（默认 true），不是 `agent.setThrottle` 的参数**——实测 setThrottle 传 `autoFeed:false` 被静默忽略（ok:true 但无回显、行为不变）。api.md 两处"（`autoFeed:false` 可关）"已补参数归属；本条原"未实现"声明作废，保守兜底不再需要

### #11 **TLS/HTTP2/WebGL 指纹不可仿真（S10）**，`agent.fingerprint.tlsJa3` 恒 null

- **触发条件**：CEF 无 JA3/HTTP2 SETTINGS/WebGL 参数控制点
- **影响**：指纹对抗类 WAF（JA3 封禁）无法在本应用内规避
- **规避 / 状态**：**已声明限制（2026-10-09）**：只做 JS 层（webdriver/chrome.runtime/2D canvas）；`limitations` 字段回显；要改 TLS 指纹走 `--proxy` 外接 mitmproxy/uTLS 链路——端到端步骤见 [fingerprint_bypass_playbook.md](fingerprint_bypass_playbook.md)，**该链路 2026-10-12 已本机实测通过**（CEF→mitmproxy→curl_cffi chrome150：ja4 与 curl 腿一致 `t13d1516h2_8daaf6152771_806a8c22fdea`、与 CEF 基线不同；判定用 ja4 而非 ja3_hash——GREASE 每连接随机化）

### #12 **stealth 注入无关闭开关（S10）**

- **触发条件**：`browser.navigate {stealth:true}` 每标签一次性注册 `Page.addScriptToEvaluateOnNewDocument`
- **影响**：同标签后续导航无法回到 native 指纹
- **规避 / 状态**：换标签（每标签独立上下文）或重启应用；外部 WAF 真实挑战页在本机不可达时，验收用 `browser.devtools.send` 强制 `webdriver:true` 后看 hint 正反向（t8e 已固化）

### #13 **`browser.extractParams` 返回 wrapper 而非裸数组（S11）**

- **触发条件**：实现返回 `{ok,scope,count,params[]}`
- **影响**：与建议签名（直接数组）不同，按裸数组解析的调用会取错层
- **规避 / 状态**：**已按落地形态记录（2026-10-09）**：读 `params[]`；证据标注段已注明偏离

### #14 **test_server 有计数器状态，复跑全套前清零**

- **触发条件**：`/api/limit3`、`/api/navlimit` 等端点带 `_limit3_hits` 计数器，残留计数会让"第 1/2 次 429→第 3 次 200"类断言假失败
- **影响**：t8d T8D-05/06 已两次踩坑
- **规避 / 状态**：**已交付 `/__reset`**：`Invoke-RestMethod -Uri "http://127.0.0.1:8777/__reset" -Method Post -Proxy $null` 清零全部计数器（返回 `{ok:true}`）；**模板固化（C2）**：计数器相关验收脚本必须在开头调用 `Reset-TestServer`（tests/Invoke-SecAgent.ps1 内置，`Assert-TestServerCounters` 可在 test_server 不可达时直接 fail）或内联同一 `/__reset` 调用（t8d.ps1 已按此改）——不再依赖"重启 test_server"或碰运气的残留状态；整套验收前仍建议先重启 test_server 消除一切残留；标准验收模板（复制改名即用，基建顺序已固化）见 [../tests/acceptance_template.ps1](../tests/acceptance_template.ps1)。**基建源已落盘（2026-10-12 B2 实跑补缺）**：`tests/test_server.py`（`python test_server.py [port]`，默认 8777，仅监听 127.0.0.1）——历史上该文件只被引用未落盘，acceptance_template 的计数器断言曾无源可起；现含 `/ /login /api/limit3 /api/navlimit /api/slow /api/cross /__reset` 全端点。**Windows 双绑定陷阱（2026-10-12 实测）**：8777 已有实例在跑时，新起的 test_server 实例会 bind 成功但**静默零流量**（Windows `SO_REUSEADDR` 允许多进程同端口 listen，连接随机/集中去旧实例，`/__reset` 回旧实例格式）——要换实例必须先 `Stop-Process` 旧 PID（`netstat -ano \| findstr 8777` 定位），不能直接起新的

### #15 **CEF 会话恢复旧 tab 污染 packet store（应用代码无恢复逻辑；`--no-restore` 已交付）**

- **触发条件**：本期核查：应用代码**无任何会话恢复逻辑**；恢复行为来自 Chromium profile 内建 Sessions 持久化（`%LOCALAPPDATA%\SecBrowser\Default\Sessions`，非 cef-cache 目录）。恢复的旧 tab 可在新套件开跑前写入 packet store，按"第一条匹配"取包的断言会命中陈旧包
- **影响**：历史 t8a T8A-13 曾因此 FAIL
- **规避 / 状态**：**根除手段（C5 交付）**：`--no-restore` 启动参数清 Sessions 目录（`launch.ps1 -NoRestore` 透传）——验收实测植入 `fake_session` 文件后启动即清空；回归 setup 用 `-NoRestore` 起 app。**兜底手段**：取包用 `afterId`（`browser.packetList` 增量过滤）或 `Select-Object -Last 1`。当前构建重启后未复现污染（packet 全为新导航包），根除开关保留备用

### #16 **`sequence.run` capture 未命中报错（已定位：复现脚本路径失配，引擎无缺陷；已加诊断增强）**

- **触发条件**：2026-10-11 记录的"async+插值组合 capture 失配"经 D 定向复现（t_seq_capture.py D0–D3 + t_seq_run2.py SEQ-1f）排查：**引擎在 awaitPromise + `${var}` 插值（真实 cookie 含分号/单引号）+ capture 组合下工作正常**；原失败根因是复现脚本 step 返回 `{status,probe,body}` 却 capture `$.resp`（返回形状与路径失配）——"值含双引号"场景则是插值拼进 JS 源码后破坏字符串字面量（SyntaxError），属插值语义而非 capture 缺陷
- **影响**：路径写错时报错曾不够直观
- **规避 / 状态**：**已交付**：capture 未命中报错附**可用键列表**（如 `capture 路径未命中：$.resp（可用键：ok, error, ..., status, probe, ...）`，自动穿透 eval 的 JSON 字符串包装）；调用方须对齐 step 返回形状与 capture 路径，插值值含 `"` 时先转义（`'`/`;` 可直接插）；验收脚本 t_seq_capture.py（A/B/C/D0–D3）与 t_seq_run2.py SEQ-1f 已修至全绿

### #17 **应用短窗口退出（已定位排查路径，取证基建已交付；本期未复现）**

- **触发条件**：历史复现窗口：2026-10-11 10:47–11:11 多次启动后 RPC 就绪 20–60s 干净退出（无 crash dump、主进程无 WER、应用日志无关闭记录）。本期排查结论：① **竞态误触发已排除**——双实例并发实验（2 进程 19ms 内同发） mutex 裁决健康：胜者正常 READY、败者 exit=0 且 boot.log 全程可解释；② **CEF 子进程崩溃拖死主进程已排除**（强杀 CefSharp.BrowserSubprocess 后主进程存活、RPC 可用、导航可新建子进程）；③ 历史死亡为正常终止路径，源码全库仅一条启动期 `Environment.Exit`；20 轮拉起-退出循环（13 优雅 + 7 强杀）**全部**由 boot.log 解释，本期未再复现
- **影响**：若再发，**下次崩溃必有现场**：启动序列落盘 + WER 全量 dump
- **规避 / 状态**：**现行取证基建（本批交付）**：① `boot.log`（`%LOCALAPPDATA%\SecBrowser-Agent\boot.log`）：start → instance → cef_init → rpc_bind → ready → shutdown/exit 全链路时间戳，每步失败带 reason；进程消失而无 shutdown/exit 尾行 = 被强杀（取证靠"缺失"判定）；>1MB 自动轮转 `boot.prev.log`。② **WER LocalDumps**（HKCU）：`SecBrowser-Agent.exe` + `CefSharp.BrowserSubprocess.exe` DumpType=2 全量、保留 5 份，落在 `%LOCALAPPDATA%\SecBrowser-Agent\wer-dumps\`（崩溃/未处理异常触发；正常退出不触发）——机器内既有 `crashdumps\`（in-process crashdump.dll，0xc0000005 专用）继续保留，两套互补。③ `launch.ps1 -KeepAlive` 监督进程兜底保留（**2026-10-11 KA 批加固**：监督进程与主 exe 均以 `CreateProcess CREATE_BREAKAWAY_FROM_JOB` 与 Windows Job 解耦——历史"实例随启动会话消失"根因是**进程树随启动会话/job 被回收**（与窗口/headless 无关，headless 启动链路本身可用）。**环境分界**：关闭启动窗口/会话结束保活在**独立终端**照常生效（实测杀主 exe 32s 内 RELAUNCH）；**自动化 agent 工具编排场景例外（2026-10-14 SRC 第六轮实测修订）**——父会话在工具调用结束时级联回收整棵进程树（窗口模式启动的实例与监督进程随调用边界消失，`keepalive.log` 无 `MISS`/`RELAUNCH`）；**但 `launch.ps1 -Headless -KeepAlive` 组合在本环境 agent 工具场景实测可跨调用存活**：headless 链路与调用边界的回收路径解耦，监督进程 20s 周期 RELAUNCH 生效（实测两度崩溃后自动重拉 pid 59504/59004 成功）。现行口径：agent 工具编排场景统一用 `-Headless -KeepAlive`；窗口模式仅适用于用户交互终端。代价与边界见 #26（抓包存储随进程清空）与 #27（大响应体仍可打死 agent，死后保活拉起））。探活一律绕代理（curl `--noproxy '*'` / Python `ProxyHandler({})`）。**若需 HKLM 级 LocalDumps（会话 0/服务上下文取证）**：以管理员执行 `New-Item "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\SecBrowser-Agent.exe" -Force` 后设 DumpFolder/DumpType=2/DumpCount=5（HKCU 版对交互用户会话已生效）。**✅ 2026-10-15（第四轮遗留批）HKLM 已落地**：提权单次执行，`SecBrowser-Agent.exe` + `CefSharp.BrowserSubprocess.exe` 两键齐（DumpFolder=`<USERPROFILE>\AppData\Local\SecBrowser-Agent\wer-dumps`、DumpType=2、DumpCount=5，reg 回读验证 PASS），并当场生效——#18 的 SYSTEM 会话测试崩溃即捕获 2×183MB 全量 dump（`wer-dumps\SecBrowser-Agent.exe.{58024,59276}.dmp`，保留在场，可删释放 367MB）

### #18 **非交互会话窗口模式不可用（headless 已交付；schtasks 端到端 2026-10-15 已验收；SYSTEM/session-0 被 WinUI3 平台性拒绝）**

- **触发条件**：本期在本机尝试重建真实非交互会话：无管理员/密码（schtasks SYSTEM 拒绝）、CreateWindowStation err=5 拒绝、WinSta0+CreateDesktop P/Invoke 被 AV 拦截崩溃——均无法在本机还原会话 0 环境
- **影响**：非交互环境下若误用窗口模式，进程短窗退出浪费排查时间
- **规避 / 状态**：**已交付 `--headless`**（windowless OSR，不依赖交互窗口站）：`launch.ps1 -Headless` 启动，`agent.status`/`agent.health` 回显 `headless:true`，navigate/repeater/eval/packet 全量可用，`browser.screenshot` 显式 `SCREENSHOT_HEADLESS_UNSUPPORTED`（禁空图假成功）；launch.ps1 在 ALIVE_NO_RPC 时自动降级重试一次 headless；`-KeepAlive` 监督进程在**独立终端**与启动会话解耦（CREATE_BREAKAWAY_FROM_JOB，关闭启动窗口不影响保活）；**自动化 agent 工具编排场景例外**——进程树随调用边界被回收、保活不成立，须改用 `schtasks`，见 #19。headless 下 `agent.fingerprint` headlessLikelihood=high 为真实判读（windowless 确属 headless）。**真实非交互会话端到端验收步骤（待有管理员密码的环境）**：`schtasks /create /tn sbh /tr "powershell -File <skill>\launch.ps1 -Headless" /sc once /st 23:00 /ru <user> /rp <pass> /it` → 手动触发 → 检查 8890 监听与 `agent.status headless:true`。HKCU WER LocalDumps 对非交互会话可能不生效，需 HKLM 版（已落地，见 #17）。**2026-10-15 第四轮遗留批实测**：① ✅ **无凭据自建任务变体全绿**——`schtasks /create /tn sbh_r18 /tr "powershell -NoProfile -ExecutionPolicy Bypass -File <skill>\launch.ps1 -Headless" /sc once /st HH:mm`（**无需管理员/密码//ru//rp**，标准用户即建）→ `/run` → 60s 内 READY、`agent.status headless:true`、navigate/eval/getDom 全绿 → **跨工具调用边界存活**（新 shell 下 pid 42844 仍在、启动父进程已消亡=完全脱钩）——任务计划变体可替代 -KeepAlive 解决 #19 场景，即本条原定验收的实用替代路径；② ❌ **SYSTEM/session-0 真非交互变体失败且已根因**——`/ru SYSTEM` 任务（提权下创建/触发）两次启动均崩（WER APPCRASH：**0xc000027b @ Microsoft.UI.Xaml.dll 3.1.8.0 offset 0x3a7515**、P7=80070057，20:54:20 与 20:55:13；全量 dump 经 #17 HKLM 键即时落 `wer-dumps`×2，反证 HKLM 取证基建有效）：根因为 **WinUI3（WASDK 1.8）非交互会话初始化致命**——`--headless` 仅切 CEF 离屏，`App.xaml.cs:117-118` 仍无条件 `new MainWindow(); Activate()`，WinUI Window/XAML 栈在 session 0 崩溃（`tools/WinUIProbe` 为既有最小探针）；规避：非交互部署用①用户会话任务变体；SYSTEM 变体需「headless-跳过 MainWindow」改造（**未做**：先 dump 分析定位精确崩溃位点，再全量回归——候选新项，与 WASDK session-0 是否根本性不支持有关）；`/ru <user> /rp <pass>` 凭据变体仍待密码（其 `/it` 语义落用户交互会话，预期等价①）

### #19 **自动化 agent 工具编排场景：进程树随调用边界被回收，`-KeepAlive` 保活不成立**

- **触发条件**：经 agent 工具（如 WorkBuddy Bash/PowerShell 调用 `launch.ps1`）启动主 exe 与监督进程
- **影响**：调用结束父会话级联终止整棵进程树（含 `CreateProcess BREAKAWAY` 的"已脱离 job"子进程），监督进程与主 exe 均在下一调用前消失；`keepalive.log` 无任何 `MISS`/`RELAUNCH`，RELAUNCH 无法在工具内触发——实测杀主 exe 后无人兜底拉起
- **规避 / 状态**：**规避（本场景）**：保活须用 `schtasks` 计划任务把主 exe + 监督进程注册为独立 session（脱离 agent 工具会话）；或在该场景只做"拉起→即用→当次用完"的短生命周期使用，不依赖跨调用存活。该限制**仅限 agent 工具编排**——用户独立 PowerShell 窗口/桌面手动启动不受此约束（#17/#18 的 RELAUNCH 实测在独立终端成立）。**验收纪律**：RELAUNCH / 跨调用存活类断言**禁止**在 agent 工具场景验证，须在用户独立终端实测，否则会产出"RELAUNCH 未触发"的伪失败

### #20 **`evidence.export` 缺 `format:"json"`（B2）**

- **触发条件**：~~sec-workflow `evidence_recheck.py` 已解耦为吃通用 JSON，但 `evidence.export` 仅 `fp\
- **影响**：curl` 文本形态~~ | ~~证据漂移对账需手搓 JSON 或退用 fp.txt~~
- **规避 / 状态**：**已修复（2026-10-13）**：二进制实装 `format:"json"`，产出 `{items:[{reqId,reqHash,respSha256,fpLine}]}` 直接喂 `evidence_recheck.py`（实测 27 条 req# 解析通过、exit 0）；`fp`/`curl` 回归不破，`piiRedacted` 恒 0（条目不含体）

### #21 **mitmproxy 在本机（Windows + 高丢包链路）的三个实测坑**

- **触发条件**：跑 fingerprint_bypass_playbook 链路时
- **影响**：① 启动期版本更新检查在差网络下挂死——`mitmdump` 进程存在但**不监听端口**；② curl（Windows schannel）经 MITM 访问 HTTPS 报 `CRYPT_E_NO_REVOCATION_CHECK`（对 mitm 自签 CA 的吊销检查失败）；③ 默认 h2-capable MITM 上游在丢包链路上协商不稳、navigate 恒 timeout
- **规避 / 状态**：① 启动必带 `--set check_updates=false`，并以 `Get-NetTCPConnection -LocalPort <p> -State Listen` 确认监听；② curl 自检加 `--ssl-no-revoke`（浏览器侧用 `cert.setIgnoreErrors`，不受影响）；③ 降级 `--set http2=false`（副作用：回显 `http_version` 变 HTTP/1.1，指纹判定豁免 h2 条款、只看 ja4）；三坑均已固化进 [fingerprint_bypass_playbook.md](fingerprint_bypass_playbook.md) 失败排查表

### #22 **navigate 未完成时页面 body 停在部分加载态（读到 1024/2048 截断体）**

- **触发条件**：高丢包链路上 `browser.navigate` 返回 `state:failed/timeout`（大响应外站更易触发）；截断在**浏览器网络路径**，curl 同目标拿全量
- **影响**：`innerText` 停在缓冲边界（实测 1024、二轮观察 2048），JSON 类回显 `JSON.parse` 报 `Unexpected end of JSON input at char N`；**tls 段在响应尾部，截断即读不到**——指纹基线取证若撞上失败态会误判"直连路径 2048 硬截断"
- **规避 / 状态**：**实测修正（2026-10-12）**：非直连路径专属——`state:complete` 时直连同样完整（两次实测 10656/10976 字节）；截断只发生在未完成态。**读取纪律**：读大响应回显前先断言 `innerText.length` 或试 `JSON.parse`，失败即按失败态处理——重试 navigate 至 `state:complete` 再取（代理路径同规则）；基线 ja4 取不到时禁止拿截断体下结论

### #23 **`whitebox.map` 传全 URL 时路由匹配静默失败**

- **触发条件**：~~`request.url` 带 scheme+host 时 `NormalizeRoute` 不剥离主机部分，与索引路由前缀匹配不上~~
- **影响**：~~返回 `file:""`/`line:0`，白盒定位静默降级~~
- **规避 / 状态**：**已修复（2026-10-13）**：`Map` 增 `StripSchemeHost` 剥 scheme+host 后再 `NormalizeRoute`，全 URL 与路径两种传法 file/line/callChain 三项一致（fixture 实测 route→param→sql 四级全中）；path-only 传法回归不变

### #24 **本机 refused 信号恒 ~2s 延迟，navigate 预检 1.5s/次会误判 timeout**

- **触发条件**：关端口连接（loopback/LAN/WSL 转发口均如此，2026-10-13 六测全中 ~2.0s）；SO_LINGER=0 诱饵产的是 **reset**（连接成功后 RST），预检只认 `ConnectionRefused`，reset 不归 refused
- **影响**：`browser.navigate` 对真关端口 3 次预检全超时 → `verdict=transient_failure`（应重试），与真实 refused（不可重试）语义相反；故障注入台账若依赖 navigate 诊断做 refused 判定会误分类
- **规避 / 状态**：**出路（2026-10-13 P1-c 已交付）**：新增 `agent.connect {host,port,timeoutMs?=5000}` 独立探测，宽松超时下 refused 稳定归类（实测 ~2012ms 回 `verdict=refused`）；取证纪律=先 `agent.connect` 定性（refused/timeout/open），再决定 navigate 重试策略；navigate 预检语义保持不变（1.5s 快速失败是设计取舍）。候选注入点结论：①WSL2 转发口 127.0.0.1:18888 关端口=refused（可用）③SO_LINGER 诱饵=reset 非 refused（不可用于 refused 归类）

### #25 **项目硬隔离是 opt-in：agentId 是参数声明而非连接身份，未打戳资源不受校验**

- **触发条件**：HTTP POST 无连接态，`agentId` 由调用方自报（非服务端绑定）；`project.create` 前已存在的标签/任务/会话、或不带 `agentId` 创建的资源，均无 projectId 戳
- **影响**：越界防护只覆盖「带 agentId 的调用 × 已打戳资源」——伪造他人 agentId 或操作未打戳资源不被拒（隔离防误用不防恶意）；**中央预分发校验（2026-10-14 收口）已覆盖全部带 tabId/taskId 的方法**（navigate/eval/click/packet.intercept.* 等），`agent.*`/`project.*`/`rpc.*` 控制面豁免
- **规避 / 状态**：**纪律（2026-10-13 交付口径）**：①多 agent 并发时各 agent **必须**先 `project.create` 再开工（创建后 newTab 自动打戳，勿在 create 前攒标签）；②每个 agent 的提示词里固定自己的 agentId 并全程携带；③该隔离定位是并发防串轮/防误操作，非安全边界——同一台机器上能连 8890 的调用方可互发任意 agentId。实测矩阵：36/36（隔离主矩阵）+ 13/13（中央校验收口）

### #29 **O1 拆分后 AgentActions 为 17 个 partial 文件**

- **触发条件**：结构整理（2026-10-14 优化轮 O1）：主文件仅 fields+ctor+嵌套类型+Economy；方法按域在 `AgentActions.{Core,Tabs,Browser,DevTools,Interact,Packets,Intercept,Tasks,Projects,Cookies,Sessions,Repeater,Extract,Macro,WsProxy,Sources,Misc}.cs`
- **影响**：增量编译只重编变更域文件；合并冲突面变小
- **规避 / 状态**：**已交付并验收（2026-10-14）**：构建 0 error；隔离回归 13/13；主回归 17/17；O 优化冒烟 10/10（含池回收 newTab/closeTab 往返）。RPC 签名/路由未变。备份 `AgentActions.cs.bak-o1`

### #30 **O3 标签回收池仅 headless 默认启用**

- **触发条件**：`--headless` 时 `CefHost.TabPoolMax=3`；窗口模式 TabPoolMax=0（旧行为）
- **影响**：关 tab 后 form+browser 入池（Hide+about:blank，不重父级化——避开历史 libcef AV）；newTab 优先出池复用 renderer
- **规避 / 状态**：Cookie/Storage 走全局 jar/全局 context，复用不破隔离语义（已跑隔离回归）。禁用：不设 TabPoolMax 或窗口模式。验收：newTab×4→close×3→reopen×2 不崩、status 正常

### #31 **O5 getDom 缓存为 opt-in（useCache:true）**

- **触发条件**：默认 false=每次 CEF 拉取（旧行为）；true=同 tab+同参数+地址未变 ±1.5s TTL 直接回缓存
- **影响**：高频同页 getDom 第二次显著更快；地址变化立即失效
- **规避 / 状态**：参数已登记 MethodCatalog；导航后 Address 变化自动踢缓存键

### #32 **O7 eager 导航默认超时 5s**

- **触发条件**：`navigate {eager:true}` 或 `waitUntil:"eager"|"domcontentloaded"` 时默认 timeoutMs=5000（仍可显式覆盖）；未传维持 15000
- **影响**：慢站 eager 可能 state:timeout——按 finalUrl 复核
- **规避 / 状态**：opt-in；MethodCatalog 已注

### #33 **O4 per-tab 环形上限默认关闭**

- **触发条件**：`PacketStore.PerTabMaxPackets` 静态，默认 0=仅全局 MaxPackets=1500
- **影响**：多标签长会话可设 per-tab 上限防单标签挤占
- **规避 / 状态**：未暴露 RPC（进程内静态）；全局滚动已存在

### #34 **O9 锁粒度 per-project 未做**

- **触发条件**：全局 `_tasks`/`_tabManager`/`_router` 共享锁仍在
- **影响**：多 agent 极高并发下锁竞争理论上限
- **规避 / 状态**：**分析后推迟**：改动面大、回归成本高、当前 36/36+13/13 无死锁实测；分发 switch 非瓶颈（known）

### #35 **~~**O6 launch.ps1 -Warmup 未落地**~~ **（已落地 2026-10-14 第二轮）****

- **触发条件**：launch.ps1 位于 `.opencode/skills/secbrowser-agent/` 与 `.workbuddy/skills/secbrowser-agent/`（两份 sha256 一致）
- **影响**：原状态：无启动预热，首个 newTab 才占首 renderer
- **规避 / 状态**：**已交付**：launch.ps1 增 `-Warmup`（主启动/KeepAlive relaunch/headless 回退三处透传 `--Warmup`）；exe 侧 `--Warmup` 批量建 2 个 about:blank 闲标签入池（防自回收，boot.log `warmup created=2 pooled=2 poolCount=2`），见 #39

### #36 **O11 WsMitmProxy 上游改进程级共享 HttpClient + 整链真异步**

- **触发条件**：`ForwardHttpAsync` 用静态 `SharedUpstream`（SocketsHttpHandler：UseCookies=false、池寿命 10min、MaxConnectionsPerServer=64）；`HandleClient` 改 fire-and-forget `HandleClientAsync`，收尾仍关客户端 socket（一请求一客户端连接语义不变）
- **影响**：代理转发不再 `.GetAwaiter().GetResult()` 阻塞；上游 keep-alive 复用——accept_o11：15 连发 TIME_WAIT delta=0、avg≈1ms、15/15 200
- **规避 / 状态**：O17 一并交付：转发失败必 `LogService.Error`+502（实测裸 socket 打死端口 → 502 + 日志行）；CopyStream 仅非预期异常记日志、正常断连静默；RPC 契约不变

### #37 **O15 截图并发闸门 `ScreenshotGate=3`（SemaphoreSlim）**

- **触发条件**：`ScreenshotAsync` 在权限/tab/headless 早退之后 `WaitAsync` 闸门，主体抽为 `ScreenshotBodyAsync`（headless 早退在闸门前，返回完全不变）
- **影响**：多 agent 同时截图最多 3 路并行（压 GDI/LOH 与线程池双压）
- **规避 / 状态**：headless 实测仅结构化 `SCREENSHOT_HEADLESS_UNSUPPORTED` 不挂（闸门实义在窗口模式）；O15 的区域裁剪/LOH 显式控制未加（clip 参数已存在，避免改契约）

### #38 **O16 零散 `new Regex` 全部进 RegexCache（新增 matchTimeout 重载）**

- **触发条件**：Core:343（Compiled）、Browser:352、Extract:159、PacketStore:89 改 `RegexCache.Get`；超时进缓存键（`Get(pattern, options, matchTimeout)`）
- **影响**：src 内 `new Regex` 仅剩 RegexCache.cs 内部与注释（grep 验收 PASS）；非法正则仍抛 ArgumentException、文案不变
- **规避 / 状态**：缓存无淘汰（键=pattern/options/timeout，进程内模式数有限）；带超时调用点语义保留（PacketStore 150ms、Browser 1s 校验）

### #39 **O18 `--Warmup` 启动预热 + launch.ps1 `-Warmup`（O6 收口）**

- **触发条件**：opt-in：CEF 就绪后**批量建** 2 个 about:blank 闲标签再**批量入池**（先建后入防"边建边被取走"的自回收）；GUI 模式遇 `--Warmup` 自动 TabPoolMax=3；boot.log `step=warmup created=2 pooled=2 poolCount=2`
- **影响**：首个 `browser.newTab` 直接命中池（boot.log `step=tab_pool hit`，实测首 newTab 83–503ms）；不传参行为完全不变
- **规避 / 状态**：CreateBrowser 增 `tab_pool hit/miss` 追踪（TabPoolMax>0 才记 miss）；IDOR A/B 双标签对测含在隔离 18/18

### #40 **Chromium 对 loopback 隐式绕过代理（pre-existing，O11 验收口径）**

- **触发条件**：`ws.mitm.setEnabled` 设 fixed_servers 但不代理 127.0.0.1/localhost（Chromium 内建）；netstat 实测：mitm 开启期间 5 次导航 :18999 无新连接、:8777 直连 TIME_WAIT +15
- **影响**：ws.mitm 看不到 loopback 目标流量（远端靶机不受影响）；CEF 导航打不通的"死端口"也不会产生转发失败日志
- **规避 / 状态**：O11/O17 验收改走**代理裸 socket**（accept_o11 8/8：happy 200、502+日志、TIME_WAIT delta=0）；若要 loopback 过代理须 `bypass_list:"<-loopback>"`——行为变更，本轮未做

### #41 **run_regression `post_default.packetList_empty` 结构性失败（不在 round2 枚举门内）**

- **触发条件**：启动首标签硬编码 `http://127.0.0.1/pikachu`（MainWindow.xaml.cs:280），靶场存活时冷启动即录 ~24 包（favicon/ace 等）
- **影响**：该 phase 恒 FAIL → run_regression exit=1；round2 门枚举=gen_default/gen_persist/post_persist/live+隔离（实测 3/3、5/5、7/7、13/13、18/18 全绿）
- **规避 / 状态**：harness `start_sb` 已加 `--no-restore`（去会话恢复叠加污染，known-issues #15 口径）；启动 URL 决策/启动后清包属产品行为，scope 外未动。**2026-10-17 复测翻转注记**：清空代理 env 后第 10 轮回归实测 `post_default.packetList_empty` **PASS（len=0）**——与 2026-10-16 的 `len=1` FAIL 对照，证明其**非"恒 FAIL"而是环境抖动**（冷启动首标签 `http://127.0.0.1/pikachu` 保活窗口内是否已录 favicon/ace 取决于靶场响应时序）。判读纪律：该 phase 结果按实测，不预设恒 FAIL

### #42 **race.distributed 8 路并发偶发 status:0（ReplayEngine 自路径同现，pre-existing）**

- **触发条件**：单线程 socketserver 测试服下 self/worker 两组均间歇 fast-error（1–3ms 连接错）+ 偶发 30s 超时；换 ThreadingTCPServer 后 worker 组清零、self 组仍偶发
- **影响**：**O12 回环传输（RaceLoopbackHttp）从未组级失败**（无 count:0+error 组）；O12 判定稳定（race_probe 3/3 传输 OK）
- **规避 / 状态**：复现须用线程化测试服（8777/8778 已升级 ThreadingTCPServer）；产品侧 ReplayEngine 本轮未动，偶发不归 O12

### #43 **O19 LogService 后台批写：失败批次先出队、硬杀最多丢 200ms 窗口**

- **触发条件**：flush 线程先 `TryDequeue` 批次再写盘，`StreamWriter.Write/Flush` 抛异常（磁盘满/权限）时该批已出队即丢；进程被硬杀时队列中 ≤200ms 的条目未落盘
- **影响**：磁盘异常期日志缺失；正常退出无损（关窗 `LogService.Drain` + `AppDomain.ProcessExit` 双排空）
- **规避 / 状态**：与旧同步路径「写失败静默」语义一致（失败单位变批次）；`EntryLogged` 仍逐条在调用线程同步触发（当前代码库无订阅者，事件保留）；**`repeater.send` 无 per-call 日志**（历史行为，日志压测勿假设——O19 验收用 `packet.intercept.setEnabled` 每调用 1 行）

### #44 **O21 crash-dump 幂等：移除「每开标签重注册置顶」语义**

- **触发条件**：`Install()` 以 `Interlocked` 守卫仅首次 `RegisterCrashDump`（注册失败回退 0 允许后续调用重试）；`CefHost.cs:304` 每标签调用被守卫吸收
- **影响**：不再随开标签数叠加 VEH、不再随时间戳换 dump 路径；「Cef.Initialize 之后入链（排 crashpad 前）」由首次注册时序保证
- **规避 / 状态**：验收：启动日志仅 1 行 installed（开 5 标签后仍 1 行）；独立进程 AV 自测 0xc0000005 → minidump 落盘（crashdump.dll 功能不退化）

### #45 **O20：RunOnCefThread 单 STA 串行（结构性，本轮不改）**

- **触发条件**：`CefHost.cs:362-412` 所有 CEF 动作经 `_hostForm.Invoke/BeginInvoke` 落到单条 STA 消息泵线程（`_cefThread`，ApartmentState.STA，`Application.Run(_hostForm)`）
- **影响**：高并发多标签 navigate/screenshot/CDP 调用在泵上排队（队头阻塞）
- **规避 / 状态**：受 WinForms STA 约束属结构性限制；若后续剥离纯 CDP（非 UI 控件）调用须隔离冒烟+像素一致性验证，本轮记录结论不做

### #46 **O15-残：chrome:true 整窗 `Bitmap` LOH 未做（P3 不阻塞交付）** ~~（已收口）~~

- **触发条件**：~~`AgentActions.Browser.cs` chrome 分支每次 `new Bitmap(w,h)` 全窗口位图（LOH）+ `MemoryStream` 中间副本~~
- **影响**：~~大窗口时 LOH 碎片/GC 压力~~
- **规避 / 状态**：**已收口（2026-10-15 plan轮，commit e62ed03）**：审计推翻「未 Dispose」假设（using 纪律本就正确）；真实剩余=每次 new 的 LOH churn → `Core/Interop/BitmapPool.cs`（(w,h) 精确分桶 ×3、整幅覆写契约、useable=false 即 Dispose），chrome 整窗（`Browser.cs`）+ DevTools 合成画布（`DevTools.cs:227`）双点接入。原「跨线程复用风险」由精确分桶+全幅覆写前提规避；CDP clip 仍无法替代 chrome 截图（语义差异不变）

### #47 **JSON-RPC over WebSocket 传输层实际不可用（pre-existing，round4 实测定性）**

- **触发条件**：裸 socket 标准升级头 → `HandleWebSocket`（`AgentServer.cs:1109-1135`）正常回 `101 Switching Protocols` + 正确 accept key；但 `response.Close()` 后托管 HttpListener 回到 HTTP 请求解析——客户端首个 WS 帧被判非法请求，服务端回 **`HTTP/1.1 400 Bad Request`**（纯 HTTP 文本，非 WS 帧）；同时 `ctx.Request.InputStream`（:1133）读不到后续字节，`WebSocketLoop(Async)` 首读即 0 → `break` 静默退出（日志无 `WebSocket loop error`）
- **影响**：api.md 顶部曾宣称 `ws://127.0.0.1:8890/...` 支持——该通道实为**假支持**：任何 ws 客户端在握手后第一帧即失效
- **规避 / 状态**：**一律使用 HTTP POST**（全功能、round4 后含 async 分发）。修复需 listener 级改造（raw `TcpListener` 自解析升级 / Kestrel 等，托管 HttpListener 无连接劫持 API），超出优化轮红线（协议/架构不动）本轮**未做**；round4 O22 的 async 化未触碰 :1109-1135 任何行（仅 :1134 目标改名），400 行为与历史二进制一致。复测法：accept_r4 WS 段（握手→发帧→见 400 即本条命中）

### #48 **`session.export`/`session.import` 的 `path` 参数是目录漂移（pre-existing）**

- **触发条件**：MethodCatalog 登记 `session.export {path?}` / `session.import {path}`，实现 `SessionExport`（`AgentActions.Sessions.cs:36-37`）只回 JSON 不落盘；`SessionImport`（:96-97）只吃**内联** `cookies[]`/`storage{}`——传 `path` 不报错也无效，文件不存在同样返回 `ok:true`（静默走空分支）
- **影响**：按 `path` 语义写脚本会拿不到文件、误以为已导入
- **规避 / 状态**：round4 红线（契约不变）未改：**export 取 result JSON 自行落盘**；导入用内联 cookies 或命名会话 `session.save/load`（O24 真克隆位点 :46/:69，accept_r4 实测 save→load→list→remove 全绿）；历史 `.bak-o1:7661` 同实现，非本轮引入

### #49 **`macro.run {name}` 直通未实现（pre-existing catalog 漂移）**

- **触发条件**：catalog 提示"已存宏名则走 macro.runSaved"（`MethodCatalog.cs:194`），但 `MacroRun`（`AgentActions.Macro.cs:36-46`）无 name 分支，缺 `spec.steps` 即抛 `缺少 spec.steps` → `PARAM_MISSING(-32602)`；旧 monolith `AgentActions.cs.bak-o1:10002` 同样
- **影响**：按提示传 `{name}` 调 `macro.run` 会报参数错
- **规避 / 状态**：**用 `macro.runSaved {name}`**；`macro.run` 只吃内联 `spec`（accept_r4 双路径实测）；契约红线未改，仅记录

### #50 **O24 两处判定证伪：`JsonNode.Parse(outcome.Value)` 是必要的**

- **触发条件**：任务书列 `AgentActions.Interact.cs:1111` / `AgentActions.Extract.cs:173` 为"序列化往返反模式"，实读 `CdpEvalOutcome.Value` 类型是 **`string?`**（CDP Runtime.evaluate 的文本回显）——必须 Parse 才成节点
- **影响**：若误改 `as JsonObject` 会恒 null 断裂 click/fill/extract 主路径
- **规避 / 状态**：**不改（证伪）**；O24 落地范围=Sessions:46/69、MacroEngine:37/473、Repeater:413/1528/1857-58 共 7 站点（DeepClone / `JsonSerializer.SerializeToNode`），accept_r4 逐路径实测

### #51 **O39 部分证伪 + O36/O40/O41 不做（round4 逐项实读结论）** ~~（O36/O40/O41 已翻转落地）~~

- **触发条件**：O39：仅 `Error()` 收养 `SerializeToNode(data)` 为 dataObj（省逐键 DeepClone）落地；其余 4 处不动——`:236` BuildDiagnostics 需保 DeepClone（base 优先序不同不能收养）、`:510`/`MacroEngine:483` 必须 clone（**JsonNode 单父约束**：赋值给已挂父节点的实例会抛，且 InterpolateStrings 原地变异需隔离）。~~O36/O40/O41 不做原因（下方处置列）已被用户「两文档全部项目都要做」指令翻转~~
- **影响**：~~改动收益≈0 或引入单父约束异常/索引一致性风险~~
- **规避 / 状态**：O39-证伪部分维持有效；**O36/O40/O41 已落地（2026-10-15 plan轮，commit 696217f）**：O36=`_heldByTab` 索引+`SnapshotByTab`（四点维护）；O40=`IndexAsync`/`MapAsync`（锁外 await）+AgentServer:421-422 臂 await；O41=长度拆分单次 Contains（真值等价）。隔离 18/18+回归绿实证

### #53 **`evidence.export` json 条目缺 `method` 字段（下游门禁需要）**

- **触发条件**：`format:"json"` 的 items 仅 `{reqId,reqHash,respSha256,fpLine,failed}`——`fpLine` 形态 `curl "<url>" → <status> req#N reqhash:hex` **不显示方法**，items 亦无 `method`
- **影响**：`sec-workflow` 的台账门禁 E19 要核对「写端点格结论的指纹确实来自写请求」。`reqHash` 本身= `SHA256(METHOD+\n+URL+\n+body)`，方法**已绑进哈希**，但下游拿不到明文方法 → 同 URL 的一条 GET 指纹可填进该 URL 的 DELETE 格而字符层面无从判别（D3/E13 只对 URL）。当前 E19 只能做「结论格须自述方法 + 指纹复用矛盾检测」的降级版
- **规避 / 状态**：**已修复（2026-10-24 复核）**：`evidence.export {format:"json"}` 的 items keys 实测 = `['failed','fpLine','method','reqHash','reqId','respSha256','session']`，`reqId=1 method=GET`、`reqId=2 method=POST`——`method` 已写入条目（代码：`PacketService.EvidenceExportJson`）。E19 现按条目 `method` 硬核对 `reqHash`。原「建议补」已落地，本条不再需要下游兜底。（判据 2026-10-24 由 verify_references R6 自动对账。）

### #54 **`evidence.export` 的 `path` 参数不落盘**

- **触发条件**：传入相对或绝对 `path` 均**不产生磁盘文件**，但返回 `{"ok":true,"count":N,"items":[...]}`（items 完整）。干净对照实验：先删目标文件（`before exists=False`）→ `evidence.export {format:"json",path:"evidence_x.json"}` 返回 `ok=True count=26` → `after exists=False size=0`。进程工作目录（`publish/SecBrowser`、`AppData/Local/SecBrowser`）均无产出
- **影响**：按 api.md 语义写"导出即落盘"的流程会**以为证据已存而实际零文件**——台账写入数十处指纹后证据文件根本不存在，且无门禁检查"被引用证据文件是否存在"（E13 在无导出时仅 WARN）
- **规避 / 状态**：**已修复（2026-10-24 复核）**：`path` 真落盘——实测 `ok=True writtenTo='C:/tmp/_ev_path_test.json'` 且文件确实生成（139 字节）；写入实现为 `File.WriteAllText(path, ..., UTF8Encoding(true))`（UTF-8 BOM，匹配台账 utf-8-sig 读取口径），失败时**显式返回** `writtenTo:null` + `warn`（不静默 ok）。代码：`PacketService.EvidenceExportJson`。原「规避：自行落盘」保留但降级为**防御性冗余**（`path` 依赖进程对目标路径可写；无权限时回 `warn` 而非静默），不再是「必须这么做」。

### #55 **`req#` 跨实例复用**

- **触发条件**：每次实例启动后 `req#` 从 1（或从上次残留包数）续编，**同一 `req#N` 在不同运行指向完全不同请求**。实测：`req#25` 在主采集=ipgkms 根、在头部重采=ipgkms 根（同）、但 `req#29` 在主采集=`/cas/login?service=http://ipgkms…`、在头部重采=**dcs 根**
- **影响**：跨轮按 `req#N` 引用会**串台**：硬编码 `packetDetail {id:29}` 会取到非本资产请求的响应头，脚本"成功"返回、内容真实、结论错误（现场复现：dcs 的响应头被错标成 ipgpassport）。`req#N reqhash:X` 只在**同一导出文件内**自洽
- **根因**：`req#` 曾是**进程内**计数器，进程重启即从 1 重来，编号在实例之间没有可比性。
- **已修复（2026-10-24）**：主手段是**计数器跨进程单调**——编号落在 `%LOCALAPPDATA%\SecBrowser\issue-seq.json`（`IssueSequence`），新实例启动时接着上次的最大号续编（实测：实例 A 采到 `req#5` 退出 → 实例 B 首包 `req#6`）。编号因此全局唯一，「同号指向不同请求」的根因消失。
- **纪律（保留，降级为补充手段）**：计数器单调只保证「不同运行不撞号」，**不**保证「编号可跨文件引用」。所以仍需：① 取证一律用**返回值里的 `reqId`**，禁止硬编码；② 采集后**立即导出并冻结**（配合 #54 自行落盘），跨轮引用同一导出；③ 台账与证据文件按会话绑定（见建议 `sessionId`）。
- **剩余风险**：① `issue-seq.json` 被删/损坏时会退回从 1 起编，旧导出里的 `req#N` 会与新实例撞号；② `evidence.export` 仍不带 `sessionId`，跨会话引用不会被机器拦下。
### #56 **实例随启动命令结束约 1 分钟内静默死亡（`breakaway=False`）**

- **触发条件**：`launch.ps1` 输出 `READY pid=N port=8890` 后，**启动它的命令结束约 1 分钟内** agent 进程必死：`detached start pid=… breakaway=False`——子进程未脱离父作业对象，随宿主会话终止。当日日志**无任何错误**、崩溃转储目录最新仅到 9/12 → 非原生崩溃
- **影响**："启动一次 → 后续每步发 RPC"的常规模式不可用；本轮首轮因此**丢失 `req#1–41` 全部证据**（崩溃后 packetCount 归零）
- **根因**：父进程所在的 Windows Job 对象**不允许 breakaway**，`CreateProcess` 带 breakaway 标志被拒后只能退化为同 Job 子进程，随宿主任 Job 一起被回收。这是宿主（调用方 shell / CI runner / 计划任务）的 Job 配置决定的，**agent 侧无法自修**——同一份二进制换一个允许 breakaway 的宿主即可常驻。
- **规避（仍有效）**：把 **「启动 agent → 采集 → `evidence.export`」塞进同一条命令**内串行执行（实例在采集期间始终存活）。
- **已缓解（2026-10-24）＝可感知，不是消除**：以前降级只写进 `launch.ps1` 的输出，agent 自己不知道，`agent.health` 照常回 `ok:true`，调用方没有任何信号。现在 `-Detach`/`-KeepAlive` 时 `launch.ps1` 会把降级暴露出来（`DEGRADED_NO_BREAKAWAY`），并给子进程设 `SECBROWSER_SUPERVISED`，`agent.health` 回显 `supervised` / `expectedLifetimeSec`。**正确用法：先读 `agent.health.supervised`——为 `false` 就表示本实例随启动命令死亡，不要跨命令复用。**
- **剩余风险**：降级仍然发生（实例照样会死），只是从「静默」变成「可感知」。若调用方忽略 `supervised` 仍按「启动一次、后续逐步 RPC」使用，丢证据的方式与修复前完全一样。彻底解法在宿主侧（允许 breakaway 的 Job，或独立 Windows 作业 + keepalive），不在本 skill 内。
### #52 **O22 实现取舍：`ListenLoop` 保留同步 `GetContext()`**

- **触发条件**：任务书目标建议 `await GetContextAsync()`；实现保留阻塞取请求——`ListenLoop` 跑在**专属后台线程**（非线程池），`GetContext` 阻塞零成本，改 async 零收益；池耗尽真因是「每请求一个池线程同步等 RPC 完成」，已由 `Execute→ExecuteAsync`（69 臂 `await`）、`HandleContext→HandleContextAsync`（POST 分支 fire-and-forget）、`DispatchJsonRpc→DispatchJsonRpcAsync` 消除
- **影响**：无（storm 实测 200 并发 `sequence.run` wall 52.3s→2.5s、p50 2.1s、200/200）
- **规避 / 状态**：交付口径：O22=分发链 async 化（不含 ListenLoop 收取环节）；`WebSocketLoop` 包装为 `WebSocketLoopAsync` 自解包（受 #47 传输层限制，WS 实际不可达不影响本条）

### #57 **headless 不再嵌入 hwnd + 关 tab 清理补齐（2026-10-15 plan轮行为记录）**

- **触发条件**：① `MainWindow.EmbedTab` 在 `CefHost.Headless` 下直接返回（windowless OSR 无可见窗口；启动链 `Task.Delay(4000)` 硬等同步改为句柄就绪轮询）——headless READY 8.44s→1.7s；② tab 关闭清理补齐：`InterceptRouter.RemoveChannel` 原只清通道、现补 `_global.DropByTab(tabId)`（已关 tab 的全局挂起拦截项立即 Drop，释放 CEF callback）；GUI 手动关 tab（`BrowserTabs_TabCloseRequested`）原两条清理全缺、现与 Agent 关闭路径对齐（含 `_wsClients` 等 per-tab 状态释放）
- **影响**：当前无任何 RPC 依赖 IsEmbedded/hwnd 嵌入（隔离 18/18+回归绿+storm 200/200 实证）；未来若加依赖嵌入的 RPC 须区分 headless。手动关 tab 后其全局挂起拦截项从 `packet.intercept.list` 消失（原泄漏式滞留）——语义=按 tab 清理，与 Agent 关闭路径一致
- **规避 / 状态**：行为契约记录；窗口模式嵌入路径不变。泄漏修复面：`_wsClients`（DevTools WS 客户端只增不减）、`_stealth*`/`_dt*` per-tab 簿记随关 tab 释放（commit 4aee6e0）

### #58 **PowerShell 5.1 调原生 exe 时内嵌双引号被剥离（测试工具陷阱，非产品缺陷）**

- **触发条件**：PS 5.1（非 pwsh 7）调用原生可执行文件（`curl.exe` 等）时，参数字符串中**内嵌的双引号被 CRT 参数解析吞掉**：`curl -d '{"jsonrpc":"2.0",...}'` 实际传给 exe 的 payload 丢失内部引号 → 服务端收到非法 JSON（400/PARSE_ERROR）。另：PS 5.1 hashtable 字面量用 `=` 而非 `:`（`@{script="..."}`）
- **影响**：手工验收用 curl 内联 JSON 一律失败，易误判为服务端/协议缺陷（第 10 轮 WS 冒烟初测曾因此卡顿、虚报 recv=0）
- **规避 / 状态**：**规避（已验证）**：body 落盘后 `curl --data-binary @file`；或改走 `Invoke-RestMethod -Body (@{...} \| ConvertTo-Json)`（PS 对象→JSON 不经原生参数层）。脚本一律用 `ConvertTo-Json -Compress` 组装，勿手拼内联 JSON

### #59 **WS 代理/握手链路 5 处既有缺陷（pre-existing，2026-10-17 冒烟发现并修复）**

- **触发条件**：① `MiniWsServer.ReadFrameAsync` 同步 `ReadByte` 读帧头在异步中继链里钉住线程池线程 → upstream→client 的 IOCP 续体排不到线程，响应假死至客户端断开才处理（实测 12s）；② `HandleWsMitmAsync` 对客户端 `http://` 目标直接 `ConnectAsync(Uri)` 抛 `ArgumentException`（需 ws/wss）；③ 手写 101 经 HttpListener 序列化**静默丢弃 `Connection: Upgrade`**（restricted header）→ 严格客户端（.NET ClientWebSocket）拒连；④ `Stop()` 在 `_gate` 内 `foreach(_held){TrySetResult}` 续体重入改集合 → `Collection was modified`；⑤ 中继两处静默 `catch {}`（无痕）
- **影响**：经 `127.0.0.1:8892` 代理发起 WS 会话时帧中继 `recv=0`、或假回 101 后即断、或 12s 假死、或 Stop 抛异常；此前 `ws.mitm` 的 WS 能力实为不可用（与 #47 HTTP-over-WS 假支持互补）
- **规避 / 状态**：**已修复（2026-10-17，commit ac583ac）**：`BuildWsUri` 目标归一（http→ws/https→wss/origin-form 走 Host）+ **上游先连再回 101**（失败回 502 不假升级）+ 子协议转发；`AcceptWebSocketAsync` 官方握手 + BCL `ReceiveAsync/SendAsync` 帧循环（根治"一读一帧"分片丢弃）；帧头/掩码/负载全异步 `ReadExactAsync`；`Stop` 锁外快照释放 + `HoldAsync` 停止后不再挂起；relay 异常留痕（逐帧日志降 Debug）。**复测**：直连 5/5（0.3s）、经代理 intercept=false 5/5、intercept=true 人工 forward 10/10 后 5/5、挂持中 Stop→held 归 0 且端口即释、agent 存活无崩溃标记

### #26 **packet store 纯内存，进程退出即全丢（无持久化）** ~~（已修复）~~

- **触发条件**：~~`PacketStore` 为 `List<PacketModel>` 内存存储（`MaxPackets` 滚动淘汰），仅 `evidence.export` 时点快照与 HAR 导出可落盘；应用无 store 恢复逻辑~~
- **影响**：~~第六轮实测：实例两度崩溃后**早期 20+ 探针证据全部作废**，被迫终版会话逐一重采；多轮长会话取证与"抓一次跑全程"假设结构性冲突~~
- **规避 / 状态**：**已修复（2026-10-14 P0-1）**：`agent.setStorePersistence {enabled, path?, bodyHashOnly?, restore?}` + `getStorePersistence`；Add() 同步 append JSONL（失败不打断入册，`writeFailures` 计数）；`restore:true` 从 JSONL 恢复包进内存（`restoredCount`）；`agent.status.storePersist` 一屏可见（关闭时不出现该键）；默认关闭零开销。**验收口径达成**：kill -9 后重启 → re-enable + restore → restoredCount≥死前条数（实测 12/12）

### #27 **大响应体单次拉取可打死 agent（无大小保护）**（已修复）

- **触发条件**：~~`ReplayEngine.ResponseBodyText` 全量入内存（`IsTextual` 外走 base64 字符串），再经 Economy 截断；`bodyMaxLen` 大值时全量字符串 + JSON 序列化直接压垮进程~~
- **影响**：~~第六轮实测：单次 `bodyMaxLen:900000` 拉 aicoach 587KB 主 bundle → RPC 当场死亡；拉取大 JS/JSON 资产是前端逆向常规动作，此坑必踩~~
- **规避 / 状态**：**已修复（2026-10-14 P0-2）**：`ReplayEngine.MaxResponseBytes` 默认 2MB（`agent.setResponseLimit`/`getResponseLimit` 可调，clamp 64KB..512MB）；超限停止读取，回 `truncated:true`+`hashScope:"truncated"`+`warn`（respSha256 基于已读部分，台账须校验 hashScope）；流式读取不让超限体进 JSON 通道。**验收**：5MB body × 2MB 上限 → truncated:true、hashScope:truncated、进程存活（实测 PASS）

### #28 **失败探针（status=0/timeout）仍生成合法 fpLine，逃过形态校验**（已修复）

- **触发条件**：~~`BuildFpLine(PacketModel p)` 无差别生成 `curl "url" → 0 req#N reqhash:...`——status=0（连接失败/超时/DNS 失败）与真实 200 响应同形态入册~~
- **影响**：~~台账可引用"看似合法实为失败"的指纹（第六轮 gitlab 内网超时探针复现）；`verify_ledger.py` E4/E10/E13 形态校验不拦 status=0 行，`evidence_recheck` D1/D2 只对 hash 不判 status~~
- **规避 / 状态**：**已修复（2026-10-14 P0-3）**：`BuildFpLine` 失败分支——`p.HasError || p.StatusCode<=0` → `curl "url" → FAILED(timeout/dns/refused) req#N`（省略 sha）；`evidence.export format:json` items 增 `failed:true` 字段；E4/D 形态校验之外的调用方判读依据。**验收**：超时探针 fpLine 含 FAILED、json items 有 failed:true（实测 PASS）；FAILED 行致 E4 FAIL 是预期行为，勿做成合法指纹形态

### #29 **受限会话下 schtasks 保活不可用，进程仍随调用边界回收**

- **触发条件**：`Register-SecBrowserKeepAlive.ps1` 通过 `schtasks /create /sc onlogon /rl highest` 把主 exe + 监督进程注册为独立 session。在带命令黑名单的执行环境里 `schtasks.exe` 会被直接拒绝启动（不是权限不足，是程序级拦截），注册失败；此时 `launch.ps1 -KeepAlive` 因父 Job 禁止 breakaway 回退 `breakaway=False`（输出 `DEGRADED_NO_BREAKAWAY`），监督进程与主 exe 仍属调用方进程树，工具调用结束即被回收。
- **影响**：跨工具调用复验 `agent.status` 得到 connection refused；下一批 RPC 全部 `URLError(10061)`。若已按「一次启动、多次调用」写代码，前一批的抓包随实例清空，`evidence.export` 再也取不回来。
- **规避 / 状态**：不依赖计划任务时，把「启动 → 采集 → `evidence.export` → 自行落盘」放进**同一条工具调用**内串行完成（分批开工，每批开头先 `agent.status` 探活，失败则同批重新拉起）；每批结束必须导出并落盘，不跨调用信任内存态。跨调用继续用 `-Headless -KeepAlive`，但把它当「批内保活」而非「跨调用持久」。

### #30 **`evidence.export {sessionId}` 在实例重启后静默漏包，制造孤儿指纹**

- **触发条件**：`agent.setSession {name}` 设会话戳后，若浏览器实例中途重启（保活重拉 / 崩溃恢复），新实例不再带该 session；后续 `repeater.send` 请求仍生成合法 `req#` 与 `fpLine`，但 `evidence.export {sessionId}` 只返回旧会话的 items，数量看似正常（多次导出均为同一批 118 条），新 req# 全部缺席。
- **影响**：台账引用的 req# 在指定导出里找不到，`evidence_recheck.py` D1 批量报「孤儿指纹」；误判为手编证据或需要重测取证，实际只是过滤口径丢失。
- **规避 / 状态**：交付前**额外导出一份不带 `sessionId` 的全量会话**（`evidence.export {format:"json"}`），与 `agent.status.evidenceCount` 核对条数，合并各轮导出再去跑 D1/D2；`--evidence` 指向合并文件或目录，不要只指向带 sessionId 的单份导出。`evidence.export` 的 `path` 参数不落盘，须从响应体 `items` 自行 `json.dump`。

### #31 **`evidence.export {since:N}` 跨会话混包，目标台账被别的项目证据污染**

- **触发条件**：多个任务共用同一实例且各自调过 `agent.setSession {name}`，但收尾导出用 `{"format":"json","since":N}` 而非 `sessionId` 过滤。`since` 只按 reqId 下界取，不按会话戳隔离，于是同一批 items 里混入其他任务的 host 与 session（实测 575 条里仅 56 条属于目标域，其余分属 7 个外部会话戳）。若中途别的任务切走 session，本任务后续 `repeater.send` 生成的包还会被打上别人的会话戳，此时改用 `sessionId` 过滤反而会漏掉自己的包。
- **影响**：`evidence.json` 直接拿去跑 `evidence_recheck.py` 会让 D1 把无关包当「未被台账引用」、D4 出现跨导出撞号风险；报告若按导出条数宣称覆盖，等于把别的项目请求算进本资产的证据量。
- **规避 / 状态**：①导出后**必须按 `fpLine` 里的 host 过滤**，只把目标域 items 落盘为台账消费的 `evidence.json`，全量原始导出另存 `raw/` 子目录（校验脚本只扫根目录 `*.json`）；②收尾前重新 `agent.setSession {name:<本轮会话>}` 再重放关键结论端点，产出同会话指纹供 SAFE 格引用；③`agent.status.currentUrl` 与 `packetCount` 无法反映会话归属，判断串轮要看导出 items 的 `session` 字段分布；④多任务并行时优先各起独立实例，共用实例仅作兜底。

## 故障注入速查（本机实测口径）

| 目标 verdict | 注入口 | 实测结果 |
|---|---|---|
| `dns_fail` | `http://definitely-not-exist-xyz-12345.invalid/` | ✅ `TARGET_UNREACHABLE` + `verdict=dns_fail` + `dnsResolved:false` |
| `transient_failure` | `http://10.255.255.1/`（TEST-NET 不应答）或 `http://127.0.0.1:1/` | ✅ `TARGET_TIMEOUT` + `attempts` 3 条 timeout + `deprecatedCode` |
| `refused` | 关闭端口 | ❌ 本机恒 timeout（见 #1），不可注入；**双栈差异**：.NET TcpClient 直连同一端口会立即 refused-rst(10061)，但那是 socket 栈行为，浏览器预检仍 timeout——端口探针结论不可外推到 navigate |
| 导航成功 | `http://127.0.0.1:8777/`（本地验收服务器） | ✅ `state=complete` |
| 跨域重定向 | `http://localhost:8777/api/cross` → `127.0.0.1:8777/login` | ✅ `redirectedCrossHost:true` |
| 假 complete 回归 | `http://127.0.0.1:8777/api/slow`（2s 慢 body） | ✅ 修复后 `finalUrl` 必为 `/api/slow` |
| 越权 403（S7 正向） | `repeater.send /api/forbid` | ✅ `blockClass=app` + hint"属漏洞证据、勿绕过" |
| WAF 403（S7 负向） | `repeater.send /api/waf403`（带 WAF 头） | ✅ `blockClass=waf` + hint 指引 sendInPage |
| 限流 429（S9 正向） | `agent.setThrottle {enabled:true}` + `repeater.send /api/limit3`（≥3 次） | ✅ 首/次 429 自动退避重试，返 `throttled:true`/`retries`/`waitedMs` |
| 限流负向（S9） | 不开 throttle 打 `/api/limit3` | ✅ 429 直回不重试（`throttled:false`，默认零回归） |
| 噪声去噪 safe（S12 正向） | `idr.compare` 打 `/api/nz` ×2（ts/uid/rand 各异） | ✅ `verdict=safe`、`sameAfterDenoise:true`、raw diff 非空 |
| 实质差异 violated（S12 正向） | `idr.compare` `/api/nz` vs `/api/form` | ✅ `verdict=violated`、`sameAfterDenoise:false` |
| stealth 挑战 hint（S10 正向） | devtools 强制 `webdriver:true` 后 `browser.navigate` WAF 挑战页 | ✅ `headlessLikelihood=high` → hint 带 stealth/sendInPage |
| stealth 低风险（S10 负向） | 原生 CEF 直导航 | ✅ `low` likelihood、无挑战 hint |

## 雷池 WAF 挑战 Cookie 是域级的，且两路基线都返回 468

- 现象: 对 `sso.51credit.com` 过完滑块后，该域根路径从 468 变为真实后端 `404 Not Found`（`Powered by Woaika-Web-Service/2.0`），但同一时刻 `www.51credit.com` / `bbs.51credit.com` 仍返回 468 挑战页；`cookie.list {"domain":"51credit.com"}` 只有 7 个 `sl-*` 挑战 Cookie，无任何业务会话 Cookie。
- 结论: `sl-session` / `sl_jwt_session` / `sl_jwt_sign` **按域下发、不跨子域**，过一次验证 ≠ 全站可达；每个需要测的子域都要单独过人机校验，续测前逐个用 `browser.navigate` 复核 `finalUrl` 与 DOM，不要拿 A 域的验证结果外推 B 域。`repeater.send` 直连与 `browser.navigate` 对该类挑战页同返 468，两路基线无通道差异，不必换 `sendInPage` 反复试；`blockClass` 在这类 468/404 上被归入 `app` 桶是分类噪声，**不是越权 403 证据**，勿按「应用层拒绝即漏洞」落 finding。
