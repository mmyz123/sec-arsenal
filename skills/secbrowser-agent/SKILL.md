---
name: secbrowser-agent
description: 网页安全测试/渗透测试中的任何浏览器操作（导航/DOM/抓包/改包重放/拦截放行/Cookie·会话管理/IDOR·越权 A/B 对比/序列编排/CORS 探测/Intruder 模糊测试/WebSocket/HAR 等）必须使用本 skill 控制的 SecBrowser-Agent，不得改用通用 agent-browser、curl、requests、HTTP 库或手写脚本代替——那些通道没有指纹入册（fpLine/reqHash）、无改包重放与会话管理，证据不可重放、不得入台账；仅非安全场景的通用网页自动化才使用 agent-browser/xbrowser。能力覆盖：网页导航/点击/填表/DOM、JS 执行（browser.eval）、抓包与包详情、改包重放（repeater）、请求拦截与条件断点、Match & Replace、Cookie/localStorage 管理、会话导出导入/CSRF 扫描、Intruder、宏/动态令牌、WebSocket 捕获、HAR 导入导出、响应 Diff、IDOR A/B（repeater.abTest）、自动重认证、上游代理、网站源码搜索、全量标签页管理。当用户提到 SecBrowser、SecBrowser-Agent、SecBrowser、渗透浏览器、抓包、改包、拦截、重放器、Cookie、会话、CSRF、网站源代码、pikachu、Intruder、模糊测试、宏、WebSocket、代理、操作网页或需要对授权目标做网页安全测试时使用。应用默认监听 http://127.0.0.1:8890；未运行时由调用方执行本 skill 目录下 launch.ps1 拉起（三步见 §0.1 就绪快查）。在用户授权的目标上可自由测试登录/认证逻辑，不自动暂停登录页。
---
**执行契约（照 sec-workflow 执行）**：本 skill 在 `sec-workflow` 统一编排下加载（路由索引见其 §3.2 / `references/skill-registry.md`）。本 skill 不重复路由/合规/防幻觉规则——相关纪律以 `sec-workflow`「安全测试准则」与「§4 防幻觉」为准。**其中的命令/载荷/工具调用块均须原样使用，禁止擅自改动 flag/参数/工具**（确需调整须先对照 sec-workflow §3.3）。涉及落库 finding 时须对照对应专项 playbook 的 checklist / CWE·OWASP 口径，输出对齐 `sec-report` schema。本 skill 被**独立加载**（子 agent / 未经 sec-workflow 编排的独立任务）时，§0.1 就绪快查与降级禁令**同样强制生效**：探活/拉起失败必须报错并停止浏览器操作，禁止改用 curl/requests/HTTP 库/手写脚本代替（证据无指纹不得入台账）。

# SecBrowser-Agent 控制 Skill

通过 JSON-RPC 2.0 调用本机正在运行的 SecBrowser-Agent 渗透浏览器。默认监听 `http://127.0.0.1:8890/`（仅本机）。

> **结构说明**：本文档按连续章节 §0–§14 组织；全部方法签名以 [references/api.md](references/api.md) 为单一真相源。跨能力问题见 [references/known-issues.md](references/known-issues.md)；文档级变更记录见 [references/changelog.md](references/changelog.md)（按时间倒序，与 api.md 契约冲突时以 api.md 为准）。实战纪律（禁止手拼 Python、截图落盘不内联、登录态走 reconSummary 等）在首次出现处给出，后续以指针引用，不重复铺陈。

## §0 概述与执行契约

- 调用地址：`http://127.0.0.1:8890/`（HTTP POST）。WebSocket 端点 `ws://127.0.0.1:8890/ws` **传输层当前不可用**（101 可握手但首帧回 HTTP 400，托管 HttpListener 无连接劫持，见 [references/known-issues.md](references/known-issues.md) #47）——**一律 HTTP POST**。
- 请求固定格式：`{"jsonrpc":"2.0","id":递增,"method":"方法名","params":{...}}`。
- 路由/合规/防幻觉纪律以 `sec-workflow` 为准（见本文件 frontmatter 执行契约）。本 skill 只提供浏览器基础能力，不内嵌业务表单知识（漏洞盒子提交页字段图见 `vulbox-report` skill）。
- 合规边界：仅授权靶机（含本地 `http://127.0.0.1/pikachu`）使用；登录/认证测试在授权目标上自由操作，不自动暂停；拦截开启时所有请求被挂起，放行/丢弃应在用户知情下进行。

### 0.1 就绪快查（三步闭环，任何 agent 独立加载时同样生效）

1. **探活**（一行，绕代理——系统代理会把本机探测劫成 502 假死）：
   ```bash
   curl -s -m 3 --noproxy '*' -X POST http://127.0.0.1:8890/ -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"agent.status","params":{}}'
   ```
   返回含 `"result"` 即在跑；connection refused / 超时 → 步骤 2。
2. **未跑则拉起**：执行本 skill 目录下 `launch.ps1`（已带就绪轮询、幂等、绕代理；失败会输出明确原因与日志路径 `%LOCALAPPDATA%\SecBrowser\logs\`）。脚本语言调用方注意同样绕代理（Python 用 `ProxyHandler({})`，shell 用 `--noproxy '*'`）。
3. **就绪即测**：服务存在短存活窗口的历史（缓解手段见 [references/known-issues.md](references/known-issues.md) #17 与 `launch.ps1 -KeepAlive`），**不要"探活→慢慢读文档→再构造调用"**——就绪后立即发业务 RPC。

> **降级禁令（硬规则）**：探活/拉起失败必须**报错并停止该浏览器操作**，如实告知调用方；**禁止**改用 curl/requests/HTTP 库/手写脚本完成本应经 secbrowser 的操作（无 fpLine/reqHash 指纹、不可重放、违反证据门禁，台账不得采信）。

Python 最小探活示例（绕代理 + 就绪判断）：

```python
import urllib.request as u
opener = u.build_opener(u.ProxyHandler({}))  # 绕系统代理
req = u.Request("http://127.0.0.1:8890/", data=b'{"jsonrpc":"2.0","id":1,"method":"agent.status","params":{}}', headers={"Content-Type": "application/json"})
print(opener.open(req, timeout=3).read()[:120])  # 有 result 即就绪
```

## §1 调用方式与启动

### 1.1 调用方式（JSON-RPC / 封装）

HTTP POST JSON-RPC（推荐）：

```powershell
Invoke-WebRequest -Uri "http://127.0.0.1:8890/" -Method POST `
  -Body '{"jsonrpc":"2.0","id":1,"method":"agent.status","params":{}}' `
  -ContentType "application/json" -UseBasicParsing
```

**标准调用封装**：测试/验收脚本一律 dot-source [tests/Invoke-SecAgent.ps1](tests/Invoke-SecAgent.ps1)（统一 UTF-8 字节体 + 绕代理 + 超时兜底，消除 [known-issues](references/known-issues.md) #7 的中文假 FAIL）；对话内临时单发可用等价内联函数（生产脚本仍用上面的 harness）：

```powershell
function Invoke-SecAgent($m, $p = '{}') {
  $bytes = [Text.Encoding]::UTF8.GetBytes((@{ jsonrpc='2.0'; id=1; method=$m; params=(ConvertFrom-Json $p) } | ConvertTo-Json -Depth 5))
  [Text.Encoding]::UTF8.GetString((Invoke-WebRequest 'http://127.0.0.1:8890/' -Method POST -Body $bytes -ContentType 'application/json; charset=utf-8' -UseBasicParsing -Proxy $null).RawContentStream.ToArray())
}
# 用法：Invoke-SecAgent 'browser.getDom' '{}' ; Invoke-SecAgent 'repeater.send' '{"url":"...","method":"POST"}'
```

> `id` 固定为 1 即可（本机单调用场景无需递增）；多步编排由 `macro.run` 在应用侧完成，不要在对话里逐条发 RPC。

> **IWR 脚本驱动提示**：批量循环里先 `$ProgressPreference='SilentlyContinue'`，否则 `Invoke-WebRequest` 进度条刷屏并拖慢脚本；慢调用（`browser.eval {awaitPromise:true}` 最长 15s、`browser.navigate` 外链默认 15s）给 `-TimeoutSec 90` 兜底；写测试脚本落盘务必 **UTF-8 带 BOM**，否则 PowerShell 5.1 按 GBK 解码、中文断言全量失配（假 FAIL，详见 [references/known-issues.md](references/known-issues.md) #7）。

> **WebSocket 长连接已知不可用（[references/known-issues.md](references/known-issues.md) #47，2026-10-15 实测定性）**：历史「连 `ws://127.0.0.1:8890/ws` 发 JSON-RPC 文本帧」用法在托管 HttpListener 下握手后首帧即被回 HTTP 400，**不可用**；连续任务改用 HTTP POST 逐条调用（round4 分发 async 化后并发不再互相阻塞，无需长连接摊销）。

### 1.2 启动应用（launch.ps1 + 非交互会话铁律）

开工前先确认 SecBrowser-Agent 是否在运行；没有就由调用方自动启动。直接用 PowerShell 执行技能目录下的启动脚本：

```powershell
# 路径即本 SKILL 所在目录下的 launch.ps1
& "$PSScriptRoot\launch.ps1" -WaitStable 3
```

- 已运行 → 输出 `ALREADY_RUNNING`，可直接发 RPC（幂等，不会重复拉起）。
- 刚启动 → 就绪轮询（最多 40s，探活已强制绕系统代理）后输出 `READY`；失败时明确输出原因与日志路径（`%LOCALAPPDATA%\SecBrowser\logs\`）。
- **输出契约**：末行恒为一行 JSON `{"state":"READY|ALREADY_RUNNING|ALIVE_NO_RPC|READY_THEN_DIED|FAILED","pid":N,"port":8890,"headless":bool,"elapsed_sec":N}`——脚本输出一律 `Write-Output`/`Write-Error`（可用 `(& launch.ps1 *>&1 | Out-String)` 捕获解析）；`ALREADY_RUNNING` 后应立即用 `agent.health` 核对 `pid/headless/keepalive` 而不是只信退出码。
- **保活**：`launch.ps1 -KeepAlive` 额外启动监督进程（20s 周期探活，连续失败自动重新拉起，带 `--keepalive-monitor` 启动参数，日志在 skill 目录 `keepalive.log`，JSON-lines 可逐行 `ConvertFrom-Json`）——长任务/易被打断的环境建议默认带上。监督进程与主 exe 均以 CreateProcess `CREATE_BREAKAWAY_FROM_JOB` 启动，与 Windows Job 解耦（`IsProcessInJob` 在独立窗口场景实测 False）。**环境适用性分界**：① **独立 PowerShell 窗口 / 用户桌面启动**——保活照常生效，关闭启动窗口后 main exe 仍在、杀主 exe 后监督进程 ≤40s `RELAUNCH`（`keepalive.log` 留 `SUPERVISOR_START`/`RELAUNCH` 行），无需保持窗口开启；② **自动化 agent 工具编排场景（2026-10-14 SRC 第六轮实测修订）**——父会话在工具调用结束时级联回收整棵进程树：**窗口模式**启动的实例与监督进程随调用边界消失（`keepalive.log` 无 `MISS`/`RELAUNCH`）；**但 `-Headless -KeepAlive` 组合实测可跨调用存活**——headless 链路与调用边界回收路径解耦，监督进程 20s 周期 RELAUNCH 生效（实测两度崩溃后自动重拉 pid 59504/59004 成功）。**现行口径：非交互会话用 `-Headless -KeepAlive`；`launch.ps1` 检测到交互桌面时会忽略 `-Headless` 改用窗口模式（headless 下 GUI 页面区不渲染，故交互桌面必须走窗口模式），确需 windowless 时加 `-ForceHeadless`。**边界：抓包存储仍随进程清空（#26，早期证据须即时 export 落盘）、大响应体仍可打死 agent（#27，死后保活拉起）。窗口模式在此场景确需保活时，才退回 `schtasks` 计划任务方案（见 known-issues #17 末段）。监督进程幂等（重复 `-KeepAlive` 不会产生第二个监督者），headless 模式重启后保持 headless。
- **headless 兜底**：`launch.ps1 -Headless` 以 `--headless`（windowless OSR）启动——无窗口环境（服务/计划任务/非交互会话）唯一可用模式，RPC 全量可用但 `browser.screenshot` 显式返回 `SCREENSHOT_HEADLESS_UNSUPPORTED`（改用 getDom/domSearch/devtools 取证）；`-Headless` 启动失败时脚本自动降级重试一次并回显 `headless` 字段。`-NoRestore` 清 Chromium Sessions 目录防残留污染。
- **崩溃取证**：进程异常消失先看 `%LOCALAPPDATA%\SecBrowser-Agent\boot.log`（启动链路 start→cef_init→rpc_bind→ready→shutdown 全记录，缺失尾行即异常终止证据）+ WER dumps（`%LOCALAPPDATA%\SecBrowser-Agent\wer-dumps\`）+ `agent.health`（pid/uptime/packetCount），不要凭空猜竞态。
- 若提示找不到 exe，说明尚未发布：先 `dotnet publish` 到 `<USERPROFILE>\Desktop\SecBrowser\publish\SecBrowser\`。

> 原则：任何依赖该应用的任务，第一步都先跑 `launch.ps1` 确保 `READY`/`ALREADY_RUNNING`，再发 RPC（就绪即测，见 §0.1）。这样调用方全程无需人工介入即可打开并使用软件。

> **⚠️ 非交互会话兜底顺序**：非交互会话下 CEF 需要交互桌面窗口站，窗口模式可能静默退出（PID 短暂可见但 8890 不监听）。**先用 `launch.ps1 -Headless -KeepAlive -WaitStable 3` 重试**（windowless 不依赖窗口站，`READY headless:true` 即可用；脚本内也会在 ALIVE_NO_RPC 时自动降级一次）。交互桌面上不要期待 headless 渲染页面：`launch.ps1` 会自动忽略 `-Headless`（除非 `-ForceHeadless`），GUI 的页面区在 headless 下只显示模式说明、不渲染网页。只有 headless 也起不来（罕见）才请用户在桌面手动启动，起来后回复"继续"（§13 人机协作纪律：只给一句模糊指令，不指位置）。历史排查路径与取证基建见 [references/known-issues.md](references/known-issues.md) #17。

## §2 网页操作

取证/PoC 优先用 secbrowser 原生能力：`repeater.send` 发原始 HTTP 取响应体、`intruder.run` 模糊测试、`macro.run` 请求编排；`browser.*` 仅作弹窗/截图补充。批量/深度利用（拖库、目录爆破、弱口令）handoff 给网安工具（sec-toolbox 路由的 sqlmap/ffuf/hydra 等），**不要手写 Python 脚本拼 payload 或逐条重放**（红线见 §11 末尾）。

### 2.1 导航 / DOM / 先搜后读

先 `browser.navigate` 导航，再 `browser.getDom` 拿页面快照（标题/文本/输入框/链接），据此决定 `browser.click` / `browser.fill`。页面大、只想定位特定元素/token 时先 `browser.domSearch`（`keyword` 或 `regex` 二选一，只回命中片段与上下文），再决定 `getDom` 的 `root` 范围——别一上来拉 2 万字符全量 DOM。

```powershell
# 导航
# 读取 DOM → 看 url/title/text/inputs[]/links[]
# 填表 browser.fill {"selector":"#user","value":"admin","type":"text"}
# 点击 browser.click {"selector":"#submit"}
# 执行 JS browser.eval {"script":"document.cookie"}
# 复杂 JS 免 JSON 转义 browser.eval {"scriptFile":"C:/tmp/x.js"}（与 script 二选一）
```

- 先搜后读：`browser.domSearch`（keyword|regex 二选一，只回命中片段，替代拉全量 getDom 再 find）。
- 导航+抓包一跳：`browser.navigateAndCapture {"url":"...","filter":"可选","waitMs":800}` 直回命中包摘要（`matched:{count,packets:[{id,method,url,status,reqLen,respLen}]}`）与 `newPacketCount`/`redirectedCrossHost`（跨 host 落点提示登录态风险），要详情再单跳 `packetDetail {id}`。
- 渲染/SPA 保真：`browser.renderHtml` · `browser.waitForSelector` / `waitForNetworkIdle`。
- 浏览控制（补充能力，界面按钮已隐藏，仅 Agent 可调用）：`browser.back` / `browser.forward` / `browser.refresh`。
- CORS 一跳判定：`repeater.send {"corsProbe":true}`（见 §11）自动带 `Origin` 直回 `{acao,acac,location,contentType,verdict,exploitability,note}`（八值 verdict：`REFLECT_ACAC`/`ACAC_ONLY`/`WILDCARD_ACAC`/`WHITELIST_OK`/`CLEAN`/`NO_RESPONSE` + 组合型 `REFLECT_NO_CREDENTIALS`（反射 Origin 无 ACAC，对凭据请求不可用）/`CREDENTIALS_WITH_WILDCARD`（ACAO=* 却 ACAC=true，规范禁止）；`exploitability` 直给 exploitable/not_exploitable/needs_review，`note` 一句话结论，调用方不必自己推 acao/acac 组合）。
- `browser.eval {"script":"..."}`返回 `{ok,result,undefined,promise,error,code,line,column,hint}`：`1+1`→`"2"`；布尔经 JSON 序列化为小写 `true/false`（仅回退 CEF 旧路径时才 `True/False`）；**`undefined:true` 区别于 JSON null**；裸 Promise→`promise:true`+result:null+hint（不静默给 `{}`）；JS 抛错→`ok:false`+`EVAL_SYNTAX`（语法，带 line/column）或 `EVAL_ERROR`（运行时，error 含堆栈行），**不再回 `null` 假成功**；异步取值传 `{"script":"...","awaitPromise":true}`（15s 未兑现/挂起 Promise 被 GC→`EVAL_TIMEOUT`）。**判定一律按字符串比较**，别用类型化布尔；写脚本驱动时尤其注意（详见 [references/api.md](references/api.md) `browser.eval` 行）。
- `browser.navigate` 回 `redirectedCrossHost/requestedHost/finalHost/onLoginPage/hint`；**无效 URL 如 `about:blank` 会假成功**（`ok:true` 但 `finalUrl` 仍是旧页面，需自查 `finalUrl`）。`data:` URL 不补 `https://` 前缀。

### 2.2 选择器与级联填写要点

按控件类型选方法——**别对一个下拉控件硬灌文本**（受控组件会 re-render 清空，表现为"填了又没了/假成功"）：

| 控件 | 方法 | 用法 |
|---|---|---|
| 普通 input / textarea | `browser.fill` | `{"selector":"#title","value":"中文文本"}` |
| 原生 `<select>` | `browser.select` | `{"selector":"#role","value":"admin"}` |
| **Ant Cascader / 多级级联** | `browser.fill` / `browser.select` / `browser.pick` | **`value` 传路径数组**，逐级一项：`{"selector":"#cascader1","value":["一级","二级","三级"]}` |
| Ant Select（**远程搜索型**，`input.ant-select-search__field`） | **单次 `browser.select` 即可** | 容器有 id、input 无 id，选择器用 `<容器id> input`。✅ 冷启动一次调用完成（实测 `ok:true/FILLED`）。⚠️ 关键字过短（1 字）远程可能返回空 → `OPTION_NOT_FOUND options=[（下拉为空）]`，给 2 字以上更稳。已预选值的控件再 select 走幂等成功 |
| Ant Select（本地选项） | `browser.fill` / `browser.pick` / `browser.select` | `{"selector":"#x","value":"选项文本"}`（支持 `[首选,备选]`） |
| checkbox | `browser.check` | `{"selector":"#agree","checked":true}` → `{ok,result:"CHECKED:true",isChecked}`；**幂等**（已勾选再调不翻转） |
| radio | `browser.radio`（或 `browser.check`） | `{"selector":"...","value":"..."}` → `{ok,result:"RADIO_SET",isChecked,verified}`；**禁用项返回 `RADIO_DISABLED`**，应用真实 click 且回读校验。✅ `browser.check` 打单选也可用（内联实现、尊重 `checked`） |

**铁律**
1. **`ok:true` 只代表"定位到元素并派发了事件"，不代表点击生效**（`browser.click` 返回 `{ok,dispatched,effect:{urlChanged,focusChanged,domChanged},mode}`）：`dispatched:true` + `effect` 全 `false` = 点了没效果；`error:"OCCLUDED"`（带 `occluder`）= 被遮挡、未派发；`error:"NO_ELEMENT"` = 没找到。**生效与否一律以回读为准**（`browser.eval` 读 `.ant-cascader-picker-label` / `.ant-select-selection-item` / `el.value`），不要相信返回里的 `actual`/回显文本——那可能只是入参回显。
2. **入参文案必须与页面真实选项一致**（用 `browser.eval` 先列出 `.ant-cascader-menu` / `.ant-select-item-option-content` 的真实文本）。文案不匹配只会返回 `CASCADER_COLUMN_NOT_MATCHED`（不会假成功）。
3. **多级级联要整条路径**：只给叶子文本会因第 1 级匹配不上而失败，要给完整路径 `["一级","二级","三级"]`。
4. **回读判"提交成功"只看标签**：Ant Cascader 的 `input.value` 恒为空，值在兄弟节点 `.ant-cascader-picker-label`（如 `"一级 / 二级 / 三级"`）里；placeholder 消失 + 页面正文含该文本即为成功。
5. **不要跨控件复用打开的级联面板**：Ant 的下拉关闭后仍留在 `body`，多个 `.ant-cascader-menus` 会并存，工具若按"最后一列"读会串到别的控件上。

> **使用注意**
> - **关键字过短（1 字）远程返回空** → `OPTION_NOT_FOUND options=[（下拉为空）]`；若同时有别的下拉开着（可见 `.ant-select-dropdown` ≠ 1），会保守报 `（下拉为空）` 而非 `DROPDOWN_AMBIGUOUS`（不瞎点，但错误码不精确）。
> - **调用封装**：PowerShell 传中文参数务必用 JSON `\uXXXX` 转义（如 `{"value":"\u4e2d\u6587"}`），raw 中文字面量偶发编码抖动（实测翻车过两次）。`browser.select` 页面未就绪时返回 `{"selector":...,"value":...,"result":"NO_ELEMENT"}`（**无 `ok` 字段**）→ 刷新后先轮询元素存在再调用。
> - **二级级联的标量入参**：只有当「L2 名 = L1 名 + 市」时标量才能模糊命中（如 `"北京"`/`"天津"`/`"上海"`），否则**必须给完整路径**（`["河北","石家庄"]`），不然报 `CASCADER_COLUMN_NOT_MATCHED`（只失败不污染，但算一次无效调用）。
> - **行为变化（重要）**：`browser.click` 改 **CDP 真实鼠标**后，**以前对合成事件"点了没反应"的控件现在可能真的会响应**——删除/提交类按钮先确认再点。
> - **文本兜底片段（受控组件：原生 setter + 派发事件）**：
> ```javascript
> (function(){ var el=document.querySelector("#someInput"); if(!el) return "NO_EL";
>   var proto = el.tagName==="TEXTAREA"?window.HTMLTextAreaElement.prototype:window.HTMLInputElement.prototype;
>   Object.getOwnPropertyDescriptor(proto,"value").set.call(el,"要填的值");
>   el.dispatchEvent(new Event("input",{bubbles:true})); el.dispatchEvent(new Event("change",{bubbles:true}));
>   return el.value; })()
> ```

### 2.3 逻辑漏洞测试（表单/参数篡改、文件上传、竞态）

- **读取/篡改表单字段**：`browser.getAttributes {"selector":"..."}` 读隐藏 token/属性；`browser.setAttribute {"selector":"...","name":"value","value":"篡改"}` 改隐藏字段/绕过 disabled/readonly；`browser.select {"selector":"#role","value":"admin"}` 切角色；`browser.check {"selector":"#x","checked":true}` 勾选项；`browser.submit {"selector":"#form"}` 提交。
- **文件上传漏洞**：`browser.uploadFile {"selector":"#up","filePath":"C:/a.png"}`（或 `filePaths:[...]`）通过 CDP 直接赋值 `<input type=file>`，再 `browser.submit` 提交；用 `packet.intercept.get` 看 multipart 体。对**先由页面交互触发出现**的 `<input type=file>` 同样有效；判成功看该控件所属 UI 是否真的消费了文件（回读 UI 侧结果，而不是只看 `ok:true`）。
- **竞态条件**：`repeater.race {"url":"...","method":"POST","headers":[...],"body":"...","count":5}` 并发发同一请求 5 次，对比返回差异（并发领券/余额）。
- 拦截查看真实请求：`packet.intercept.get {"id":N}` 在 `forward` 前读取被挂起请求的 method/url/headers/body。
- 完整参数见 [references/api.md](references/api.md) 的「逻辑漏洞测试助手」章节。

### 2.3b 付费墙 / 资质审核类业务逻辑（"绕过资格获得权益"）

**何时用这个**：目标出现「升级成为 XX 会员 / 开通 XX 权限 / 提交审核 / 认证后可下载 / 解锁额度」等文案，而当前账号**未达资格**。这是**可变现**的高价值逻辑漏洞方向（免费获得付费权益），但**极易被误判为漏洞**——先看清设计再定性。

**四步走（顺序不能乱）**：

**① 从前端 bundle 反查落点，别猜路径**
页面按钮常是 React 组件（无 `href`、无内联 `onclick`），`document.querySelector` 拿不到真跳转。直接下该页面的业务 JS 反查：
```bash
curl -s "<页面业务bundle>.js" -o tmp/x.js     # 页面 <script src> 里属于该功能的那个
grep -oE '"/[a-zA-Z0-9_/.?=-]{4,80}"' tmp/x.js | sort -u   # 提取接口/路由
python - <<'EOF'
s=open('tmp/x.js',encoding='utf-8',errors='replace').read()
i=s.find('content:"升级')          # 或目标按钮文案
print(s[max(0,i-260):i+260])        # 看 onClick 真实落点
EOF
```
SRC 实例：bundle 里 `onClick:()=>{window.location.href="https://reg."+p+"/registpage/..."}` —— **落点在 `reg.` 域而非 `buy.` 域**，且 `p` 是环境变量。**猜 `buy.` 域会得 404 并误判"功能不存在"。**

**② 找服务端开关字段（定性关键）**
在已登录态读"我的账户"类接口，字段名往往就是付费墙的开关位。SRC 实例：
- `getUserinfo.jhtml` → **`memberType`（会员类型，总开关）**、`enterpriseName`/`enterpriseTaxNum`/`enterpriseLevelCode`/`haveLevel`（资质字段）、`isBigCustomer`
- `getEnterprise.jhtml` → **`approvalStauts`（审核状态，注意服务端常见拼写错误）**、`enterpriseId`

**开关在服务端 ⇒ 客户端参数改不动** —— 对这些接口追加 `memberType=1`/`id=他人` 等参数，**响应与基线逐字节相同**才算验证通过。

**③ 数一数有几层防护，逐层判定**
| 层 | 判据 | SRC 实例 |
|---|---|---|
| 服务端开关 | 开关字段是否只由服务端生成 | `memberType` + `approvalStauts` ✅ |
| **人工审核** | 文案含"提交审核/人工认证/客服" | 政府/事业单位强制人工认证 ✅ |
| 前端步骤门控 | 提交入口是否按步骤动态激活 | 「提交审核」为 `le-button-undefined` 占位样式、`onclick` 为空 ✅ |
| 表单硬门槛 | 是否要求可被权威库核验的编号 | 统一社会信用代码 ✅ |

**④ 停在"正确设计"结论，不越线**
若存在**人工审核或权威库核验**这一层 → **绕过在技术上不可行**（伪造资质提交既是虚假信息也越红线）。此时正确结论是「**设计正确，无绕过路径**」并停止，**不得**为"试试看"去提交虚假企业资质。

**检查按钮是否真被禁用（区分纯前端门控 vs 服务端门控）**：
```javascript
(function(){var out=[];document.querySelectorAll(".btn-class,button,[class*=le-button]").forEach(function(e){
  out.push("<"+e.tagName+"> \""+(e.innerText||"").trim().slice(0,12)+"\" disabled="+e.disabled
    +" cls="+String(e.className).slice(0,40)+" onclick="+((e.getAttribute&&e.getAttribute("onclick"))||"-"));});
 return out.join("\n")||"NONE";})()
```
`<DIV>` + 占位 class（`xxx-undefined`）+ 空 `onclick` = **入口未激活**（前端门控，尚未到该步）；`disabled=false` 但接口仍拒绝 = 服务端门控。

**顺带产出**：这类页面的"我的账户"接口往往是**用户画像 oracle**（`loginName`/`userId`/生日/会员态/黑名单态/账号创建时间）。**务必单独验证主体绑定**（换他人 `userId` 参数是否影响响应）—— 若某入口允许未授权调用，即可批量探测用户画像，属高危。

### 2.3c 高危操作的二次认证校验（账号绑定/改密/换绑）

**何时用这个**：目标有「账号绑定 / 解绑 / 换绑 / 修改密码 / 更换手机 / 支付密码」等**高危操作**。这类操作若无二次认证，攻击者只需诱导受害者点一次链接即可完成**静默账号劫持**——所以**"有没有二次认证"本身就是最重要的安全结论**。

**① 读页内onclick 函数，把真实流程抄下来（别看 HTML 源码猜）**
```javascript
// 高危按钮常是 <button onclick="fn('qq')">，直接取函数体
(function(){var out=[];["affirmLogin","relogin","confirmBind"].forEach(function(fn){
  try{out.push(fn+": "+eval(fn).toString());}catch(e){out.push(fn+" ERR");}});return out.join("\n\n");})()
```
SRC 实例 `affirmLogin()` 暴露：`POST /third/affirmbind.jhtml?sts=<sts>`，body `source/passwd/dm`，`dataType:jsonp`，成功后 `location.href = data.url`。

**② 三条假设，逐条用「假值」验证（绝不用真密码）**

| 假设 | 怎么测（用假密码 `TESTNOTREAL`） | SRC 结论 |
|---|---|---|
| 密码泄漏到 URL（jsonp 参数拼 query → 日志/CDN/Referer） | 触发一次，比对请求 URL 与 body | 密码在 **POST body**，URL 只有 `sts`+`callback` ✅ |
| `source`/`dm`/回跳 URL 参数注入 → 开放重定向 | 枚举合法值 + 超长串 + CRLF + 路径穿越 + 外部域，逐个发 | 合法值全进同一校验分支；**非法值返 HTML 错误页（非 JSONP）** ⇒ 参数白名单先行 ✅ |
| 用户枚举 | 看错误文案是否区分"用户不存在" | 统一「密码错误，请重新输入！」✅ |

**③ 响应形态差异是最强判据**：合法 `source` 返回 **JSONP**（`__cb1({...})`），非法 `source` / 越权 `dm` / 缺 `passwd` / 缺 `sts` 返回 **HTML 错误页** —— 说明**参数白名单校验发生在业务逻辑之前**，非法值根本进不到密码校验。这比读代码更可靠。

**④ 正面结论要写清**：若看到「为了保证用户信息安全性，请输入密码确认绑定操作」这类**二次认证**，应判定为**设计正确**并明确写出"缺失此步即可被 CSRF 静默劫持，因此该步骤是关键防线"——这类结论对 SRC 报告价值很高（说明已检视而非漏测）。

### 2.3d 因红线未测的高价值项，标注规范（不是"测过=安全"）

**问题**：只读红线下有些项**结构上就测不了**（会改数据、要二次账号、要触发真实动作）。此时最危险的写法是"未发现问题"——那是**假性覆盖**。

**必须写成三段式**（台账与报告通用）：

```
判定：not_tested
原因：<具体卡在哪>  例：需企业管理员身份 + 至少一个子账号作越权对照样本
风险标注：<若成立会造成什么影响>  例：若服务端未做域名/协议白名单，
         u= 参数可能导致 SSRF（含内网探测）或任意公网图片引用
```

**先做能做的部分，把结论收窄到最小**：即使不能触发真实逻辑，仍可
- 从前端 bundle 还原完整接口清单与参数结构（`grep -oE '"/[a-z0-9_/.?=-]{4,70}"'`）；
- 用**GET 探测**确认"参数拼写不对时返回什么"（12 次变体常能证明"参数白名单先行"这类防御结论）。

**必须明确写"当前不作任何结论"**，禁止写"未发现问题/安全"。

**红线导致的 not_tested 清单（常见三类，对应三种解法）**：

| 卡点 | 例| 解法 |
|---|---|---|
| **会改数据/不可逆** | 头像 `changehead?u=`（SSRF 候选）、改资料 PII、绑手机 | 从 bundle 还原接口+参数结构，标注风险，**留给自有账号深测** |
| **缺对照样本** | 空账号测对象级越权（地址/发票/订单都是空） | 明确"参数面已验证无效+ 对象级无样本 not_tested"两段分开写 |
| **缺第二身份** | 企业子账号越权、跨用户对比 | 列出"需何种账号"，作为 SRC 沟通项而非漏测 |

**⚠️ 红线误用三种**：

| 误用 | 错误写法 | 正确做法 |
|---|---|---|
| **红线当"只测读端点"的豁免** | 把 `delete/add/modify` 归为"写操作超红线"→ 跳过 → 反而给整个模块盖 SAFE | 红线是"**不破坏他人数据**"，不是"不碰写端点"。写端点仍可做**非破坏性鉴权探测**：`OPTIONS`/`HEAD`、缺参/错参（观察是否先校验归属再干活）、**对自己名下数据**操作、错 id 观察鉴权分支。写端点恰是**水平越权删除类漏洞的主战场**（IDOR 的破坏性分支几乎都在 delete） |
| **端点级鉴权外推到同模块** | 测了 `detail` 有归属校验 → 判整个 `xxxInfo` 模块 SAFE | **每个端点独立鉴权代码路径**。detail 有校验 ≠ delete 有校验。必须在台账逐端点列 `tested/not_tested`，禁止用一个端点的结论覆盖整个模块 |
| **"登录门控"当"安全"同义词** | 看到 login 门控就判"低价值跳过"，不枚举功能面 | **认证面 ≠ 功能面**。密码重置/找回/注册/校验码等接口**按设计就是未授权可调用**。见到 `forgetPassword/resetPwd/getVerifyCode` 类路径必须枚举功能面（哪怕登录门控） |

**序列型/状态型漏洞必须换测试模式**（"单请求看响应"系统性漏检）：
- **token 重用（CWE-640）**：同一 token **连续调两次**，看第二次是否仍成功——单请求永远测不出；
- **"先删后读"归属篡改**：写操作把归属字段 `updateBy/lid` 改成操作者 → 后续读接口权限绕过（**三步组合序列**，非单点漏洞）；
- 识别信号：一个接口 A 无鉴权 + 它修改了接口 B 用来鉴权的那个字段 → **A、B 必须连起来测**。

> 非破坏性探测的分级口径（L0–L3 白名单）见 `sec-workflow` §0.2；本节"写端点非破坏性鉴权探测"即对应 **L0–L2**，L3（真删/改他人数据）永不执行。证据门禁要求每格附请求指纹（见 `sec-workflow` §5.1）。

### 2.3e 前置网关 vs 后端解析差异（大小写 / 归一化不一致）

**适用**：响应里出现「同一路径不同写法返回**不同长度**的 404」「有的变体有 `Server` 头、有的没有」。

**判据 —— 三步定位"是谁回的"**：

| 观察 | 结论 |
|---|---|
| body 逐字节是字面 `404`（`xxd` → `3430 34`），**且无 `Server` 头** | **前置网关短路拦截**，未转发后端 |
| 有 `Server: Microsoft-IIS/10.0` + 长 HTML（自定义错误页） | **后端真实处理** |
| 带 `X-Filter-Path` / `X-*-Blocked` 之类自研头 | 网关标记，**可据此枚举黑名单** |

**探针矩阵（大小写 + 编码 + 路径语法）**：

```python
variants = [
 "/web.config",            # 基线：小写
 "/Web.config", "/WEB.CONFIG", "/web.conFig",      # 大小写变体
 "/web%2econfig", "/%77eb.config",                  # 单点 URL 编码
 "/%77%65%62%2e%63%6f%6e%66%69%67",                # 全编码
 "/web%252econfig",         # 双编码
 "/web.config/", "/web.config/.", "/web.config/x",  # 尾斜杠 / 点段 / path-info
 "/web.config;.aspx",       # 路径参数(旧 IIS/Java 语义)
 "/web.config%00",          # 空字节
 "/web\\.config",           # 反斜杠
]
```
逐条记录：状态码 / 长度 / `Server` / `X-Filter-Path`。

**结论分两档，别混为一谈**：
- 机制成立（网关黑名单大小写敏感 + 后端文件系统大小写不敏感 → 解析差异**客观存在**）
- 可利用**还需**「后端该文件**真实存在**」。若后端返的是**自定义 404 页**（说明文件不存在）→ **0 漏洞**，如实写"机制存在但当前无可利用对象"。

**同时必做**：黑名单命中面枚举（`.env` / `phpinfo.php` / `*.bak` / `*~` / `*.swp`）→ 判断是 substring 语义还是精确匹配。
**红线**：绝不尝试**写入** `.config`/`.bak`（会破坏站点）；只读探测即可。

### 2.3f 死域名 / 环境路由反查（从生产 bundle 挖出 UAT 与失效后端）

**适用**：任何多环境（prod/uat/test）的前端 SPA。**这是单轮产出资产面最多的手法。**

**第 1 步：抓全部 chunk，别只看 app.js**
```python
js = sorted(set(re.findall(r'/assets/js/[A-Za-z0-9_\-\.]+\.js', open('index.html',encoding='utf-8',errors='ignore').read())))
js = [x for x in js if 'vendors' not in x]        # vendors 是框架库，业务接口不在里面
with ThreadPoolExecutor(max_workers=6) as ex:     # 并发 6 + 限速，别用高并发
    files = [f for f in ex.map(dl, js) if f]
```
125 个 chunk 约 5s 扫完。**只读 app.js 通常 0 接口**（它只是 webpack 运行时壳），真实接口在 chunk 里。

**第 2 步：反查环境路由函数（最高价值）**。grep `uat|test|localhost` 找切换函数：
```js
localhosturl(){
  var t=/(uat)|(test)|(localhost)/;
  var e="https://svc-prod/api", i="https://api-prod/operateapi";
  return t.test(window.location.host) && (e="https://svc-test/api", i="https://api-uat/operateapi"),
         {urlSvc:e, urlApi:i}
}
```
→ 一次拿到 **UAT 域 + prod 域 + 路径前缀**三样东西。

**第 3 步：反查 axios 全局配置**（grep `baseURL` + `interceptors`），重点四项：
- `baseURL` 是否 **`http://` 明文**（token 走明文）
- token 放哪（自定义头 / cookie / storage）
- **有没有 `console.log(t)` 无条件打印每个请求**（含 token → 调试遗留）
- 有没有 `debug`/`mock`/`vconsole` 引入

**第 4 步：对每个 baseURL 域做 DNS 存活判定**（这一步常常直接决定结论）：
```python
socket.gethostbyname_ex(host)   # NXDOMAIN → 该域整条业务链在生产不可达
```
**若baseURL 是死域名** → 依赖它的接口**不是漏洞，是可用性故障**。此时：
- 必须把相关接口标 **not_tested**（无法触达），**并写明"若该域被恢复，需先验证什么"**（例：空凭据 token 接口是否校验 appid/secret）；
- 顺手在**其他**存活域上验证同一路径（`/api/oauth/token` 在 servicesmall 上404 → 证明它属于 servicecms 而非 servicesmall）。

**第 5 步：UAT 环境必查三项**（公网可达的 UAT 价值远高于打 prod）：
1. **调试面板**：`vconsole` / `eruda` / `debug` CDN 引用 → 页内明文展示所有 XHR（含 token/手机号）
2. **ID 空间对比**（判断是否泄露生产数据）：
   ```python
   # 同一接口同一参数，uat 与 prod 各取一次，比 ID 段位
   uat_id 90081/90124/90085  vs  prod_id 1/30015/30002  → 段位不同 = 独立库，未泄露
   ```
3. **集合差分找快照滞后**（本轮最有信息量的发现）：
   ```python
   only_uat  = names_uat - names_prod     # UAT 独有 → 多为过期/测试数据
   only_prod = names_prod - names_uat     # PROD 独有 → 生产已更新型号
   ```
   若 `only_uat` 全是旧型号、`only_prod` 是新型号 → **UAT 是 PROD 的滞后快照**（运维缺陷），而非"UAT 更全"。
   用 6~8 个差异化关键词（品牌名/系列名）各拉 `pageSize=100` 做差。

**别把"零鉴权"当漏洞**：判定前先在 **prod** 跑同一请求。公开目录（商品库/分类树）零鉴权是设计；只有**prod 有鉴权而 uat 没有**才是缺陷。

**参数"越权返回数据"的自查三连**（防误报 IDOR，本轮踩过）：
1. 传多个 ID 变体（有效/无效/负数/超界/0），看**是不是只有某个特定 ID 出数据**；
2. 换**另一个参数**（如 `adaptationPort`）传多个值 → 若全部返同一结果 → **该参数被后端完全忽略**；
3. 两者结合 → 若"过滤 ID 换了但数据不变" ⇒ **参数不是有效过滤条件**，接口按固定集返回 → **不是 IDOR，是参数被忽略**。
   ⚠️ 只看"用 A 环境 ID 在 B 环境拿到数据"极易误判跨环境越权。

**后端栈从错误信息反推**：`field "xxx" is not set` → **Go**（gin/bind StructTag 风格，且**不回显表名/SQL** → 信息泄露等级低）。FastAPI/Flask → `{"status_code":404,...}` 信封。

### 2.3g 框架指纹 / 混合架构识别（从响应头与报错反推）

**① 不要凭根路径响应头断框架 —— 混合架构陷阱**：
- `club.corp.example.com` 根 `/` 返 `Set-Cookie: XSRF-TOKEN; laravel_session`（看似 Laravel），但 `forum.php`/`home.php` 返 **XHTML 1.0 Transitional**（**Discuz**），`/index.php` 返 `File not found.`（PHP-FPM）。
- **结论**：`/` 由 Laravel 门户托管，子路径是另一套应用（Discuz）。**每个可疑路径单独探响应头/DOCTYPE，再下框架结论**；只信根 cookie 会漏掉真实攻击面（Discuz 写操作）。
- 通用：root 与 `/api`、`/forum.php`、`/admin` 可能分属不同上游/框架 → 逐路径取 `Server` 头 + `Set-Cookie` + DOCTYPE 三元组判定。

**② 用 422 校验报错反推 API 契约（Laravel 风格）**：
- Laravel 校验失败返 `{"message":"The given data was invalid.","errors":{"terminal_type":["请输入终端类型"]}}` 或中文 `{"msg":"无用户token","code":500}`。
- **读法**：`errors` 的 key = **缺失的必填参数名**；value = 该字段语义。→ 直接拿到调用契约，不必盲猜参数。
- **实操**：先发空参 POST 拿 422 → 提取 `errors` 所有 key → 逐个补参重发 → 直到 200。例：`/ThinkHome/Example/ExampleProblemListInfo` 空参 422 暴露需 `terminal_type`；补 `terminal_type=pc` 即 200 返公开数据。
- 反向用处：若匿名补参后即 200 返数据 → **该接口零鉴权**（公开目录，非漏洞）；若仍要 token → 记 `not_tested`（登录态回归）。

**③ 对象存储识别**：根路径返 `403` + `Content-Type: application/xml` + `<Error><Code>AccessDenied</Code><RequestId>..</RequestId><ServerTime>..</ServerTime>` → **COS/OSS/S3 类对象存储**，根列目录被拒是**正确配置**。无已知 key 不枚举（枚举=扫描器行为，禁）。

### 2.3h 补充：WAF 拒绝 / 404 兜底 / token TTL / 资产拓扑

**① 边缘 WAF 拒绝页（直接 API 探测被拦）**：`passport.corp.example.com`、`reg.corp.example.com` 的 `/api/*` 全部返 **`<title>Request Rejected</title>` + `Your support ID is: <数字>`（246B 统一页）** = 前置 `X-Filter-Path` 类网关在边缘拦截（与 `support.corp.example.com` 同源）。**现象**：对任意猜测路径都返回同一拒绝页 → 不是"端点存在"，是网关挡刀。**应对**：凡遇该页，停止路径爆破（属扫描器行为），改从前端 bundle 抽真实路径；直接 API fuzz 在联想系 WAF 下基本无效。

**② openresty 404 SPA 兜底 vs 真实端点**：`cashier`/`huishou`/`mbuy` 等 Vue 应用，对未知路径返 **`/index.html` 内容（SPA 兜底，SIZE 大且含 `<div id="root">`）** 或 **`404 page not found`（Go 风格，19B）** 或 **`{"status_code":404,...}`（Spring 风格，42B）**。判据：看 body 是"整页 HTML 兜底"还是"短错误体"——前者=路径不存在（SPA catch-all），后者=后端确实存在该路由但方法/参数不对（如 `GET→405` 说明端点存在）。`/api/*` 前缀若返 **`403 Forbidden`（openresty，150B）** = 网关对 `/api` 前缀整段拦截（mbuy/activity 等），真实接口用其他前缀。

**③ token 短 TTL（现 mint 现用）**：会员 webapi 的 `serviceToken`（JWT，`iat` 后约 10–15min 失效）、`accesstoken`（含有效期戳）。抓到旧包里的 token **不能直接复用重放**（报 `token不存在`）。要验登录态接口，必须**重新导航触发 ssoCheck 现 mint**，同脚本内立即重放。

**④ 关于"repeater 不转发自定义鉴权头"的旧结论已修订**：ROUND 21 曾观察 `repeater.send`（`useBrowserSession:true` + 完整 `headers`）重放会员 `getUserProfileInformation` 恒 `token不存在`，当时归因为 repeater 剥头。**但该结论大概率误诊**：
- ③ 已说明会员 `serviceToken`/`accesstoken` **短 TTL（iat 后约 10–15min 失效）**；ROUND 21 用的是**抓到的旧包 token**（早已过期）→ 服务端报 `token不存在` 属预期，非 repeater 丢头。
- 更严谨的 D1–D5 测试（§2.4，`requestEcho` 可回显实际发出的头）证明 repeater **能忠实转发自定义头**（格式错才会 `headers_unparsed`）。验证签名头端点前，先用 `requestEcho.headers` 确认头真发出去、且 token 是**现 mint** 的，再下结论。
- **当前推荐链路**：`browser.eval` 本构建**可用**（`(function(){return 1+1})()`→2、可 `await fetch`、可读 `document`/bundle 源）。验证签名头端点最干净的方式是 `browser.navigate` 到目标域（带登录态）→ `eval` 内 `fetch(url,{credentials:'include'})` 或手动加 `accesstoken`/`signkey` 头做 A/B，自动携带会话 Cookie。**注意**：`repeater.send` 在本构建**只回 `status`、不回 `responseBody`**（抓包验证头/体用 `packetDetail` 或页内 fetch）。报结论时标注"工具层不可复现"须有 `requestEcho` 证据，勿仅凭旧包 `token不存在` 误判。

**⑤ 资产拓扑（bundle 泄露，信息收集）**：
- `aigc.corp.example.com/v3` → 301 → `leai.corp.example.com/v3`：**aigc 是 leai 的 CDN 别名，同一 LLM 应用**（TencentEdgeOne）。
- UAT 后端（`uat-open.corp.example.com` bundle 硬编码）：`open.uat.example.com/api`、`open-uat2.uat.example.com/api`、`glapi.uat.example.com/api`、`open.uat.example.com/melonBackend`、`open-s.uat.example.com` → 这些 `*.uat.example.*` host 对测试机出口 IP **全部 HTTP 000（不可达，疑似内网/IP 白名单）**；仅 PROD `open.corp.example.com/api` 可达但登录门控。
- 会员中心链路：`my.corp.example.com` → `i.corp.example.com/memberInfo/v2/center.jhtml?sts=<uuid>` → `membership.corp.example.com/pc/`；`sts` 为 UUID 票据，无枚举/预测价值。

**⑥ cashier 支付契约**（X45 候选）：`/api/v1/quickCashier` 渐进 400 暴露必填 `{faId, 终端, shopId, userId, ...}`；`userId` 客户端传入 = IDOR/越权下单候选，但 success 分支需有效 faId+完整鉴权 → 标注 `not_tested`。

### 2.4 登录态接口测试标准姿势（D1–D5）

实战暴露过 5 个坑（D1–D5），根因是"重放器自建 HttpClient 与浏览器上下文隔离 + 参数静默丢弃"，导致登录态深度测试做不了、还误以为测试通过。现统一规范如下：

**推荐链路（复现真实登录态请求）**
1. `browser.packetList {"filter":"目标接口"}` 定位已捕获的真实请求；
2. `browser.packetDetail {id}` 取**真实请求头**（含 `accesstoken`/`serviceToken`/`signkey`/`clientId` 等自定义鉴权头与 Cookie）——这些头只有浏览器能完整携带；
3. `repeater.send {"method","url","headers":{...对象式...},"useBrowserSession":true,"includeBody":true,"bodyMaxLen":N}` 复现：`useBrowserSession:true` 套用浏览器真实 Cookie/UA（按域名合并同名补缺），`headers` 对象式直接带抓到的鉴权头，无需逐个拆数组；
4. 看返回 `requestEcho`（实际发出的 method/url/headers 摘要）确认头真的发出去了——**这是判断"服务端说缺某头"到底是参数格式错还是服务端逻辑的唯一切入点**。
5. 或按包原样重放：`browser.replay {"id":N}` **默认 `useBrowserSession:true`** 自动套用浏览器会话（保登录上下文）；拿不准先 `{"id":N,"dryRun":true}` 预演——只回 `requestEcho`、**零发包**（可与 dryRun 前后 `packetList` 包数对比验证）。

**`headers` 两种格式（都支持，对象式最常用）**
- 对象式（推荐）：`"headers":{"clientId":"1","X-Custom":"v"}`；同名多值用数组值 `"headers":{"X-Forwarded-For":["a","b"]}`（`Add` 追加）。
- 数组式（向后兼容）：`"headers":[{"name":"clientId","value":"1"}]`。
- ⚠️ **传了 `headers` 却一个都没解析出来** → 返回 `warn:"headers_unparsed"` + `headersType:object|array|invalid`，**绝不静默丢弃**（旧版把对象式头整个吞掉、还回显"服务端缺 clientId"，白测数小时）。看到 `warn` 先查 `headersType` 再改参数。

**排障纪律（登录态测试）**
- 服务端回"缺少某头" → 先查 `requestEcho.headers` 有没有该头：**有**=参数对了、是服务端/签名逻辑问题；**没有**=`headers` 格式写错（对象/数组混用、或值非字符串）被 `headers_unparsed` 拦截。不要反复重试同一条错误格式。
- 登录态接口重放返回 302/跳登录页 → 用 `useBrowserSession:true`（已合并浏览器 Cookie/UA）；仍 302 说明浏览器当前会话已过期，先让用户重新登录再 `repeater.send`。
- gzip/deflate/br 响应在 `packetDetail` 已自动**先解压回明文再截断**，看 `bodyDecodeError`（解压失败、body 置空不抛异常）与 `bodyFullLen`（解压后真实长度）判断是否还有内容没看到。
- `match.replace` 加完规则**别以为即时生效**：`match.replace.add` 返回 `applied:false` 正常（规则要等下一次真实请求经过才命中）；去 `match.replace.list` 看 `appliedCount`（近 60 秒实际改写次数，未命中显式 0）确认是否真改到了请求。
- 断点/拦截只对注册后**新发起**的请求生效（`effectScope:new_requests_only`）；已加载页面的 XHR 用 `packet.intercept.setEnabled {"replayExisting":true}` 改写后用浏览器会话重放。

**失败响应诊断（`diagnostics`）**
`repeater.send` 返回 `ok:false` 或 `status>=400` 时附 `diagnostics` 对象，把"下一步查什么"直接给出来（成功响应不出现该键）：
- `cookieInjected`：实际注入的 cookie 条数（`useBrowserSession:true` 时）；`0`=未注入。
- `domainMatched`：请求 host 是否落在 `useBrowserSession` 域名合并范围；`false`=因域名不匹配未注入。
- `uaFromSession`：UA 是否取自浏览器会话。
- `authHeaderPresent`：鉴权头是否存在于实际发出的 headers（基于 `requestEcho` 派生）。
- `verdict`（枚举）：`PARAM_FORMAT`（`headers_unparsed`，头格式错，先看 `requestEcho`/`headersType`）；`MISSING_COOKIE`（需登录却没注入 cookie，查 `domainMatched`/`cookieInjected`）；`EDGE_COOKIE_MISSING`（注入了普通 cookie 但响应特征疑似缺边缘反爬 cookie，仍 401 不要误判为令牌失效）；`AUTH_HEADER_OK`（头已发出，问题在服务端/令牌逻辑）；`UNKNOWN`（不在上述模式）。
拿到 `diagnostics.verdict` 后不必再手工比对 `requestEcho`——它已是派生结论。

> 上述 D1–D5 能力已经济包 + gzip 端点 + 浏览器实测全部通过：对象头回显、`headers_unparsed` 告警、`useBrowserSession` 合并真实 Cookie/UA、gzip 响应 `packetDetail` 解压可读、`match.replace` `appliedCount` 计数正确。

### 2.5 令牌/签名完整性 A/B 验证（认证态深测）

验证「令牌能否被篡改 → 换绑他人身份 / 越权」的标准动作。**核心思想：先解码令牌结构，再让服务端自己判真伪。**

**链路**
1. `browser.packetList {"filter":"<业务关键字>"}` 定位页面自己发出的带令牌请求，从 URL 抄出**新鲜**令牌（令牌常带签发时间，过期即失效）。
2. **本地解码令牌结构**（判断"是否明文承载敏感 claim"）：
   - 常见 `固定头 + base64(声明串)`：找固定头（如 `ZAgAAAAAAAGE`），对其后段做 `base64.urlsafe_b64decode`；轻度字节混淆时把非打印字节按已知明文（如 `a=10000000000&b=1&…`）对齐还原，即可枚举 claim。
   - 枚举关键 claim：身份 id、**签名段**、**签发时间**、**TTL**（如 `i=43200` = 12h）。
3. **服务端完整性 A/B（决定性一步，必须在浏览器内做）**：用 `browser.eval` 发**同源 `fetch(...,{credentials:"include"})`**，对同一端点打两次——**LIVE 令牌** vs **TAMPERED 令牌**（只改签名/校验位，不动长度语义）：
   ```javascript
   (async function(){
     const base="https://host/api/userinfo/v1/", tail="/realm?t="+Date.now();
     const live="<新鲜令牌>", tampered=live.slice(0,-3)+"AAA";
     async function hit(tok,l){const r=await fetch(base+tok+tail,{credentials:"include"});
       return l+" => status="+r.status+" body="+(await r.text()).slice(0,120);}
     return (await hit(live,"LIVE"))+" ||| "+await hit(tampered,"TAMPERED");
   })()
   ```
   传 `{"script":js,"awaitPromise":true}`（`browser.eval` 参数名是 `script`）。**判读**：LIVE=200 且 TAMPERED=4xx/「无效签名」→ 服务端做密码学校验，**篡改不可行（防御有效）**；两者都 200 且数据变化 → **签名未校验，可换绑（高危）**。

**两个实战陷阱（务必避开）**
- **别把"混淆 base64"误判成"密文"**：轻度混淆的 base64 声明串解码后是**大量非打印字节**（形如 `\xf4\xc4\xc0…`），易被当成二进制密文 → 会错判"不可伪造"。**必须对齐已知明文还原**（claim 名 `a/b/c/d/e/h/i/lt` 往往可从 URL 其它处猜到），确认真实结构再下结论。
- **`repeater.send` 拿不到 200 基线时，别硬凑**：部分边缘节点要求完整会话/反爬 cookie，repeater 即便 `useBrowserSession:true` 也可能对"真实令牌"都返 401 —— 此时**无法隔离令牌完整性**（401 来自缺边缘 cookie，而非令牌校验）。**正确做法：改用页内同源 `fetch` A/B**（浏览器带全量上下文，LIVE 一定能 200），再下"签名有效/无效"的结论。

**配套**
- 判定「令牌是否独立 bearer」：剥离会话、只带令牌 `repeater.send` → 401 则令牌非独立凭证（需 令牌+会话 双因子），泄露令牌 ≠ 拿到数据。
- 错误码有别名字段时注意区分：签名无效（如 `{"Message":"无效的st","Code":540}`）≠ 会话无效（401），前者才是完整性校验的证据。

**双Cookie 架构的陷阱：只改旁路 Cookie 会假阴性**

很多系统同时下发**客户端明文 Cookie**（如 `userId=10000000000`，方便前端渲染，**常无 HttpOnly**）+ **服务端签名凭证**（如 `cerpreg-passport=|2|{iat}|{exp}|{base64claims}|{HMAC32hex}|`，claims 明文为 `userId:11:xxx|loginName:11:xxx|memberId:10:xxx`）。此时：

| 测法 | 现象 | 错误结论 |
|---|---|---|
| 只改明文 Cookie（`userId`），保留原签名凭证 | 接口返`0` / 空列表 | ❌ 误以为"参数被服务端忽略，无越权面" |
| **保持签名段不变、只改 base64 claims 里的 id** | 立即 `401请登陆后操作！` | ✅ **这才是签名真被校验的证据** |

**正确姿势（JS 可写Cookie 时可直接在页内做 A/B，无需 repeater）**：
```javascript
(async function () {
  var raw=""; document.cookie.split(";").forEach(function(x){
    if(x.trim().indexOf("TARGET_COOKIE=")===0) raw=decodeURIComponent(x.trim().split("=").slice(1).join("=")); });
  var p=raw.split("|"), b64=s=>btoa(unescape(encodeURIComponent(s)));
  var forged=[p[1],p[2],p[3],b64(atob(p[4]).replace("OLD_ID","NEW_ID")),p[5],p[6]].join("|");
  document.cookie="TARGET_COOKIE="+encodeURIComponent(forged)+"; path=/; domain=.target.com";
  const r=await fetch("https://host/api/data",{credentials:"include"});
  const t=(await r.text()).slice(0,200);
  document.cookie="TARGET_COOKIE="+encodeURIComponent(raw)+"; path=/; domain=.target.com"; // 必须还原
  return t;
})()
```
**必须还原 Cookie 并重新导航验证**（`browser.navigate` 一次 + 读页面文本）确认测试账号未被污染。`document.cookie` 可读说明缺 `HttpOnly`——单独看是加固项，但**当签名绑定有效时不可独立利用**（除非另有 XSS 可读签名段→链式风险，报告中要这样定性）。

> **副作用预警（实测踩到）**：签名伪造 A/B 会被服务端识别为篡改，**连带作废整条会话链**——SRC 实测商城 `buy`/`b`/`shop`/`i` 四个 realm 在A/B 后集体跳登录页（服务端已自动签发新 `iat`/`memberId`，主站会话完好）。客户端还原 Cookie **不能**恢复服务端已作废的签名。**对生产/他人账号做此类测试前必须先告知**；纯自有测试账号也要预留"需重新走 SSO 登录"的成本。

**认证态路由发现：别盲猜，用 UI 抓链接**
```javascript
(function(){var out=[];var as=document.querySelectorAll("a[href]");
 for(var i=0;i<as.length;i++){var t=(as[i].innerText||"").trim().replace(/\s+/g," ");var h=as[i].getAttribute("href")||"";
  if(h&&/^https?:\/\/[a-z0-9.]*TARGETDOMAIN/i.test(h)&&/my|user|account|order|center|uc|cart/i.test(h)){out.push((t||"-")+" => "+h);}}
 return out.slice(0,25).join("\n")||"NONE";})()
```
从**业务页面**（商品页/订单页）抓，比猜路由命中率高得多，且能顺带暴露左侧导航的完整功能面（会员中心常见有 `权限管理`＝企业子账号体系、`电子合同`/`发票抬头`＝敏感票据，都是高价值越权目标）。SPA/iframe 壳页面用此法可能返回 `NONE`——换业务页重试。

### 2.6 企业联邦（ADFS / SAML IdP-initiated）RP 白名单验证

当登录跳转暴露 `<IdP>/adfs/ls/IdpInitiatedSignOn.aspx?loginToRp=<RP>`（ADFS IdP-initiated SSO）时，`loginToRp` 是「依赖方(RP)选择」参数——**必须验证它是否校验 RP 信任列表**，否则可让 IdP 向任意外部 RP 发起 SAML 断言（开放重定向 / SAML audience 注入 / assertion 泄露）。

**验证链**
1. `repeater.send` 合法 RP vs 外部 RP（如 `https://evil.example.com`）→ 都返 200 **不代表安全**（ADFS 对未知 RP 也返登录页，非拒绝）。**不能只看状态码**。
2. **决定性判据＝浏览器实测终点**：分别用 `browser.navigate` 打开两个 URL，再 `browser.eval "location.hostname + ' | ' + document.title"`：
   - 仍停在 **IdP 域**（`stscn.corp.example.com`）且渲染本域登录页 → **RP 白名单有效，未向外部发起 SAML POST（安全）**。
   - 落到外部域 / 出现跨域 SAML form POST → **任意 ACS（高危）**。
3. 联邦面加固基线（只读）：`/adfs/trust/mex`=503（禁用）、`/adfs/services/trust/mex`=200（标准 `SecurityTokenService` WSDL）、`/adfs/ls/adfshealth.aspx` 应返登录壳（需认证）、`/owa/` `/ecp/`=404。响应头应有 `X-Frame-Options: DENY`、`nosniff`、HSTS。

**坑**：`repeater.send` 会把巨大的 `MSISSamlRequest` cookie 原样回显（极耗 token）——批量探测时改用 Python 内联循环 + 只取 `status`/`setCookies[0]` 前缀，或用 `browser.navigate` 的 `finalHost`/`redirectedCrossHost` 判定。

### 2.7 跨 realm / 跨 passport 域会话割裂测绘

同一品牌常有多个 passport/SSO 域（`passport.corp.example.com` vs `passport.corp.example.com`、会员体系 vs 论坛 vs 商城）。**逐个确认登录态是否互通**——割裂本身是架构事实，也决定后续越权测试用哪套凭据。

**判据**：主站已登录后，对每个 SSO 域用 `browser.newTab` 打开其登录/账户页，再 `browser.eval` 读登录标志：
```javascript
(function(){var h=document.body.innerHTML;return "url="+location.href+" title="+document.title+" hasLogout="+(h.indexOf("退出")>=0)+" hasPwd="+(h.toLowerCase().indexOf('type="password"')>=0);})()
```
`hasLogout=false` + 渲染密码框 ⇒ 该域为**独立未登录 realm**（跨域 SSO 未打通）。据此选择：① 消费端凭据只在其 realm 内有效；② 另一 realm 需独立账号，其资产需单独评估。

### 2.8 重定向白名单：接口级判定 ≠ 可利用

SPA 登录/SSO 回跳普遍带 `ru`/`returnUrl`/`redirectUrl` 参数，前端再用**服务端白名单接口**复核。测试分三层，**缺一层就会误判**。

**第1 层 · 端到端行为（唯一能定性的判据）**
```javascript
// 1) browser.navigate 后读finalHost —— 决定性判据
//    2) 页内 new URL(raw, location.origin).hostname 看浏览器如何归一化
(async function () {
  const raws = ["https://a.example.com\\@shop.target.com/", "https://shop.target.com:8443/"];
  return raws.map(r => { const u = new URL(r, location.origin);
    return r + "\n  -> host=" + u.hostname + " href=" + u.href; }).join("\n");
})()
```
**`\` `@` `：` `//` `\` 归一化差异是白名单绕过的主要来源**（WHATWG URL 把 `\` 当路径分隔符，`https://evil\@legit/` 的真实 host 是 `evil`）。

**第 2 层 · 白名单接口（用绝对路径，页内同源 fetch）**
```javascript
(async function () {
  const out = [];
  for (const ru of ["https://ok.target.com/", "https://evil.example.com/", "https://ok.target.com\\@evil.example.com/"]) {
    const j = await (await fetch("https://sso.target.com/checkRedirectUrl/whitelist?ru=" +
      encodeURIComponent(ru), { credentials: "include" })).json();
    out.push(JSON.stringify(j) + "  <= " + ru);
  }
  return out.join("\n");
})()
```
坑：① **相对路径会命中 SPA 的 HTML fallback**（返回 `<!DOCTYPE` 而非 JSON），必须用**绝对 URL**；② `isLegal` 常是**多态**——**只判 `===1` 会漏掉 `2`**，先 `JSON.stringify` 看全部字段再定判定式；③ economy 模式下 `repeater.send` **不回传响应头**，拿不到 `Location`，此时改用 curl 取头或页内 fetch。

**第 3 层 · 前端判定逻辑（读 bundle，别猜）**
下载 SPA 主bundle，检索白名单调用点，确认**是否有上游前置校验**。SRC 实例：`checkRedirectUrl` 对 `https://evil\@shop.corp.example.com/` 返回 `isLegal=0`（放行），**单看接口必然误报 open redirect**；但上游 `domain/whitelist` 返回 `isLegal=2` → 走 else 分支 → 下游 `checkRedirectUrl` 复核（`ret!=0||isLegal!=0` 时跳默认 ru）→ **实际导航落在安全默认域**。**双层校验有效，0 漏洞。**

> **铁律**：白名单接口"放行"只是**候选**，必须 `browser.navigate` 到真实终点确认 `finalHost` 才可定性。反之接口"拒绝"也不代表安全（可能存在未走校验的另一条跳转路径）。发现疑似绕过时，**先主动推翻自己一次**——找上游校验、看真实 `finalHost`。

**附带可测点**：白名单常按后缀匹配 → 顺手测**端口**（`:8443` 常不受限）、**大小写**、**尾斜杠/查询串**（后端 URL 解析不统一会产生 `.../x` 放行、`...?a=1` 拒绝的不一致）、**全角点**、**IDN**、**CRLF**。仅影响"跳到自家子域非常规端口"的端口问题不可利用，需在报告中明确定性为代码质量瑕疵而非漏洞。

### 2.9 截图（纯页面 / 区域 / 整页 / 元素级 / withDevTools）

`browser.screenshot` 现在**默认就是纯页面模式**（`chrome:false` 为缺省值）——截图只含网页渲染面，不再带 secbrowser 自身地址栏/标签栏/工具栏，无需显式传参。

**能力与调用**

| 需求 | 调用 | 说明 |
|---|---|---|
| 纯页面（默认） | `browser.screenshot {}` 或 `{"chrome":false}` | 无外壳 |
| 区域裁剪 | `{"clip":{"x":0,"y":0,"width":800,"height":300,"scale":1}}` | `mode:"clip"`，纯页面 |
| 整页 | `{"fullPage":true}` | 保留原能力（SPA 内层滚动容器场景仍无效） |
| 元素级 | `{"selector":"#x"}` | `mode:"selector"` |
| 整窗（含地址栏） | `{"chrome":true}` | `mode:"window"`，返回含地址栏/侧栏外壳的整窗图 |
| 页面+DevTools 合成 | `{"withDevTools":true}` | `mode:"page+devtools"`，需 dock 面板已开（`DEVTOOLS_NOT_DOCKED`）；契约与错误码见 §4.3 |

**返回结构**：`{ok,format:"png",data,savedPath,url,stripped,fullPage,mode,chrome,devtools?}`；base64 默认剥离（`data:null` + `savedPath` 落盘，目录 `<USERPROFILE>\AppData\Local\SecBrowser\screenshots\`）；`withDevTools:true` 时附 `devtools:{docked,side,panel,composite}` 与 `debug`（见 §4.3）。

**「只要网页内容 + DevTools、不要 secbrowser 外壳」→ 用 `{"withDevTools":true}`**（实测合成图仅含两侧渲染面，无地址栏/标签栏/工具栏；DevTools 没开时用默认 `{}` 只取内容区）。含外壳整窗图（有时需地址栏 URL 作证据）才用 `{"chrome":true}`。

**例外（需地址栏 URL 作证据）**：OAuth `state`/token/重定向 URL 在地址栏时，用 `{"chrome":true}` 截整窗（含外壳），再红框标注地址栏关键参数。

## §3 标签管理与多任务并发

SecBrowser-Agent 的每个标签是独立浏览器上下文（Cookie/存储隔离），用稳定 `id` 寻址（`browser.listTabs` 取），**不要缓存 index**（它会随关闭/重排变化）。下列 `browser.*` / `cookie.*` / `storage.*` / `session.*` / `browser.packetList` / `browser.packetDetail` / `ws.enable` / `recon.fingerprint` 均支持可选 `tabId`——传则临时作用该标签、不切全局激活；不传行为不变（作用于 active）。

### 3.1 标签模型与默认行为

**默认行为准则（新任务 = 新建标签）**
- 启动一个新的测试任务（独立目标 / 端点 / 账号 / 用例）时，**默认先 `browser.newTab` 开专属标签**，立刻 `setTabTitle` 打业务名（如 `vuln-xss-ref` / `IDOR-A`）并取回 `id`；该任务后续所有操作（navigate / getDom / eval / screenshot / packet.* / devtools.* / session.*）**一律显式带 `tabId`**，不依赖全局激活态——多任务并发时尤须如此，否则会串到别的标签。
- 复用激活标签（不传 `tabId`）仅限三类：纯探索、单次临时查询、或明确继续同一个未关闭任务。
- **收尾关闭**：任务完成、且**确认后续不再复用**该标签（证据已落盘、会话无需回看）时，才 `browser.closeTab{id}` 或 `browser.closeTabs{mode:"others",keepPinned:true}` 收掉；拿不准是否还要用 → 先 `pinTab` 固定留着，**别急着关**（误关可 `reopenTab` 恢复，但会话 / Cookie 状态可能丢）。
- `newTab` 即独立上下文（Cookie/存储隔离），与原标签互不相通；要延续登录态用 `cloneSessionFrom` 或 `session.save` / `session.load`。

**基础**
- `browser.newTab {"url":"...","active":false,"title":"A","cloneSessionFrom":"可选tabId"}` → 返回 `id`；`active:false` 后台开不抢焦点；`title` 给标签打业务名（防多账号混）；`cloneSessionFrom` 复制某标签会话开新标签（IDOR 双账号基线）。
- `browser.listTabs` → `{activeId,count,tabs:[{id,title,url,active,pinned,muted,groupId,loading}]}`（轻量摘要，富数据用 `getTabInfo`）。
- `browser.switchTab {"id":"t2"}`（或 `toNext`/`toPrev`/`byTitleContains`/`byUrlContains` 便利参数，内部先 listTabs 解析成 id）。
- `browser.closeTab {"id":"t3"}` / `browser.closeTabs {"mode":"others|duplicates","keepPinned":true}` 批量收尾；`duplicates`=关 URL 重复标签。

**富信息 / 搜索**：`browser.getTabInfo{id}` 一次拿 `loginState`/`cookieCount`/`packetCount`（决定要不要 reauth，替代 `cookie.list`+`eval` 多轮探针）；`browser.findTab{keyword:"order"}` 多标签秒定位；`browser.reopenTab` 误关后恢复；`browser.pinTab` 固定基线标签防被 `closeTabs{mode:"others"}` 误删。

### 3.2 IDOR A/B 并排（最常用）

1. A 登录 → `session.save{name:"A"}`，B 登录 → `session.save{name:"B"}`；
2. `newTab` 各开 `http://t/order/1` 拿 `idA`/`idB`，`setTabTitle` 标 "A"/"B"；
3. `session.load{tabId:idA,name:"A"}` / `session.load{tabId:idB,name:"B"}` —— 两标签各自会话、互不串 cookie；
4. 两标签各 `repeater.send{tabId, ...}` 打同端点 → `browser.tileTabs{ids:[idA,idB],capture:true}` 合成对比图（`savedPath`，不回 base64）→ 直接进 `sec-report` 证据。

**标签级作用域（向后兼容）**：`browser.getDom`/`eval`/`screenshot`/`navigate`/`back`/`forward`/`refresh`/`packetList`/`packetDetail`/`cookie.*`/`storage.*`/`session.*`/`ws.enable`/`recon.fingerprint` 均支持可选 `tabId`——传则临时作用该标签、不切全局激活；不传行为不变（作用于 active）。`tileTabs` 在渲染层平铺，**不破坏用户当前 GUI 视图**。

### 3.3 标签富信息 / 搜索（要点）

见 §3.1「富信息 / 搜索」：`getTabInfo` / `findTab` / `reopenTab` / `pinTab` / `groupTabs`（标签分组）。多标签轻量读，富数据按需取：批量/连续操作标签前先 `browser.listTabs` 拿 `id` 集合（轻量摘要，不回 cookie/包数），逐 `id` 操作，**禁止缓存 index**；要 `loginState`/`cookieCount`/`packetCount` 等富元数据才 `browser.getTabInfo{id}`，替代 `cookie.list`+`eval` 多轮探针。IDOR 多账号对比用 `browser.tileTabs{ids,capture:true}` 出对比图落盘（不回 base64），不把多页塞进上下文。

### 3.4 多任务并发（多 Agent 同时用不同标签抓包改包）

支持两个 Agent 同时分别用两个标签抓包/改包，互不串 Cookie 与拦截状态。

| 需求 | 调用 | 说明 |
|---|---|---|
| 把任务绑到标签 | `task.begin {"name":"可选","tabId":1}` | 返回 `{ok,taskId,tabId,name}`（taskId 形如 `t2`） |
| 列任务全景 | `task.list {}` | 每项 `{taskId,tabId,name,stale,url,interceptEnabled,heldCount}` |
| 结束并清理任务 | `task.end {"taskId":"t2"}` | 返回 `{ok,cleaned}`，清理其通道/挂起项 |
| 按标签开拦截（per-tab 通道） | `packet.intercept.setEnabled {"enabled":true,"tabId":1}` | 只拦该标签请求；不传 `tabId`=全局通道（拦所有标签） |
| 查某标签挂起项 | `packet.intercept.list {"tabId":1}` | 只查该标签 per-tab 桶；不传/`null`=全局桶 |
| 放行/丢弃（带归属校验） | `packet.intercept.forward/drop {"id":N,"tabId":1}` | `tabId`/`taskId` 与被挂起项所属通道不一致报 `NOT_OWNER` |

**隔离语义**
- 每个标签的请求拦截按 `tabId` 走独立 **per-tab 通道**；`tabId` 为**数字**（来自 `browser.listTabs` 的 `id`）。未指定 tabId 的调用走**全局通道**兜底。
- per-tab 桶与全局桶**相互隔离、互不可见**：per-tab 模式下 `list{tabId}` 有 Held 项、`list{}` 全局桶为空。
- 关 per-tab 再 `setEnabled {}` **干净回退全局**，无状态污染。
- `forward`/`drop` 带 `tabId`/`taskId` 做归属校验，防止一个 Agent 误动另一个 Agent 挂起的请求。
- `GetTab` 解析顺序：`tabId` > `taskId` > active——Agent 忘带 tabId 也不会串到别人标签。

**实战用法**：两个 Agent 各自 `newTab`（或复用已有标签拿数字 id）→ `task.begin {tabId}` → `packet.intercept.setEnabled {tabId}` → 分别触发各自标签请求、改包，互不干扰。

### 3.5 项目硬隔离（多 Agent 并发单元）

把「项目」作为多 Agent 并发的隔离单元，架在 §3.4 的 tab/task 隔离之上：每个 agent 用**自己的 `agentId` 参数**声明身份（HTTP 无连接态，`agentId` 即身份），项目内创建的标签/任务/会话自动打 `projectId` 戳，跨项目操作越界返回 `PROJECT_NOT_OWNER`。完整字段/返回见 [references/api.md](references/api.md)「项目硬隔离 Project」节。

| 需求 | 调用 | 说明 |
|---|---|---|
| 创建项目 | `project.create {"projectId":"proj-a-src","agentId":"alice"}` | 创建（projectId 全局唯一 ≤64），返回 `{ok,projectId,ownerAgentId,createdAt}`；创建后该 agent 的 current 项目即指向新项目，后续 `newTab`/`task.begin`/`session.save` 自动打戳 |
| 切换当前项目 | `project.use {"projectId":"...","agentId":"..."}` | 非 owner → `PROJECT_NOT_OWNER`；不存在 → `PROJECT_NOT_FOUND` |
| 列项目 | `project.list {}` 或 `{"agentId":"..."}` | 每项 `{projectId,ownerAgentId,tabCount,taskCount,sessionCount,current}`；带 `agentId` 时只回本项目 |
| 项目详情 | `project.info {"projectId":"..."}` | `{ownerAgentId,createdAt,tabIds[],taskIds[],sessionNames[]}` |
| 关闭项目 | `project.close {"projectId":"...","agentId":"...","closeTabs":true}` | owner 关：关项目内全部标签+结束全部任务+摘除归属索引，返回 `{closedTabIds,endedTaskIds}`；非 owner → `PROJECT_NOT_OWNER` |

**隔离语义**
- 项目内创建的标签/任务/会话自动打 `projectId` 戳；`browser.listTabs`/`task.list` 带 `agentId`/`projectId` 时只回本项目资源，互不可见。
- 凡带 `agentId` 且显式携带 `tabId`/`taskId` 的调用（navigate/click/fill/eval/getDom/screenshot 等 browser.*、packet.intercept.*、task.*、session.load）在分发前统一查归属，越界返 `PROJECT_NOT_OWNER`（agent.* 控制面豁免）；`closeTab`/`closeTabs`/`task.end`/`session.load` 另有动作内联双保险。
- **未打戳资源不受校验**——隔离是 opt-in 增强，单 Agent 流程零破坏（不传 `agentId` = 旧语义，完全向后兼容）。

**实战用法（两 agent 各管一个项目）**
1. agentA `project.create{projectId:"proj-a",agentId:"A"}` → `newTab` 开页（自动打戳 proj-a）→ `navigate`/`task.begin` 在本项目内操作；
2. agentB `project.create{projectId:"proj-b",agentId:"B"}` → 同法开独立项目；
3. 两 agent 互不引用/猜测对方 `tabId`/`taskId`；任一方误操作他人资源 → `PROJECT_NOT_OWNER`，立即停手自查（禁止重试越界）。收尾各自 `project.close{closeTabs:true}` 清理。

## §4 DevTools 全功能

DevTools 改为**停靠页面右侧/底部的面板**（不再是独立窗口），并经 RPC 暴露 DevTools 全功能。dock 面板是独立 Chromium 实例，不进主渲染面截图（`browser.screenshot {}` 仍纯页面）。合规：DevTools 含 Console/Network/Sources 完整能力，仅授权靶机使用。

### 4.1 面板控制（openDevTools / selectTab / resize / close / getState）

| 需求 | 调用 | 说明 |
|---|---|---|
| 打开 DevTools 面板（dock 右侧） | `browser.openDevTools {"side":"right","width":480}` | 返回 `mode:"docked",side,ratio,activePanel,tabId,url`；`ratio`/`width` 二选一同传 → `PARAM_CONFLICT`；**无参 `{}` 恢复上次 side/ratio/activePanel** |
| 打开 DevTools 面板（dock 底部） | `browser.openDevTools {"side":"bottom"}` | 同结构 |
| 关闭面板 | `browser.devtools.close {}` | `CloseDevTools()` + 隐藏 Panel，返回 `{ok,tabId}`；**记忆保留**（只翻 `docked:false`，ratio/side/activePanel 存 `_dtStates`） |
| **切换面板视图** | `browser.devtools.selectTab {"panel":"network"}` | async 表达式 + `awaitPromise`——id 命中 + 事件序列 fire 后**回读 `aria-selected`/`selected` 才 ok**（回读验证，杜绝假成功）；窄面板溢出 tab 走 `»` 溢出菜单；多 devtools target **倒序新 target 优先**；失败**必带 code**：`INVALID_PANEL`/`DEVTOOLS_NOT_DOCKED`/`PANEL_NOT_FOUND`/`PANEL_SWITCH_FAILED`/`INTERNAL_ERROR`；内置 `panel:"__diag"` 诊断通道 |
| 查询面板状态 | `browser.devtools.getState {}` | 返回 `{ok,docked,side,ratio,activePanel,tabId}`；close 后仍可读记忆值 |
| 调节面板占比 | `browser.devtools.resize {"ratio":0.4}` | `ratio` 0.1–0.9， `side:"right/bottom"` 可选（不传保持当前） |

> **错误码位置**：`PARAM_CONFLICT`/`INVALID_PANEL`/`DEVTOOLS_NOT_DOCKED` 等在 **`result`** 里（`result.ok=false` + `result.code`），**不在 `error` 字段**——按 `error.code` 取会得 null，解析时注意。

### 4.2 CDP 透传与事件（devtools.send / subscribe / events）

| 需求 | 调用 | 说明 |
|---|---|---|
| 通用 CDP 透传（全功能） | `browser.devtools.send {"method":"<CDP方法>","params":{...}}` | 实测 `DOM.getDocument`/`Runtime.evaluate("1+1")` 返回 `value:2`；覆盖 Elements/Console/Network/Sources/Application 等所有面板。⚠️ **`result` 是 JSON 字符串需二次 `JSON.parse`**（双层编码）；⚠️ **`Debugger.enable` 用完配对 `Debugger.disable`** |
| **面板会话 CDP（sessionId 透传）** | `browser.devtools.send {"method":"...","params":{...},"sessionId":"<S>"}` | ✅ **已实测打通**：带 `sessionId` 时命令发往该 CDP 会话而非被调试页面。典型用法：`Target.getTargets` 枚举 → `Target.attachToTarget{targetId,flatten:true}` 拿 sessionId → 带该 sessionId 的 `Runtime.evaluate location.href` 返回 `devtools://devtools/bundled/devtools_app.html?...`（**不带时返回页面 URL，是对照组铁证**）。**这是操作面板内部 DOM 的唯一通道**，`selectRequest`/`selectDetailTab`/rect 计算均基于它 |
| 订阅域事件 | `browser.devtools.subscribe {"domains":["Runtime","Console","Network"]}` | 实测 Network(56 条)/Console 事件正常入队 |
| 拉取事件 | `browser.devtools.events {"limit":50}` | 每 tab 上限 5000 条，自动清理 |

**会话 ID 获取三步（操作面板 DOM 的前提）**：
```
1. browser.devtools.send {"method":"Target.getTargets"}      # 结果需连解两次 JSON
2. browser.devtools.send {"method":"Target.attachToTarget","params":{"targetId":<devtools targetId>,"flatten":true}}
3. 取返回的 sessionId，后续同面板会话命令都带它
```
⚠️ `Target.getTargets` 的 `result` 是**字符串**且该字符串内**又含一层 `result` 字段**，需连续两次 `json.loads` 才能拿到 `targetInfos`——否则会误判「target 数为 0」。

**按 Chrome DevTools 面板的能力映射**（均经 `browser.devtools.send` 透传）：
- Elements → `DOM.getDocument` / `DOM.querySelector` / `DOM.getBoxModel` / `CSS.getComputedStyleForNode`
- Console → `Runtime.evaluate`；订阅 `Runtime`+`Console` 后拉 console 日志（`Console.messageAdded`/`Runtime.consoleAPICalled`）
- Network → `Network.getResponseBody` / `Network.setRequestInterception`；订阅 `Network` 拉请求（`Network.requestWillBeSent`/`responseReceived`）
- Sources → `Debugger.enable` + `Debugger.setBreakpointByUrl` + `Debugger.evaluateOnCallFrame`
- Application → `Storage.getCookies` / `Storage.setCookie` / `DOMStorage.getDOMStorageItems`

### 4.3 页面+面板合成截图（withDevTools）

`browser.screenshot {"withDevTools":true}` 一步完成——**只输出网页渲染面 + DevTools 面板，不含 secbrowser 外壳 UI**（无地址栏/标签栏/书签栏）。页面侧走 CDP 截图，DevTools 侧对 `devtools://` 前端 target 经 `Target.attachToTarget`（flatten）+ sessioned `Page.captureScreenshot`，GDI 并排合成 PNG：`right`=页面|面板左右拼、`bottom`=上下拼，无分隔线。

`debug` 返回 **9 个键**（自校验 + 子区域几何）：

| 键 | 含义 |
|---|---|
| `dsf` | 设备像素比（实测 1.25），rect 已含此换算 |
| `canvas` | 合成图整体尺寸 `[w,h]` |
| `pageSrc` | 页面区尺寸 `[w,h]` |
| `panelSrc` | 面板区尺寸 `[w,h]` |
| `panelCtl` / `viewportExp` | 面板控制量与视口预期值 |
| `requestRect` | Network 请求列表区，**选中请求且面板在 Network 时才非 null** |
| `detailRect` | 请求详情区，同上 |
| `previewRect` | **Preview 子标签内容区**，还需 `selectDetailTab{Preview}` 已切 |

> **rect 非 null 的时序条件**：必须先 `selectRequest`（打开详情区）→ `selectDetailTab{name:"Preview"}` → **再截图**。缺任一步骤 rect 即为 null（这不是缺陷，是契约语义）。

错误码：未 dock → `DEVTOOLS_NOT_DOCKED`；与 `chrome`/`fullPage` 互斥 → `PARAM_CONFLICT`；真空白帧 → `DEVTOOLS_CAPTURE_BLANK`（hint 正常中文，无乱码）。**空白判定按「图像是否退化」（唯一色数/熵/方差），非「颜色是否够花」**——已修复过把 985 色正常面板图误判为空白的缺陷。

**完整联动链：切面板 → 选中请求 → Preview → 合成图 → VulnShot 子区域标注**
```
1. browser.devtools.selectTab {"panel":"network"}           # 切目标面板（回读 selected 才算 ok）
2. browser.devtools.selectRequest {"match":{"url":"s.js"}}  # 选中请求，打开详情区
3. browser.devtools.selectDetailTab {"name":"Preview"}      # 切 Preview 子标签
4. browser.screenshot {"withDevTools":true}                 # 合成图 + debug.rect
5. annotate.py net.png "" out.png --devtools-region preview --from-debug devtools.json
6. verify.py out.png ann.json --prove-immutable --source-img net.png
```
> 实测闭环：`rect=[884,372,510,190]` → `bbox=[884,372,1394,562]`，红框**像素级精确**框住 Preview 内容区。

> **面板区域外框标注（不选请求时）**：`r = debug.panelSrc[0] / debug.canvas[0]` 取真面板占比（勿用 `getState.ratio`，非最大化时两者对不上），配 `annotate --devtools-panel <r> --side right`。

### 4.4 面板内子交互（已打通）

面板内子交互**从「缺口」变为「已实现」，共 2 个新方法 + 1 个透传通道**（方法总数 166→168，冒烟基线需同步刷新）：

| 需求 | 调用 | 说明 |
|---|---|---|
| **选中 Network 请求** | `browser.devtools.selectRequest {"match":{"index":0}}` | `match` 支持 `index`（列表第 N 条）/ `url` / `method`；命中后**真实打开详情区**。强命中 `via=ok:doc:id:network-details-view`。返回 `{ok,via,selected:{index,url,method,status,name,detailTabs[]}}`；若面板不在 Network 会**自动切入**并在返回里带 `panelSwitched:true` + `previousPanel`（副作用可观测）。失败带 code：`REQUEST_ROW_NOT_FOUND` / `INVALID_MATCH`（空 match）/ `PANEL_UNAVAILABLE` |
| **切请求详情子标签** | `browser.devtools.selectDetailTab {"name":"Preview"}` | `name` ∈ `Headers`/`Payload`/`Preview`/`Response`/`Initiator`/`Timing`（大小写不敏感）；强命中 `via=ok:doc:id:detail-tab:<Name>`；成功即切且 `getState.activeDetailTab` 同步。失败带 code：`DETAIL_TAB_UNKNOWN` / `NO_REQUEST_SELECTED` / `DETAIL_TAB_UNAVAILABLE` |
| 子区域几何 | `browser.screenshot {"withDevTools":true}` 的 `debug.requestRect/detailRect/previewRect` | 契约见 §4.3；喂 VulnShot 用 `--from-debug` |

**`getState` 新增字段**（读状态用，均与 DOM 真实态一致）：
- `activePanel`：当前主面板（**从面板 DOM 回读，不再靠缓存**，曾因缓存导致"UI 已切但状态仍报 elements"）
- `networkPanelAvailable`：是否处于 Network 面板
- `panelTabs`：主面板 tab 清单
- `selectedRequest`：当前选中请求 URL
- `activeDetailTab`：当前详情子标签

**已知限制**：
- `selectRequest` 的 `url` 匹配当前只对请求的 **name 列**生效（`{url:"s.js"}` 命中，`{url:"example"}` 匹配不到 `?t=xxx&example.com`）；`method` 匹配已可用。需要完整 URL 子串匹配时先用 `index` 定位。
- 子标签集合以实际返回的 `detailTabs[]` 为准；图片类响应可能没有 `Preview` 标签，会返 `DETAIL_TAB_UNAVAILABLE`。

## §5 抓包分析

已捕获流量：`browser.packetList` 先 `filter` 定位（filter 按**正则**解释：`a|b`=并集、忽略大小写，非法正则回退字面并附 `filterMode`/`hint`，count=0 也给 hint 不静默空结果；命中行带 `matchedIn` 含 `origin`；`limit`/`offset` 显式传才分页、从最新往回翻；`dedup:true` 折叠同 URL 重复并回 `removed` 条数）→ `browser.packetDetail {"id":N}` 看请求/响应头与体 → `browser.replay` 重放或改包。`browser.packetDetail` 未开 economy 或需要完整头信息时带 `{"headersMaxLen":512,"skipRequestBody":true}`——曾因巨型 `Cookie` 头撑爆上下文。gzip/deflate/br 响应在 `packetDetail` 已自动先解压回明文再截断（见 §2.4）。

- `browser.packetList {"filter":"<url子串|域名|方法|状态码|origin 或正则 a|b>"}` + `browser.packetDetail {id}`
- `packet.search`：已捕获请求/响应正文全文检索（`keyword`+`scope:both|request|response`），只回命中片段 `{count,results:[{id,method,url,status,where,snippet}]}`——先搜后读，别拉全量包再本地找
- `browser.navigateAndCapture`：导航+静默捕获一跳回命中包摘要（见 §2.1）
- `packet.export` / `packet.import`（HAR 流量导出/导入）、`packet.diff`（行级 Diff）

## §6 拦截改包

`packet.intercept.setEnabled {"enabled":true}` 开启拦截 → 页面发请求后 `packet.intercept.list` 查被拦请求 → `packet.intercept.forward {"id":N,"url":"改后URL"}` 放行或 `packet.intercept.drop {"id":N}` 丢弃 → 完成后 `setEnabled false`。`packet.intercept.forward` 还可改请求头（headers 数组覆盖同名）与请求体（body 字符串）；`packet.intercept.setBreakpoints {"rules":[{"urlContains":"login"}]}` 设条件断点，命中即自动挂起，传空数组清空。`packet.intercept.get {"id":N}` 在 `forward` 前读取被挂起请求的 method/url/headers/body。

- 断点/拦截只对注册后**新发起**的请求生效（`effectScope:new_requests_only`）；已加载页面的 XHR 用 `packet.intercept.setEnabled {"replayExisting":true}` 改写后用浏览器会话重放（见 §2.4 排障纪律）。

## §7 匹配替换 / Cookie / 存储 / 会话 / CSRF

- **匹配替换（Match & Replace）**：`match.replace.add {"scope":"request|response","target":"url|header|body","find":"...","replace":"...","isRegex":false,"caseSensitive":false}` 在请求/响应发出前改写内容；`match.replace.list/remove/clear/setEnabled` 管理。`match.replace.add` 返回 `applied:false` 正常（规则要等下一次真实请求经过才命中）；去 `match.replace.list` 看 `appliedCount`（近 60 秒实际改写次数）确认是否真改到了请求（详见 §2.4）。适合批量替换 token、插入 header、修改响应体。
- **Cookie 与存储**：`cookie.list`/`cookie.set`/`cookie.delete {"domain":"...","name":"可选"}`/`cookie.import` 管理 Cookie；`storage.list/get/set/remove/clear {"type":"local|session",...}` 操作 Web 存储。判断登录态是否保持用 `cookie.list` 查 jar，而非响应 `setCookies`（后者只回显最终响应头，302 跳转的 cookie 看不到）；已登录请求自动带 jar 的 cookie，或在 `repeater.send` 显式传 `cookie` 字段（economy 下 `cookie.list` **默认不回 cookie 值**，`value` 只回 `"<len:N>"` 占位，确需具体值才显式 `includeValue:true`）。
- **会话 / CSRF**：`session.export` 导出当前页全部 Cookie+存储；`session.import` 把会话注入当前页（保持登录态做越权测试）；`session.csrf` 扫描页面 meta/input/localStorage/sessionStorage 中的 CSRF/Token；`session.save`/`session.load`/`session.list`/`session.remove` 命名会话；`autoReauth`（过期自动重认证宏）。

## §8 重放器 / 模糊测试 / 竞态 / 宏

- **重放器**：`repeater.add` 加入重放器（保留），`repeater.send` 立即发送；两者都接受 url/method/headers/body。`repeater.send` 支持 `delayMs` 限速/延迟、`useBrowserSession`（合并真实 Cookie/UA，见 §2.4）、`corsProbe`（见 §11）、`requestEcho`（排障）、`match*`（响应 grep，见 §11）、`includeBody`/`bodyMaxLen`（局部体）；**P2 指纹/入册**：返回附 `reqId`/`reqSha256`/`fpLine`（可粘台账），请求入册 packetList（`origin:"repeater"`，`packetDetail {id:reqId}` 可查完整 requestHeaders/responseBody，filter 可按 origin 过滤，corsProbe/useBrowserSession 行为不变）；**返回 `httpOk`（2xx/3xx 才 true，`ok:true` 只代表请求完成）与 `hint`（403/429/503 边缘 WAF 拦截指引）**。**换通道**：直连被边缘 WAF 拦（`httpOk:false`+hint）→ 用 **`repeater.sendInPage`**（页内 fetch `credentials:'include'`，自带浏览器指纹/Cookie，`/` 相对路径自动补 origin；返回同构 `{ok,status,httpOk,...}`，fetch 抛错给 `error`+hint 指回直连）——两通道互补定位拦截点（详见 api.md 重放器节）。
- **发前看解析快照（零发包确认最终头/cookie）**：`repeater.send {...,"resolveSnapshot":true}` 返回平铺附 `resolvedHeaders`/`resolvedCookies`（每项带 `source`:explicit（你显式传的）/session（浏览器会话注入）/jar（内置 jar 自动带）与 `fromEdge` 父域标记），发包前先确认"最终会带上哪些 cookie、各自哪来的"；失败态 `diagnostics` 追加 `edgeCookieCount`/`jarCookieCount`/`jarDomains`——`jarDomains` 直接告诉你 jar 里有哪些域的 cookie（缺失 cookie 的域名来源一目了然）；`browser.replay {"id":N,"dryRun":true}` 预演响应**始终**带完整解析快照，零发包即可确认重放会话。
- **双账号 A/B 对比（越权一键取证）**：`session.save {"name":"alice"}`（先在浏览器登录 A 账号）→ 换登录 B 账号 → `session.save {"name":"bob"}` → `repeater.abTest {"url":"...","aSession":"alice","bSession":"bob"}` 一次 RPC 拿两侧响应+`diff:{statusSame,bodySame,keyFieldDiffs}`（status 不同/双 JSON 顶层键值不同/长度不同直给）；两侧各自入册 packetList（`respSha256`/`fpLine`/失败态 `diagnostics` 全携带）；会话隔离不碰全局 jar、互不串；`aSession==bSession` 或会话不存在直接报错。仅在有登录授权、能拿到两个同权限账号时使用。
- **Intruder 模糊测试**：`intruder.run` 三种模式，标记符默认 `§`：
  - sniper（默认）：`payloads` 一维数组 + `§§` 单标记：`intruder.run {"url":"https://x/profile?id=§§","method":"GET","payloads":["1","2","3"],"mode":"sniper"}`
  - pitchfork（多列按行配对）：`lists` 二维数组 + `§0§`/`§1§` 指列：`intruder.run {"url":"https://x/login","method":"POST","body":"u=§0§&p=§1§","lists":[["admin","root"],["123","admin"]],"mode":"pitchfork"}`
  - clusterbomb（多列笛卡尔积）：同上 `lists` + `"mode":"clusterbomb"`。
  - `delayMs` 限速、`concurrency` 并发（≤32）、`maxResults` 上限。**注意**：模板里不要写 `positions` 参数；多列一律用 `§N§`（N 从 0 起）标记，单标记用 `§§`。`onlyAnomalies:true`+`baselineStatus`/`baselineLength` 只回偏离基线的异常行（详见 §11）；`autoThrottle`/`throttleMarginMs` 遇 429/503 自动退避。
- **竞态**：`repeater.race {"url":"...","method":"POST","headers":[...],"body":"...","count":5}` 并发发同一请求 5 次对比返回差异；`race.distributed` 多机 barrier 放大窗口（纯本机可只给 `total` 走本地并发）。
- **宏（应用级脚本）**：`macro.save {"name":"auth","spec":{...}}` 存请求序列+提取器；`macro.runSaved {"name":"auth"}` 反复执行；提取器（regex/json/path/header）把上一步响应注入下一步 `{{var}}`，实现动态令牌关联；支持 `when`/`else` 分支、`sign`（JWT 签名）、`assert`。

- **序列编排**：sequence.run 一次 RPC 跑多步浏览器编排（eval/navigate/wait，${var} 传值、$.token 抽变量、失败停点 stoppedAt/failedStep 明确）——认证→取 token→带 token 请求不再手工接力（详见 api.md「序列编排」节）。
- **证据指纹（E4）**：`packetList`/`packetDetail` 每包带 `reqId/reqHash/respSha256/reqSha256(deprecated)/fpLine`（`reqHash`=请求原文哈希，同 path 不同 query/body 必不同，`fpLine` sha 段=`reqhash:`；`repeater.send` 主动探针同样返回全套并入册），evidence.export 一键导出可直接过 `verify_ledger.py` 的证据行/curl（详见 api.md「证据指纹与 evidence.export」节）。
- **被动扫描 / 解码 / 报告（2026-11）**：`scan.passive` 只读已抓流量，检查安全头、Cookie 属性、CORS、敏感信息与查询反射，返回线索（不是最终漏洞判定，实战用 `minSeverity:"medium"` 降噪）；`codec.decodeCaptured {id}` 对抓包体先按 Content-Encoding/魔数解压再 `auto` 识别 JWT/hex/base64/url 解码；`evidence.report {format:"markdown|html|json",path?}` 把线索与台账合成报告，可落盘。三个方法均不改既有证据与 `evidence.export` 行为（详见 api.md 对应节）。
- **主动扫描 / Intruder 四模式（2026-11）**：`scan.active {"url":"含§的URL"}` 先发基线再逐个注入无害探针（反射串/SQLi 特征/`; echo SECBCMD`），按状态码、长度、耗时与回显给信号，`maxRequests` 含基线上限 50，所有包入册 `origin:"repeater"`；不是通用扫描器，仅授权目标可用。`intruder.run` 新增 `mode:"batteringram"`——同一载荷灌进所有 `§`/`§0§`/`§1§` 位置（与 sniper/pitchfork/clusterbomb 并列）。PowerShell 调 `scan.active` 时 JSON body 须按 UTF-8 字节发送，否则 `§` 会被本地编码改写。
- **HTTP/2 限制**：`--disable-http2` 启动时强制 HTTP/1.1（同时关 QUIC），让内置 MITM 能明文拦截/改写请求与响应；否则 h2 帧对 CEF/代理不可见，只能观察不能改。
- **内置 MITM 代理（2026-11）**：`mitm.start {"port":8899,"decryptSsl":true}` 在 127.0.0.1 起代理（不改系统代理），`mitm.status`/`mitm.stop` 查停；`decryptSsl:true` 只生成根证书、**不自动信任**，要显式 `mitm.cert.trust`。`mitm.intercept.setEnabled true` 后每个请求被挂起，用 `mitm.intercept.list/get` 查看、`forward`（可带 `url`/`body` 改写）或 `drop` 处理；关闭或停止时自动放行全部挂起请求。启动参数 `--mitm [--mitm-port 8899]` 会让浏览器自身流量也走该代理（并临时放行自签证书）。仍未提供 OAST/Collaborator 与扩展生态，不能当作完整 Burp 替代；详见 api.md「内置 MITM 代理」节。
- **WS 帧拦截与改写（2026-11）**：`ws.mitm.setEnabled` 开启后，`ws.intercept.list/get/forward/drop` 可逐帧挂起、改 payload 后放行或丢弃；`ws.rule.add/list/clear` 自动改写收发帧；`ws.inject {connId,dir,payload}` 向活跃连接注入帧。Chrome 经 HTTP 代理访问 `ws://` 会先发 CONNECT，已修复为在隧道内识别 Upgrade 请求。
- **站点地图 / 爬取 / 权限矩阵（2026-11）**：`scan.sitemap` 从抓包聚合端点；`scan.crawl` 有界爬取（含 `robots.txt`/`sitemap.xml` 发现）；`scan.authMatrix` 用多个命名会话做角色越权矩阵（以第一角色为基线）；`scan.sequencer` 做令牌随机性启发式分析。
- **发现台账与 Organizer（2026-11）**：`finding.add/import/list/get/update/remove/clear` 管理扫描线索；`organizer.save/list/remove` 收藏关注请求（按 `reqId`）。`evidence.timeline`/`evidence.compareSessions` 做会话时间线与差异对比；`evidence.report` 支持 `sarif`。
- **扩展与自动化（2026-11）**：`rpc.export` 导出机器可读契约；`agent.schedule.add/list/cancel/clear` 支持固定间隔与 5 段 cron；`capture.filter.set/clear/status` 做服务端抓包视图过滤；`project.export`/`project.import` 归档与回导台账；`codec.jwt.verify` 验签，`codec.process` 链式编解码；`mitm.cert.status`/`regenerate`/`export`/`verifyTrust` 管证书生命周期，`mitm.rule` 支持 header 改写。
- **阻断分类与限流退避**：`repeater.send` 带 `blockClass`（app=越权 403 属漏洞证据勿绕过）；`agent.setThrottle` 全局 429/503 自动退避（默认关，详见 api.md「Agent 控制」节）。
- **指纹健康与合规**：`browser.navigate` {stealth:true} 反自动化注入 + `agent.fingerprint` 回 headlessLikelihood 结论（JA3/TLS 不可仿真=已声明）；`agent.setRedaction` PII 打码默认开（详见 api.md 与 known-issues）。
- **会话隔离与连通性定性（2026-10-13）**：多台账会话共用 agent 时先 `agent.setSession {name}` 再取证，`evidence.export {sessionId}` 按会话过滤防 req# 串轮（P2-d）；端口定性用 `agent.connect {host,port}`——`verdict=refused`（重试无用）与 `timeout`（应重试）分开，本机 refused 恒 ~2s 到达、navigate 预检会误判 timeout（known-issues #24）。
- **多 Agent 并发 / 项目硬隔离（2026-10-13）**：多个 agent 同机并发时，各 agent 先 `project.create {projectId:"proj-<你>-<目标>",agentId:"<你>"}` 建项目再开工——项目内 `newTab/task.begin/session.save` 带 `agentId` 自动打戳归属，`listTabs/task.list` 带 `agentId` 只回本项目资源，操作他人项目资源 → `PROJECT_NOT_OWNER`（硬隔离，非约定）。不带 `agentId` = 单 Agent 旧语义。提示词层纪律（命名 `proj-<owner>-<name>` 防撞、绝不引用他人 tabId/taskId、遇 `PROJECT_NOT_OWNER` 立即停手自查映射）+ 完整 RPC 契约见 api.md「项目硬隔离 Project」节。
- **参数提炼与越权裁决**：`browser.extractParams` 枚举疑似 ID 参数（wrapper 返回，`suspiciousId` 项附 `suggestedCompare` 给出同源对比端点建议 self/ab，`confidence` 标注，辅助越权 A/B 最短路径）；SPA/前后端分离站点改用 **`browser.extractEndpoints`**——聚合当前页 XHR/fetch 包流，去重+路径模板化（数字段→`{id}`）+参数抽取（query/path/body，同一词表口径 `suspiciousId`+`suggestedCompare`），每端点带 `sampleReqId`/`sampleReqHash` 可回 `packetDetail` 取证、可直接重放；`minReq` 过滤低频、`includeStatic:true` 才含静态资源；`idr.*` 响应带去噪裁决 `verdict`（safe/violated/inconclusive，详见 api.md 越权节）。

## §9 源代码审计

`source.tree` 看文件结构 → `source.search {"keyword":"password"}` 全站搜关键词（返回路径+行号）→ `source.readFile {"path":"127.0.0.1/pikachu/index.php"}` 读文件（用 `start`/`end` 只读相关行，`totalLines`+`truncated` 标明是否截断，切勿一上来读整文件整站）。`repeater.send` 不回显 302 Location/Set-Cookie，定位登录后跳转页靠 `source.readFile` 读登录源码的跳转目标，而非依赖重放响应。

## §10 跨 skill 协同（发现即回流报告 + 工具接力）

> 协同路由总表见 `sec-workflow` §3（单一真相源）。本节只给**浏览器侧的具体集成步骤**。

浏览器里证出的漏洞，别停在"我看到弹窗了"，要立刻变成可交付报告与可复用利用输入。

### 10.1 浏览器取证 → sec-report 闭环（最常用）
1. 取证：用 secbrowser 原生 RPC（`repeater.send` 取响应体、`intruder.run` 跑批量 payload）或网安工具（sec-toolbox）取证，**避免手写 Python 脚本**。如 SQLi 直接 handoff sqlmap **仅证明注入存在（检测模式，不拖库/不读数据/不删数据）**，而非脚本逐 payload 重放；`browser.*` 仅用于需引擎验证的弹窗/截图。
2. 取数据：`browser.packetDetail`/`browser.replay` 拿真实请求包；`browser.screenshot` 取 PoC 截图（`result.data` 为 base64 → 解码落盘为 `V01_xxx.png`）。解码片段（**勿把 base64 留上下文**）：
```powershell
$b64 = (Invoke-SecAgent 'browser.screenshot' '{}' | ConvertFrom-Json).result.data
[IO.File]::WriteAllBytes('V01_poc.png', [Convert]::FromBase64String($b64))
```
3. 组装 findings JSON，字段严格对齐 `sec-report` §1.1：`id/title/type/severity/cwe/owasp/endpoint/method/parameter/root_cause/reproduction/poc/impact/remediation/status/evidence`。
4. 调 `sec-report` 生成 **Markdown（.md）报告**：找齐"截图+请求包+回显"后，由 `sec-report` 按 §1.1 schema 汇总并落盘 `.md`（结构见其 §6、输出路径见 §10）。**不再调用导出器、不额外产出 JSON/CSV/SARIF。**
5. 截图随 `sec-report` §二 复现详情引用交付。
> 铁律：`sec-report` 是报告终点，只吃真实复现；浏览器端负责把"截图+请求包+回显"收齐，绝不臆造。

### 10.2 浏览器发现 → sec-toolbox 接力（+ 原生 handoff）
页面/流量里发现可疑端点或参数、需批量或深度利用时，handoff 给 `sec-toolbox`（路由 15 类意图→工具）：
- 回显 `sql syntax error` 的注入点 → sqlmap **仅证明注入存在（不拖库/不读数据/不删数据）**
- 目录枚举空间 → ffuf 爆破
- 弱口令面 → hydra
- handoff 时把"端点+参数+请求样本"作为上下文传出，不要重复探测。这类批量/深度利用**优先走网安工具而非手写 Python 脚本**。
> **原生 handoff**：浏览器已拿到精确请求/端点、只需一次性检测模式取证时，可直接 `handoff.tool {"tool":"sqlmap|ffuf|hydra","target":{...},"mode":"detect"}` 调 `C:\Tools` 工具（安全红线见 §11）。**`tool` 枚举只有这三个**（签名见 `references/api.md` F9），**其余 10 个工具（dalfox/nuclei/jwt_tool/fscan/hashcat/tshark/searchsploit/cai-tools…）F9 不支持，须 `Skill` 加载 `sec-toolbox` 直调**。**批量/深度/反复利用仍优先按 `sec-workflow` 路由到 `sec-toolbox` 走标准流程**——两者不冲突：原生 handoff 是浏览器侧一键取证，sec-toolbox 是工具侧编排。

### 10.3 IDOR A/B 成套路（命名会话 + idr.compare）
1. 账号 A 登录 → `session.save {"name":"A"}`；账号 B 登录 → `session.save {"name":"B"}`。
2. 取 A 请求：A 登录态下发一次目标请求，`browser.packetDetail` 或拦截拿完整请求（含 A 的 Cookie）。
3. `session.load {"name":"B"}` → 以 B 登录态发同一请求拿 B 请求。
4. `idr.compare {"requestA":{...A...},"requestB":{...B...}}` 比响应 Diff，定位越权差异。`session.list` 查看已存、`session.remove` 清理。

### 10.4 爆破/枚举安全默认值
`intruder.run`/`repeater.race` 打认证/验证码/邀请码时**必须设 `delayMs`（建议 ≥300ms）**，避免触发限流或把账号锁死；弱口令测试前确认目标允许且属授权范围。

### 10.5 排错
- 应用起不来：确认 `SecBrowser-Agent.exe` 已 `dotnet publish`（路径见 `launch.ps1`）；否则先发布。
- 端口连不上：跑 `launch.ps1` 确认输出 `READY`/`ALREADY_RUNNING`；或 `agent.status` 探活。
- **navigate 回 `TARGET_TIMEOUT`/`TARGET_UNREACHABLE`**：看 `data.diagnostics.verdict`（`dns_fail`｜`refused`｜`transient_failure`）与 `attempts[]` 逐跳耗时；`transient` 按设计已重试 3 次。⚠️ 本机防火墙静默丢包（无 RST）→ **refused 不可注入、timeout≠refused**，详见 [references/known-issues.md](references/known-issues.md) #1。
- **eval 返回 `EVAL_TIMEOUT`/`EVAL_PROMISE_UNSUPPORTED` 或对象结果可疑**：挂起 Promise 被 GC、`returnByValue` 丢 subtype 均已修（known-issues.md #3/#4）；`undefined`/`null`/裸 Promise 三态判读见 api.md `browser.eval` 行。HTTP 层非法 JSON（正则/引号未转义）→ `-32700`+`JSON_PARSE`（data 回显出错位置±40 字符 `context`+`suspects`）；复杂 JS 免转义走 `scriptFile`（与 `script` 二选一）。
- **navigate `ok:true` 但 `finalUrl` 是旧地址（假 complete）**：启动竞态已修；升级后仍现此症状先核对构建时间戳。
- WS 改帧：`ws.*` 只读（观察）；**内建 WS MITM（`ws.mitm.*`）已实装**（2026-10-13 实测：`ws.mitm.setEnabled` 起本地中继默认监听 8892 + `ws.intercept.list/get/forward/drop`；端到端截帧需 CEF 代理+WS 页面，api.md 能力索引 F4）；亦可走 `--proxy` + mitmproxy/Burp 外链，端到端步骤见 [references/fingerprint_bypass_playbook.md](references/fingerprint_bypass_playbook.md)。
- 进程在但 8890 无监听：多为 CEF 浏览器子进程初始化失败（如非交互会话缺少窗口站）；结束 `SecBrowser-Agent` 与 `CefSharp.BrowserSubprocess` 后重拉，仍不行需在有交互桌面的会话启动。

## §11 高级能力索引（单一权威）

> 决策模式 + 接入点 + 安全红线。完整参数/返回见 [references/api.md](references/api.md) 末尾相关节（能力索引 / 逻辑漏洞测试助手 / 上游代理等）。本节为浏览器侧全部高级能力的**唯一索引**，消除原「能力总览」与「能力索引」两处重复罗列。

| 功能 | 方法 | 何时用（接入点） |
|---|---|---|
| 取证 / 重放 | `repeater.send`（`delayMs` 限速）/ `repeater.race`（并发竞态） | 取响应体、并发竞态 |
| 模糊测试 | `intruder.run`（sniper/pitchfork/clusterbomb，标记 `§§`/`§N§`，`delayMs`/`concurrency`≤32） | 批量 payload |
| 请求编排 | `macro.run`/`macro.save`/`macro.runSaved`（提取器注入 `{{var}}`，支持 `sign`/`when`/`else` 分支） | 动态令牌关联 |
| 改包重放 | `packet.intercept.*`（setEnabled/list/forward/drop/setBreakpoints） | 请求挂起改 URL/头/体 |
| IDOR A/B | `session.save`/`session.load` + `idr.compare`/`idr.matrix`（N 角色矩阵） | 跨账号越权 |
| 项目硬隔离 | `project.create`/`use`/`list`/`info`/`close`（带 `agentId`） | 多 Agent 并发：每 agent 独立项目命名空间，tab/任务/会话自动打戳，越界 `PROJECT_NOT_OWNER`（单 Agent 零破坏，见 §3.5） |
| 抓包 / Cookie / 会话 / CSRF | `browser.packetList`/`packetDetail` · `cookie.*` · `session.export/import/csrf` | 流量/Cookie/会话 |
| 上游代理 / WS | `--proxy host:port` 启动（可靠；`launch.ps1 -Proxy host:port` 透传）/ `proxy.set`（运行时，尽力而为）/ `ws.enable`+`ws.list`+`ws.frames`（只读观察）/ 内建 WS MITM `ws.mitm.*`（**已实装**：本地中继+拦截列表/改写，端到端截帧需 CEF 代理+WS 页面） | 链式转发 / WS 帧改包——内建中继或 `--proxy` 外链（Burp 可直接改帧），步骤见 [fingerprint_bypass_playbook.md](references/fingerprint_bypass_playbook.md) |
| 源码审计 | `source.tree`/`source.search`/`source.readFile` | 网站源码读/搜 |
| 渲染 / SPA 保真 | `browser.renderHtml` · `browser.waitForSelector`/`waitForNetworkIdle` | 异步加载断言 |
| 白盒映射 | `whitebox.index` / `whitebox.map` | 浏览器证到可疑端点后，把请求映射到仓库源码行（route→param→sql），闭环白盒审计。需本地仓库路径 |
| 分布式竞态 | `race.distributed` | 单机竞态不够时多机 barrier 放大窗口；纯本机可只给 `total` 走本地并发 |
| 测试数据播种 | `seed.setEnabled` / `seed.run` | 生成 email/phone/姓名等测试数据喂 Intruder/接口，替代手写 Faker |
| 盲注基线 Diff | `diff.autoBaseline` | 盲注/半盲注：自动采基线 + 忽略动态噪声，只回真实偏差，省 token |
| 响应 grep | `repeater.send`/`intruder.run` 的 `match`/`matchContext`/`matchScope`/`contextLines` | 命中只回命中行 ±`contextLines` 片段（`hits` 数组 + 结构化 `grepContext:[{lineNo,text,isMatch}]`）；未命中 `hits:[]`+`truncated:true`；`matchContext` 四作用域（responseBody/responseHeaders/status/request）均生效；字符串与 int(0-3) 兼容；`responseBody` 置空，**绝不回整包，省 token** |
| 智能限速 | `intruder.run` 的 `autoThrottle`/`throttleMarginMs` | 遇 429/503 自动退避，降封禁概率 |
| GraphQL | `graphql.introspect` / `graphql.build` | 对 GraphQL 端点自省 + 生成请求模板直交 `repeater.send` |
| 编解码 | `codec.*`（Base64 / URL / Hex / JWT） | 请求/响应编解码 |
| 限流探测 | `ratelimit.probe` | 回汇总（statusCounts/limitedCount/windowGuessSec），不逐条读响应 |
| 业务断言 | `assert.check` / 宏 `assert` 步骤 | 业务不变量/回显判定，只回 pass/fail |
| Webhook 回调 | `webhook.start` / `webhook.list` | 本地 OOB 回调模拟器（盲 SSRF/盲 XSS）+ 公网 Collaborator 配合 |
| 原生 handoff | `handoff.tool` | 浏览器证到端点需 CLI 工具时，**一次性检测模式**直接调 sqlmap/ffuf/hydra（见下红线） |
| CORS 一跳判定 | `repeater.send {"corsProbe":true,"includeBody":false}` | 自动带 `Origin` 直回 `{cors:{acao,acac,location,contentType,verdict,exploitability,note}}`（`REFLECT_ACAC/REFLECT_NO_CREDENTIALS/CREDENTIALS_WITH_WILDCARD/ACAC_ONLY/WILDCARD_ACAC/WHITELIST_OK/CLEAN/NO_RESPONSE` 八值判定，exploitability 直给可利用性结论） |
| 登录态探针 | `agent.reconSummary`（+`{"includeForms":true}`） | 一次出 STATUS/COOKIES/SESSION 三行结论 + 表单审计，替代 3-RPC 探针（见 §12） |
| **DevTools 面板会话** | `devtools.send {"sessionId":S}` | 操作面板内部 DOM 的唯一通道；先 `Target.getTargets`→`Target.attachToTarget` 拿 sessionId。完整三步与解析坑见 §4.2 |
| **选中 Network 请求** | `devtools.selectRequest {"match":{index\|url\|method}}` | 打开请求详情区；强命中 `via=ok:doc:id:network-details-view`；副作用 `panelSwitched`/`previousPanel` 可观测；失败码 `REQUEST_ROW_NOT_FOUND`/`INVALID_MATCH`/`PANEL_UNAVAILABLE`。见 §4.4 |
| **切请求详情子标签** | `devtools.selectDetailTab {"name":"Preview"}` | `Headers`/`Payload`/`Preview`/`Response`/`Initiator`/`Timing`；强命中 `via=ok:doc:id:detail-tab:<Name>`；失败码 `DETAIL_TAB_UNKNOWN`/`NO_REQUEST_SELECTED`/`DETAIL_TAB_UNAVAILABLE`。见 §4.4 |
| **DevTools 子区域证据** | `screenshot {"withDevTools":true}` → `debug.requestRect/detailRect/previewRect` | 选中请求+切 Preview 后 rect 非 null，可直接喂 VulnShot `--from-debug` 做子区域标注（见 §4.3 / §10） |

**接入要点**
- WS 现状：`ws.*` 只读观察；**内建 WS MITM（`ws.mitm.*`）已实装**（2026-10-13 实测中继端口+拦截列表；端到端截帧需 CEF 代理+WS 页面，api.md 能力索引 F4），亦可走 `--proxy`+mitmproxy/Burp（端到端步骤见 [references/fingerprint_bypass_playbook.md](references/fingerprint_bypass_playbook.md)）。盲 SSRF/盲 XSS 等 OOB 外带需你自己的回调服务（见 `webhook.start` / Collaborator/interact.sh/自建 HTTP），应用负责构造+发送，回调接收在外部平台。
- 盲注基线 Diff 与响应 grep 直接服务 §12 的 Token 节流：盲注比对优先 `diff.autoBaseline`（只回偏差）；读响应优先 `repeater.send`/`intruder.run` 的 `match` 前置过滤——命中只回 `grepContext` 片段、`responseBody` 置空，**不把整包拉回上下文**。
- GraphQL 生成的模板直接喂 `repeater.send`（§8），不走 GUI。

**原生 handoff 安全红线（强制，跨项目生效）**
- 仅 `mode="detect"`（证明存在、取证据）；**严禁** `--dump`/读数据/`--sql-shell`/`--os-shell`/删数据等任何越权/破坏式参数。
- 仅允许白名单工具参数透传（hydra 需 `{user,passlist,service}`）；危险参数一律拒绝。
- 目标须授权；未授权不调。批量/深度利用仍优先按 `sec-workflow` 路由到 `sec-toolbox` 走标准流程；原生 handoff 适用于浏览器已拿到精确请求、需一次性取证的情形。
- 运行环境要求：分布式竞态需多机均部署 Agent；WS MITM 需启用 CEF 代理且本机可达中继端口；原生 handoff 需 `C:\Tools` 下存在 sqlmap/ffuf/hydra。

## §12 Token 节流（最小读取 SOP）

> 目标：让 SecBrowser-Agent 在**应用侧**完成"搜索/比对/断言/截断"，只把结论性小数据回传，避免整页 HTML、整包响应体、base64 截图塞进上下文。核心手段 = 全局经济开关 + 范围化读取 + 差异/异常优先。与 §10 互补：浏览器侧只收"截图+请求包+回显结论"。

**默认已开启，按需取全（无需开局 setEconomy）**
- SecBrowser-Agent **进程启动即默认开启节流**（`Economy.Enabled=true`、`MaxBodyLen=512`、`MaxHeadersLen=512`、`StripBase64=true`、`StripCookieValues=true`），无需开局发 `setEconomy`。仅当确需全量/关闭才显式 `agent.setEconomy {enabled:false}`（或调更激进阈值如 `maxBodyLen:256`）；`getEconomy` 可随时回显。
- 默认效果：`repeater.send`/`repeater.race`/`intruder.run`/`browser.packetDetail` 响应体**自动截断到 `maxBodyLen`**；`browser.packetDetail` 头值另按 `maxHeadersLen` 兜底截断（与显式 `headersMaxLen` 取较小值）；`cookie.list` 的 `value` 回 `"<len:N>"` 占位（要真值才显式 `includeValue:true`）；`browser.screenshot` 不回 base64、落盘返回 `savedPath` —— 统一省 70–90%。
- **agent 按需取全（不关全局）**：任何 RPC 想拿完整数据，用 per-call opt-in 即可，全局节流不受影响 —— `repeater.send`/`intruder.run`/`packetDetail` 传 `includeBody:true`+`bodyMaxLen:0`；`cookie.list` 传 `{"includeValue":true}`；`source.readFile` 用 `start`/`end` 或放宽范围；`getDom` 用 `root`/`pick` 或放宽 `textMaxLen`；`match` 命中只回 `grepContext` 片段、`responseBody` 置空。
- ⚠️ 红线不变：仅改"截断/落盘"，不触及任何方法语义、安全约束与 sqlmap 检测模式。

**最小读取要点（详细规则见 api.md「Token 节流（增强）」N1/O1–O6）**
1. **先搜后读，读用行范围**：源码/流量定位用 `source.search`/`packet.search`（只回 `path:line:snippet`）；定位到具体文件后 `source.readFile` 用 `start`/`end` **只读相关行**，**切勿一上来读整文件整站**。
2. **DOM 已截断 + 范围化**：`browser.getDom` 的 `text` 内置截断到 `textMaxLen`；只关心某表单/区域时用 `root:"#login-form"`+`pick:["inputs","links"]` **只回该子树字段**，不拉整页。同页多次断言复用已读快照，不重复 `getDom`。
3. **应用侧断言，只回 pass/fail**：业务不变量/回显判定用 `assert.check` 或宏 `assert` 步骤；`idr.compare`/`packet.diff` 只回 `added`/`removed` 差异。盲注/半盲注比对优先 `diff.autoBaseline`（自动基线+抑噪，只回真实偏差）。
4. **模糊测试用 onlyAnomalies**：`intruder.run` 加 `onlyAnomalies:true`+`baselineStatus`/`baselineLength`，**只回偏离基线的异常行**（`summary` 始终返回 statusCounts/lengthStats）；`previewMaxLen`（默认 120）兜底。`concurrency`≤32、`delayMs` 限速。
5. **抓包必先 filter**：定位具体请求一律 `browser.packetList {"filter":"<url子串|域名|方法|状态码|origin 或正则 a|b>"}`（filter 按正则解释，命中行标 `matchedIn:"url|domain|method|status|origin"`，非法正则回退字面并给 `filterMode`/`hint`，不用再猜为什么命中；`limit`/`offset` 显式传才分页，从最新往回翻），命中后单跳 `packetDetail`，**禁止裸拉长列表再人工过滤**。CORS 头判定优先一次 RPC（见 §11）。导航新页面并抓包用 `browser.navigateAndCapture` 一跳回命中包摘要。
6. **截图落盘不内联**：开了经济开关后 `browser.screenshot` 自动 `data:null`+`savedPath`；未开时也须手动解码落盘为 `V01_xxx.png` 并在报告引用路径，**绝不以 base64 内联**。
7. **限流自动判**：`ratelimit.probe` 回汇总，不逐条读响应。

**会话前置与探针范式（消除"反复证伪登录态"的 token 黑洞）**
8. **登录态判定用单次 reconSummary（替代原 3-RPC 探针）**：判断是否仍登录**不读 `getDom` 全文**，改用一次 `agent.reconSummary` —— 它合并 `status`+`cookie` 名+**登录态结论**+标签页，**不回 cookie 值**，只出 `session:true/false` + `cookies:{count,names}` 小结构。比原 `agent.status`+`cookie.list`+`browser.eval` 三轮省 2 次往返 + 冗余返回。CSRF 开局审计加 `{"includeForms":true}`：一跳附回 `forms:[{action,method,hasFormhash,hasCsrfToken,inputNames[]}]`（**不回 input value**），替代 `browser.eval` 两跳拿 `FORMS=0/formhash=NONE`。
9. **结论只出三行**：`reconSummary` 返回直接提炼成 `STATUS / COOKIES(数量或关键名) / SESSION(是|否)` 三行入上下文；**不把任何 RPC 原样返回贴进来**。开局（探测需登录端点前）先跑一次确认 `SESSION=True`，同域后续请求不再反复证伪。
10. **读全响应时只摘要**：确需看完整响应时，`repeater.send` **默认 `includeBody:false` 不回 body**；要局部体显式 `includeBody:true,bodyMaxLen:N`（N≤200）只抽片段；命中场景优先 `match`（见 §11「响应 grep」，"绝不回整包"）。
11. **复用当前页，勿重导**：同一资产 URL 未变时复用已开页面不重复 `navigate`；必须导航用 `domcontentloaded` 而非 `networkidle`。
12. **多标签轻量读，富数据按需取**：见 §3.3（`listTabs` 拿 `id` 集合轻量摘要、富元数据才 `getTabInfo`、禁止缓存 index、IDOR 对比用 `tileTabs` 落盘）。
13. **cookie.list 必带 domain 过滤，绝不全量导出**：仅核对某域会话属性时用 `{"domain":"子串"}`，economy 下**默认不回 cookie 值**（`value` 只回 `"<len:N>"` 占位，`name/HttpOnly/Secure/SameSite` 已够）；确有需要具体值才显式 `includeValue:true`。与第 8 条一致：登录态判定走 `reconSummary`，不靠 `cookie.list` 全量。DOM 索引用 `browser.domSearch {"keyword"/"regex"}` 先搜后读——只回 `{url,title,count,hits:[{snippet,context}],truncated}` 片段（命中 0 即 `count:0`，返回体 <2KB），替代拉 2 万字符全量 `getDom` 再本地 `find`。

## §13 人机协作纪律（暂停告知规范）

> 适用：工作流中确需用户手动操作（登录、填表、二次确认、滑块验证等）而暂停时。纯自动化步骤不暂停、不回头询问。

1. **只给一句模糊指令**：格式 = "在 secbrowser 里【干什么】"，例如"完成登录后回复'继续'""过一下验证码后回复'继续'"。只说要做的动作，**不指明按钮/元素的具体位置**——页面已渲染在用户眼前，点哪由用户自己看。
2. **不给按钮位置，不分析页面**：**禁止**给出目标元素的具体位置（不写"右上角蓝色登录按钮""页面中部红色提交按钮"，也不写 `#submit` 这类选择器）；**禁止**罗列/分析页面内容（不得粘贴 DOM、枚举 inputs/links、解释"我检测到哪些表单/参数"）。页面长什么样、按钮在哪，都由渲染出来的页面本身呈现，不在文字里复述或指位。
3. **用渲染工具展示页面**：暂停前先由 `secbrowser-agent` 打开目标界面并渲染出来，用户直接看页面操作；文字只做"点这里"的指向，不替代页面本身。
4. **停等"继续"**：渲染+简短指令后停下，等用户回复"继续"再恢复；不重复确认、不回退已完成资产。
5. **禁长篇分析**：暂停消息控制在 1–2 句，绝不做页面结构解读、漏洞推理或步骤铺垫——那些在 AI 内部完成，不占用与用户的对话。

**开局前置检查（消除"反复证伪登录态"的 token 黑洞）**
- 探测**需登录**的端点（如 `user/info`、`order/*`、个人中心）前：① 先用渲染工具让用户证明已登录（如右上角头像/昵称截图）；② 再跑一次 §12 第 8 条的**合并登录探针**确认 `SESSION=True`；③ 之后才批量打需登录接口。
- 此前置**只需做一次**；同一会话内后续同域请求直接复用 `SESSION=True` 结论，**不再每个接口都证伪一遍**——实战中这类"同一事实反复确认"约占一半冗余调用，应直接消掉。

> **旧版实战建议勿照搬**：旧指南"一律停用 `packetDetail`/`storage`、repeater 不带 cookie 反复重试"**已过时**——① `packetDetail`/`storage` 对返回非空的目标仍有效，改为"对当前目标先探一次，空返回即跳过"；② 新版本 `repeater.send` 支持显式 `cookie` 字段且浏览器 jar 自动带 cookie，登录态流程优先走浏览器（`navigate` 自动带 jar），用 `repeater.send` 时显式传 `cookie` 而非手工反复试。

## §14 安全约束（必须遵守）

- **登录/认证测试**：在用户授权的目标（本地靶机或明确授权范围）上可自由操作登录页、填写账号/密码字段、测试认证绕过/弱口令/登录处注入/会话固定等登录相关业务逻辑，不自动暂停。
- **人工优先**：用户操作浏览器时 Agent 暂停，需用户同意后 `agent.resume`（暂停时的告知规范见 §13）。
- **拦截开启时**：所有请求被挂起，放行/丢弃应在用户知情下进行。
- 渗透测试仅限用户授权的本地靶场（如 pikachu）或明确授权目标；禁止对未授权目标发起测试。

## 附录 B：资源

- [references/api.md](references/api.md)：全部方法参考表、参数与返回说明（单一真相源）。
- [references/known-issues.md](references/known-issues.md)：已知问题、环境限制与故障注入口径（**开测前过一遍**；含"本机 refused 不可注入"等实测结论）。
- 启动脚本：`launch.ps1`（技能目录下）。
- 协同路由：`sec-workflow` §3（单一真相源）；报告终点 `sec-report`；工具接力 `sec-toolbox`；业务表单知识 `vulbox-report`；截图标注 `VulnShot`。
