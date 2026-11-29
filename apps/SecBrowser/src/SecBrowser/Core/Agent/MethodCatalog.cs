using System;
using System.Collections.Generic;
using System.Linq;

namespace SecBrowser.Core.Agent;

/// <summary>
/// 方法目录：Agent 全部 RPC 方法的单一真相源（schema 自发现，呼应优化 backlog 2.1/2.2）。
/// 仅描述元数据，不参与分发（分发仍由 AgentServer.Execute 的 switch 执行，避免回归）。
/// rpc.methods / rpc.methodSchema 由此读取；弃用别名在此登记。
/// </summary>
public sealed record ParamSpec(string Name, string Type, bool Required = false, string Desc = "");

public sealed record MethodMeta(
    string Name,
    string Category,
    string[] Returns,
    ParamSpec[] Params,
    string[]? Preconditions,
    string Since,
    string[]? Aliases);

public static class MethodCatalog
{
    // 弃用别名 -> 规范方法名。调用别名仍可用，但响应带 deprecated 标记（呼应 2.2）。
    private static readonly Dictionary<string, string> AliasToCanonical = new()
    {
        ["packet.list"] = "browser.packetList",
    };

    public static IReadOnlyList<MethodMeta> Methods { get; } = new List<MethodMeta>
    {
        // ===== agent.* =====
        M("agent.status", "agent", new[]{"ok","version","state","packetCount","evidenceCount","throttle","pageDead","headless"}, null, new[]{"throttle={enabled,currentStrategy,baseMs,maxMs,perHost,maxRetries,perHostState}", "currentUrl 为 chrome-error:// 时附 pageDead:true,恢复导航后自然消失; 正常态不出现该键"}, "2026-08"),
        M("agent.schedule.add", "agent", new[]{"ok","id","name","method","delayMs","intervalMs","hint"}, new[]{ P("method","string",true,"要执行的本机 RPC 方法名"), P("params","object",false,"传给该方法的 params 对象"), P("name","string",false,"任务名,缺省=method"), P("delayMs","int",false,"首次执行前延时,0..86400000"), P("intervalMs","int",false,"0=一次性;否则 1000..86400000 毫秒周期"), P("cron","string",false,"5 段 cron(分 时 日 月 周),与 intervalMs 二选一;命中时执行") }, new[]{"任务登记在 BackgroundWork,窗口关闭时随其他后台任务回收", "cron 每分钟检查一次,支持 *、数字、逗号与 */N"}, "2026-11"),
        M("agent.schedule.list", "agent", new[]{"ok","count","items"}, null, null, "2026-11"),
        M("agent.schedule.cancel", "agent", new[]{"ok","id","cancelled"}, new[]{ P("id","long",true,"调度任务 id") }, null, "2026-11"),
        M("agent.schedule.clear", "agent", new[]{"ok","cancelled"}, null, null, "2026-11"),
    M("agent.health", "agent", new[]{"ok","pid","uptime_sec","version","headless","keepalive","supervised","expectedLifetimeSec","packetCount"}, null, new[]{"supervised=是否受 launch.ps1 -KeepAlive 监督(进程意外死亡会被拉回); expectedLifetimeSec=启动方声明的预期存活秒数(null=未声明,不预期自动消失)——调用方在采集之前即可判读实例寿命,不必等连接被拒"}, "2026-10"),
    M("agent.stealth.reset", "agent", new[]{"ok","tabId","cleared","hint"}, new[]{ P("tabId","int",false,"目标标签，缺省=当前标签") }, null, "2026-10"),
        M("agent.setThrottle", "agent", new[]{"ok","throttle"}, new[]{ P("enabled","bool",false,"默认 false(关闭=无自动退避)"), P("baseMs","int",false,"0..60000,默认 500(基础等待)"), P("maxMs","int",false,"0..300000,默认 8000(单次等待上限)"), P("strategy","string",false,"expo(默认,指数)|fixed(固定); 非法值报错"), P("perHost","bool",false,"按 host 分别计连续限速次数") }, new[]{"作用于 repeater.send 与 browser.navigate：429/503 或带 Retry-After 时自动退避(≤3 次)，回 throttled/retries/waitedMs；Retry-After 优先，均不超过 maxMs", "ratelimit.probe 探测到限速后默认自动启用并写入 perHostState(autoFeed=false 可关)"}, "2026-10"),
        M("agent.setEconomy", "agent", new[]{"enabled","maxBodyLen"}, new[]{ P("enabled","bool",true,"是否开启省 token 截断"), P("maxBodyLen","int",false,"单 body 截断上限(字节)"), P("maxHeadersLen","int",false,"头块截断上限(字节),默认 512"), P("stripCookieValues","bool",false,"economy 下 cookie.list 回占位 <len:N>,默认 true"), P("stripBase64","bool",false,"截图不回 base64"), P("defaultFields","array<string>",false,"省字段列表") }, null, "2026-08"),
        M("agent.getEconomy", "agent", new[]{"enabled","maxBodyLen","maxHeadersLen","stripCookieValues","savedBytes","savedSince"}, null, null, "2026-08"),
        M("agent.setResponseLimit", "agent", new[]{"ok","maxResponseBytes","hint"}, new[]{ P("maxResponseBytes","long",false,"响应体硬上限(字节),默认 2MB,clamp 64KB..512MB") }, new[]{"硬上限,超限停止读取回 truncated:true+hashScope:truncated; 与 bodyMaxLen(回显截断)两层独立,进程保护优先", "调用方 respSha256 截断时基于已读部分——台账须校验 hashScope"}, "2026-10"),
        M("agent.getResponseLimit", "agent", new[]{"ok","maxResponseBytes"}, null, null, "2026-10"),
        M("agent.reconSummary", "agent", new[]{"summary"}, new[]{ P("includeStorage","bool",false,"附带 localStorage/sessionStorage 键名"), P("includeForms","bool",false,"附带 forms 结构(不回 input value,2026-10)"), P("includeRecentPackets","int",false,"附带最近 N 条包摘要") }, null, "2026-08"),
        M("agent.pause", "agent", new[]{"paused"}, null, null, "2026-08"),
        M("agent.resume", "agent", new[]{"resumed"}, null, null, "2026-08"),
        M("agent.terminate", "agent", new[]{"terminated"}, null, null, "2026-08"),
        M("agent.setRedaction", "agent", new[]{"ok","pii","mask","patternCount","hint"}, new[]{ P("pii","bool",false,"PII 打码开关,默认 true(合规护栏默认开)"), P("mask","string",false,"partial=保留前3后4(默认)|full=全星号"), P("patterns","array<string>",false,"附加自定义正则(默认手机/身份证/邮箱/银行卡四类仍生效)") }, new[]{"作用于 packetDetail.requestBody/responseBody、repeater.send.responseBody、evidence.export curl 体; pii:false 返回合规风险 hint"}, "2026-10"),
        M("agent.setSession", "agent", new[]{"ok","session","hint"}, new[]{ P("name","string",false,"会话名(≤64 字符); 省略或空串=清除") }, new[]{"会话作用域: 设定后入册的包带 Session 戳,evidence.export {sessionId} 按此过滤——防多台账会话共用 agent 时 req# 串轮; 此前入册的包保持原 Session 不变"}, "2026-10"),
        M("agent.setStorePersistence", "agent", new[]{"ok","enabled","path","bodyHashOnly","restored","restoredCount","writeFailures","hint"}, new[]{ P("enabled","bool",false,"默认关闭:不传 enabled 且不传 path/restore=关闭分支;显式 true 或给 path 才启用"), P("path","string",false,"给 path 即启用;默认 %LocalAppData%\\SecBrowser\\packet-store.jsonl"), P("bodyHashOnly","bool",false,"true(默认)=体只存 sha256;false=全文+打码"), P("restore","bool",false,"恢复包进内存,回 restored:true+restoredCount;需已启用") }, new[]{"Add() 同步 append JSONL,失败不打断入册(writeFailures 计数);默认关闭零开销", "恢复后 agent.status.storePersist 可见;关闭时不回该键", "启用后仍需 restore:true 才恢复包与 req#"}, "2026-10"),
        M("agent.getStorePersistence", "agent", new[]{"ok","enabled","path","bodyHashOnly","restoredCount","lastRestoredId","writeFailures"}, null, null, "2026-10"),
        M("agent.connect", "agent", new[]{"ok","host","port","verdict","ms","resolved","hint"}, new[]{ P("host","string",true,"主机名或 IP"), P("port","int",true,"1..65535"), P("timeoutMs","int",false,"100..60000,默认 5000(宽松——本机 refused 常 ~2s 才到,navigate 预检 1.5s 会误判 timeout,#24)") }, new[]{"verdict=open|refused|timeout|dns_fail|error; refused=RST 明确拒绝(重试无用), timeout=SYN 无应答(本机防火墙静默丢弃关端口亦此态,应重试); 独立于 navigate 预检,只探测不导航"}, "2026-10"),
        M("agent.fingerprint", "browser", new[]{"ok","tabId","webdriver","tlsJa3","headlessLikelihood","canvasRandomized","stealth","plugins","ua","limitations"}, new[]{ P("tabId","int",false,"目标标签,默认当前标签") }, new[]{"headlessLikelihood=high: webdriver=true 或 UA 含 HeadlessChrome；mid: 无 stealth 且 plugins==0；low: 其余", "tlsJa3 恒为 null——JA3/HTTP2/WebGL 在 CEF 内不可仿真(见 known-issues S10)"}, "2026-10"),

        // ===== browser.* =====
        M("browser.navigate", "browser", new[]{"ok","url","state","title","finalUrl","redirectedCrossHost","requestedHost","finalHost","onLoginPage","redirectChain","throttled","retries","waitedMs","hint","pageDead","warning"}, new[]{ P("url","string",true,"目标 URL"), P("waitUntil","string",false,"load/networkidle/eager(=domcontentloaded)"), P("timeoutMs","int",false,"导航超时;eager 默认 5000,否则 15000"), P("eager","bool",false,"true=等待压到 5s(可覆盖)"), P("stealth","bool",false,"默认 false;true=反自动化注入,对新文档生效") }, new[]{"DNS失败/refused→TARGET_UNREACHABLE(不可重试);3 次超时→TARGET_TIMEOUT(应重试)", "429/503+setThrottle 自动退避(≤3)", "WAF 挑战且 headless=high 提示 stealth:true", "死页回 pageDead:true+warning"}, "2026-08"),
        M("browser.domSearch", "browser", new[]{"url","title","count","hits","truncated"}, new[]{ P("keyword","string",false,"字面量关键词(与 regex 二选一,大小写不敏感)"), P("regex","string",false,"正则(与 keyword 二选一)"), P("maxHits","int",false,"命中片段上限,默认 10(1..50)"), P("contextLen","int",false,"上下文窗口长度,默认 120(16..1000)"), P("root","string",false,"CSS 选择器限定子树"), P("tabId","int",false,"指定标签") }, null, "2026-10"),
        M("browser.navigateAndCapture", "browser", new[]{"ok","finalUrl","state","title","newPacketCount","redirectedCrossHost","matched","pageDead","warning"}, new[]{ P("url","string",true,"目标 URL"), P("filter","string",false,"同 packetList 过滤语义,只回命中包"), P("waitMs","int",false,"导航后静默捕获窗口,默认 800(0..10000)"), P("maxPackets","int",false,"命中包摘要上限,默认 20(1..100)"), P("waitUntil","string",false,"load/networkidle"), P("timeoutMs","int",false,"导航超时"), P("tabId","int",false,"指定标签") }, new[]{"navigate 判死(pageDead)时透传 pageDead/warning,正常页面不出现"}, "2026-10"),
        M("browser.getDom", "browser", new[]{"dom","html","text"}, new[]{ P("root","string",false,"CSS 选择器根节点"), P("pick","array<string>",false,"只返回指定子结构"), P("textMaxLen","int",false,"文本截断长度,默认 2000(节流开)/20000"), P("useCache","bool",false,"true=同 tab+同参数+地址未变(±1.5s TTL)直接回缓存; 默认 false 旧行为") }, null, "2026-08"),
        M("browser.screenshot", "browser", new[]{"ok","format","data","savedPath","url","fullPage","mode","chrome","devtools","debug","warn"}, new[]{ P("fullPage","bool",false,"整页截图,与 selector/clip 互斥"), P("selector","string",false,"CSS 选择器,只截该元素"), P("clip","object",false,"视口裁剪 {x,y,width,height,scale}"), P("chrome","bool",false,"false=纯页面(默认),true=含浏览器外壳(需整窗截)"), P("maxHeight","int",false,"fullPage 最大高度,默认 12000"), P("withDevTools","bool",false,"true=页面+DevTools 面板合成截图(需 dock,2026-10)"), P("tabId","int",false,"标签页 ID") }, null, "2026-09"),
        M("browser.openDevTools", "browser", new[]{"ok","mode","side","ratio","activePanel","tabId","url"}, new[]{ P("tabId","int",false,"指定标签,不传=激活标签"), P("side","string",false,"dock 方向: right/bottom, 默认 right（别名 dock 同义）"), P("ratio","double",false,"面板占比 0.1-0.9, 与 width 二选一(冲突回 PARAM_CONFLICT)"), P("width","int",false,"面板宽 px(按 1920 反算 ratio), 与 ratio 二选一") }, null, "2026-10"),
        M("browser.devtools.close", "browser", new[]{"ok","tabId"}, new[]{ P("tabId","int",false,"指定标签") }, null, "2026-10"),
        M("browser.devtools.resize", "browser", new[]{"ok","ratio","side","activePanel","tabId"}, new[]{ P("tabId","int",false,"指定标签"), P("ratio","double",true,"面板占比 0.1-0.9"), P("side","string",false,"right/bottom, 不传保持当前") }, null, "2026-10"),
        M("browser.devtools.selectTab", "browser", new[]{"ok","activePanel","via","tabId"}, new[]{ P("panel","string",true,"前端面板: elements|console|network|sources|application"), P("tabId","int",false,"指定标签,不传=激活标签") }, null, "2026-10"),
        M("browser.devtools.selectRequest", "browser", new[]{"ok","via","selected","panelSwitched","previousPanel","activePanel"}, new[]{ P("match","object",false,"{url?,method?,index?} 三者至少给一个；index=可见请求行序号(0 起)"), P("timeoutMs","int",false,"轮询等待请求行出现，默认 1500"), P("tabId","int",false) }, new[]{ "副作用：面板不在 Network 时自动切过去，回带 panelSwitched/previousPanel/activePanel", "成功判据=回读到详情区子标签；不符 → REQUEST_ROW_NOT_FOUND；未展开 → DETAIL_NOT_OPENED", "selected 取自详情区 Headers 回读，未开时 method 为 null" }, "2026-10"),
        M("browser.devtools.selectDetailTab", "browser", new[]{"ok","via","activeTab"}, new[]{ P("name","string",true,"详情区子标签名(Headers/Preview/Response/Timing/Initiator…，大小写不敏感)"), P("timeoutMs","int",false,"默认 1500"), P("tabId","int",false) }, new[]{ "窄面板溢出子标签走临时调宽路径并恢复比例", "错误分层：NO_REQUEST_SELECTED(无选中请求行) / DETAIL_TAB_UNAVAILABLE(详情区无子标签) / DETAIL_TAB_UNKNOWN(有子标签但无同名) / DETAIL_TAB_SWITCH_FAILED(点了但回读不到选中态)" }, "2026-10"),        M("browser.devtools.getState", "browser", new[]{"ok","docked","side","ratio","activePanel","tabId"}, new[]{ P("tabId","int",false,"指定标签,不传=激活标签") }, null, "2026-10"),
        M("browser.devtools.send", "browser", new[]{"ok","method","messageId","result","tabId"}, new[]{ P("tabId","int",false,"指定标签"), P("method","string",true,"CDP 方法名, 如 DOM.getDocument"), P("params","object",false,"CDP 参数 JSON"), P("sessionId","string",false,"D1: 目标会话 id（Target.attachToTarget flatten 获取），原样透传到浏览器层连接；不提供则打页面 target") }, null, "2026-09"),
        M("browser.devtools.subscribe", "browser", new[]{"ok","subscribed","tabId"}, new[]{ P("tabId","int",false,"指定标签"), P("domains","array<string>",false,"订阅域, 如 [Runtime,Console,Network]") }, null, "2026-09"),
        M("browser.devtools.events", "browser", new[]{"ok","events","count","nextSince","tabId"}, new[]{ P("tabId","int",false,"指定标签"), P("since","int",false,"自某事件序号"), P("limit","int",false,"最多返回条数, 默认 100") }, null, "2026-09"),
        M("browser.eval", "browser", new[]{"ok","result","undefined","promise","error","code","line","column","hint"}, new[]{ P("script","string",false,"要执行的 JS(与 scriptFile 二选一)"), P("scriptFile","string",false,"本地脚本绝对路径,服务端读文件执行,零 JSON 转义;与 script 同传报 PARAM_CONFLICT,不存在报 SCRIPT_FILE_NOT_FOUND"), P("awaitPromise","bool",false,"true=CDP await 取 Promise 兑现值(默认 false);未等待回 promise:true+hint") }, new[]{ "undefined→undefined:true;语法错→EVAL_SYNTAX+line/column;挂起 15s→EVAL_TIMEOUT", "CDP 不可用且 awaitPromise=true→EVAL_PROMISE_UNSUPPORTED,否则回退旧路径", "内联转义出错→-32700 JSON_PARSE,提示改 scriptFile"}, "2026-08"),
        M("browser.click", "browser", new[]{"ok"}, new[]{ P("selector","string",true,"CSS 选择器") }, null, "2026-08"),
        M("browser.fill", "browser", new[]{"ok"}, new[]{ P("selector","string",true), P("value","string",true) }, null, "2026-08"),
        M("browser.pick", "browser", new[]{"ok","picked"}, new[]{ P("selector","string",true,"CSS 选择器"), P("value","string",true,"要选择的文本，支持数组 [首选,备选]"), P("fallbackText","bool",false,"picker 未识别时回退文本 fill，默认 false") }, null, "2026-09"),
        M("browser.uploadFile", "browser", new[]{"ok"}, new[]{ P("selector","string",true), P("filePaths","array<string>",false,"要上传的本地文件绝对路径列表"), P("filePath","string",false,"单个文件路径"), P("path","string",false,"同 filePath（兼容旧名）") }, null, "2026-08"),
        M("browser.select", "browser", new[]{"ok"}, new[]{ P("selector","string",true), P("value","string",true) }, null, "2026-08"),
        M("browser.check", "browser", new[]{"ok"}, new[]{ P("selector","string",true), P("checked","bool",false,"默认 true") }, null, "2026-08"),
        M("browser.radio", "browser", new[]{"ok"}, new[]{ P("selector","string",true,"CSS 选择器"), P("value","string",true,"radio value 或 label 文本") }, null, "2026-09"),
        M("browser.setAttribute", "browser", new[]{"ok"}, new[]{ P("selector","string",true), P("name","string",true), P("value","string",true) }, null, "2026-08"),
        M("browser.submit", "browser", new[]{"ok"}, new[]{ P("selector","string",true) }, null, "2026-08"),
        M("browser.getAttributes", "browser", new[]{"attributes"}, new[]{ P("selector","string",true) }, null, "2026-08"),
        M("browser.renderHtml", "browser", new[]{"ok","url"}, new[]{ P("html","string",false,"要渲染的 HTML 文本"), P("packetId","long",false,"直接渲染某条报文的响应体（与 html 二选一）") }, null, "2026-08"),
        M("browser.back", "browser", new[]{"ok"}, null, null, "2026-08"),
        M("browser.forward", "browser", new[]{"ok"}, null, null, "2026-08"),
        M("browser.refresh", "browser", new[]{"ok"}, null, null, "2026-08"),
        M("browser.newTab", "browser", new[]{"ok","id","url","title","active","projectId"}, new[]{ P("url","string",false), P("active","bool",false,"默认 true"), P("title","string",false,"AI 手动标注标题"), P("cloneSessionFrom","int",false,"复制该标签会话"), P("agentId","string",false,"声明调用方身份：有当前项目时新标签打戳归属") }, null, "2026-08"),
        M("browser.closeTab", "browser", new[]{"ok","id","closed"}, new[]{ P("id","int",false), P("byUrlContains","string",false,"按 URL 模糊关闭"), P("agentId","string",false,"关他人项目标签 → PROJECT_NOT_OWNER") }, null, "2026-08"),
        M("browser.closeTabs", "browser", new[]{"ok","closedIds","remaining"}, new[]{ P("mode","string",true,"others/right/left/all/duplicates"), P("exceptId","int",false), P("keepPinned","bool",false), P("agentId","string",false,"带 agentId 时硬隔离：先筛本项目候选再关，绝不碰他人/无戳标签；无当前项目 → PROJECT_NOT_FOUND") }, null, "2026-09"),
        M("browser.switchTab", "browser", new[]{"ok","id","url","title"}, new[]{ P("id","int",false), P("tabId","int",false), P("toNext","bool",false), P("toPrev","bool",false), P("byTitleContains","string",false), P("byUrlContains","string",false) }, null, "2026-08"),
        M("browser.listTabs", "browser", new[]{"activeId","count","tabs"}, new[]{ P("groupId","string",false,"过滤某组"), P("agentId","string",false,"只回该 agent 当前项目的标签(硬隔离,2026-10)"), P("projectId","string",false,"只回该项目标签(优先于 agentId 推导,2026-10)") }, new[]{ "每项含 projectId 戳(未归属=null,2026-10 硬隔离)" }, "2026-08"),
        M("browser.duplicateTab", "browser", new[]{"ok","id","sourceId","url","title"}, new[]{ P("id","int",true), P("active","bool",false) }, null, "2026-09"),
        M("browser.reopenTab", "browser", new[]{"ok","id","url","title"}, new[]{ P("index","int",false,"0=最近关闭") }, null, "2026-09"),
        M("browser.pinTab", "browser", new[]{"ok","id","pinned"}, new[]{ P("id","int",true) }, null, "2026-09"),
        M("browser.unpinTab", "browser", new[]{"ok","id","pinned"}, new[]{ P("id","int",true) }, null, "2026-09"),
        M("browser.muteTab", "browser", new[]{"ok","id","muted"}, new[]{ P("id","int",true), P("muted","bool",false) }, null, "2026-09"),
        M("browser.moveTab", "browser", new[]{"ok","id","index","groupId"}, new[]{ P("id","int",true), P("toIndex","int",false), P("toGroup","string",false) }, null, "2026-09"),
        M("browser.setTabTitle", "browser", new[]{"ok","id","title"}, new[]{ P("id","int",true), P("title","string",true) }, null, "2026-09"),
        M("browser.getTabInfo", "browser", new[]{"ok","id","title","url","active","pinned","muted","groupId","loading","createdAt"}, new[]{ P("id","int",true) }, null, "2026-09"),
        M("browser.findTab", "browser", new[]{"ok","count","matches"}, new[]{ P("keyword","string",true), P("scope","string",false,"title/url/both") }, null, "2026-09"),
        M("browser.groupTabs", "browser", new[]{"ok","groupId","ids"}, new[]{ P("ids","array<int>",true), P("groupName","string",true), P("color","string",false) }, null, "2026-09"),
        M("browser.ungroupTab", "browser", new[]{"ok","id","groupId"}, new[]{ P("id","int",true) }, null, "2026-09"),
        M("browser.listGroups", "browser", new[]{"ok","groups"}, null, null, "2026-09"),
        M("browser.tileTabs", "browser", new[]{"ok","layout","tabs","screenshotPath"}, new[]{ P("ids","array<int>",true), P("layout","string",false,"horizontal/vertical/grid"), P("capture","bool",false) }, null, "2026-09"),
        M("browser.packetList", "browser", new[]{"packets","count","filterMode","hint"}, new[]{ P("filter","string",false,"正则(IgnoreCase,命中 url/host/method/status/origin 任一);非法正则回退字面(filterMode=literal)+hint;响应附 filterMode"), P("limit","int",false,"返回条数(显式传入才分页,1..500;不传=200),从最新往回翻"), P("offset","int",false,"分页偏移(0..100000),与 limit 搭配"), P("afterId","long",false,"只返回 Id 大于该值的包（增量过滤）"), P("dedup","bool",false,"按 method+url+body 去重(2.10)") }, new[]{"每条含 origin:browser|repeater,filter 可按 origin 过滤", "每条含 reqHash(请求原文哈希)/respSha256(响应体哈希);reqSha256 已 deprecated,fpLine sha 段已改 reqhash:"}, "2026-08", new[]{"packet.list"}),
        M("capture.filter.set", "capture", new[]{"ok","filter"}, new[]{ P("host","string",false,"host 子串"), P("mime","string",false,"MIME 子串"), P("minStatus","int",false,"最小状态码,0..999"), P("maxStatus","int",false,"最大状态码,0..999") }, new[]{"全局服务端过滤,只影响 packetList 返回,不影响抓包入册"}, "2026-11"),
        M("capture.filter.clear", "capture", new[]{"ok"}, null, null, "2026-11"),
        M("capture.filter.status", "capture", new[]{"ok","enabled","host","mime","minStatus","maxStatus"}, null, null, "2026-11"),
        M("browser.packetDetail", "browser", new[]{"id","method","url","status","requestHeaders","responseHeaders","requestBody","responseBody","bodyOmitted","bodyMaxLenEffective","bodyTruncatedBy","truncated","bodyTruncated","bodyFullLen","bodyDecodeError","reqSha256","reqHash","respSha256","fpLine","isRedirectHop","redirectChain"}, new[]{ P("id","long",true), P("bodyMaxLen","int",false,"响应体截断长度(先解压再截)"), P("headersMaxLen","int",false,"头值截断长度(economy 下取小)"), P("skipRequestBody","bool",false,"不回请求体") },         new[]{ "响应体带 Content-Encoding 自动解压回明文;失败回 bodyDecodeError 且 body 置空", "reqSha256=响应体哈希(deprecated,请求用 reqHash);redirectChain 无链为 null", "体按 agent.setRedaction 打码" }, "2026-08"),
        M("evidence.export", "browser", new[]{"ok","format","count","evidenceCount","piiRedacted","hint","lines"}, new[]{ P("format","string",false,"fp=台账证据行(默认)|curl=可复现 curl|json=台账 items(path 落盘)"), P("tabId","int",false,"按标签过滤"), P("since","long",false,"只导出 id>since 的包"), P("path","string",false,"E2: json 落盘路径(UTF-8 BOM)"), P("id","long",false,"E3: 单条取证"), P("strictSession","bool",false,"E3: 跨会话引用报 SESSION_MISMATCH"), P("sessionId","string",false,"按会话过滤") }, new[]{"fp 行形如 curl \"URL\" → 200 req#N sha256:hex16,命中 verify_ledger E4 指纹规则;curl 行含全部请求头与 --data-binary 体", "piiRedacted=curl 体被 S13 打码数;pii:false 时 hint 给合规风险提示"}, "2026-10"),
        M("evidence.report", "browser", new[]{"ok","format","title","packetCount","findingCount","chars","writtenTo","warn","report","hint"}, new[]{ P("format","string",false,"markdown(默认)/html/json/sarif"), P("afterId","long",false,"只汇总 id 大于该值的包"), P("limit","int",false,"最多汇总包数,默认 500,上限 5000"), P("sessionId","string",false,"限定会话戳"), P("minSeverity","string",false,"info/low/medium/high,默认 info"), P("title","string",false,"报告标题"), P("path","string",false,"可选落盘路径(UTF-8 BOM)") }, new[]{"报告复用 scan.passive 线索与 evidence.export 台账;不改 fp/curl/json 既有行为", "findings 为线索,漏洞判定需人工确认;html 对证据做 HTML 转义"}, "2026-11"),
        M("project.export", "project", new[]{"ok","chars","count","writtenTo","warn","bundle","hint"}, new[]{ P("limit","int",false,"最多导出包数,1..50000,默认 2000"), P("path","string",false,"可选落盘路径(UTF-8 BOM)") }, new[]{"只含台账字段与哈希,不含响应体;path 失败回 writtenTo:null+warn"}, "2026-11"),
        M("project.import", "project", new[]{"ok","imported","skipped","total","hint"}, new[]{ P("json","string",false,"归档 JSON 文本,与 path 二选一"), P("path","string",false,"归档文件路径"), P("clear","bool",false,"预留参数,当前不清空现有台账") }, new[]{"只回导台账字段,不含响应体;重复 reqId 跳过"}, "2026-11"),
        M("finding.add", "finding", new[]{"ok","id"}, new[]{ P("title","string",true,"发现标题"), P("severity","string",false,"info/low/medium/high"), P("category","string",false), P("url","string",false), P("evidence","string",false), P("hint","string",false), P("source","string",false,"来源,默认 manual") }, null, "2026-11"),
        M("finding.import", "finding", new[]{"ok","added","total"}, new[]{ P("findings","array",true,"扫描结果数组,自动映射 name/category/severity/evidence 等字段") }, null, "2026-11"),
        M("finding.list", "finding", new[]{"ok","count","items"}, new[]{ P("status","string",false,"new/confirmed/ignored/fixed"), P("severity","string",false,"按严重度过滤") }, null, "2026-11"),
        M("finding.get", "finding", new[]{"ok","finding"}, new[]{ P("id","long",true) }, null, "2026-11"),
        M("finding.update", "finding", new[]{"ok","id","status","note"}, new[]{ P("id","long",true), P("status","string",false,"new/confirmed/ignored/fixed"), P("note","string",false,"备注") }, null, "2026-11"),
        M("finding.remove", "finding", new[]{"ok","id"}, new[]{ P("id","long",true) }, null, "2026-11"),
        M("finding.clear", "finding", new[]{"ok","removed"}, null, null, "2026-11"),
        M("rpc.export", "rpc", new[]{"ok","count","chars","writtenTo","warn","contract"}, new[]{ P("category","string",false,"只导出该类别的方法"), P("path","string",false,"可选落盘路径(UTF-8 BOM)") }, new[]{"从 MethodCatalog 生成机器可读契约,不执行任何方法"}, "2026-11"),
        M("evidence.timeline", "evidence", new[]{"ok","count","events","hint"}, new[]{ P("afterId","long",false,"只取 id 大于该值的包"), P("sessionId","string",false,"限定会话"), P("limit","int",false,"1..10000,默认 500") }, new[]{"按 StartedAt 升序,只含台账字段"}, "2026-11"),
        M("evidence.compareSessions", "evidence", new[]{"ok","sessionA","sessionB","a","b","onlyA","onlyB","hint"}, new[]{ P("sessionA","string",true,"会话 A 名"), P("sessionB","string",true,"会话 B 名") }, new[]{"端点键=METHOD host/path;差异需人工确认"}, "2026-11"),
        M("organizer.save", "organizer", new[]{"ok","id"}, new[]{ P("reqId","long",true,"packetList 的 reqId"), P("label","string",false), P("note","string",false), P("url","string",false), P("method","string",false) }, null, "2026-11"),
        M("organizer.list", "organizer", new[]{"ok","count","items"}, null, null, "2026-11"),
        M("organizer.remove", "organizer", new[]{"ok","id"}, new[]{ P("id","long",true) }, null, "2026-11"),
        M("browser.replay", "browser", new[]{"ok","status","responseBody","requestEcho","useBrowserSession","dryRun"}, new[]{ P("id","long",true), P("url","string",false,"覆盖 URL"), P("method","string",false,"覆盖方法"), P("useBrowserSession","bool",false,"默认 true=套用浏览器 Cookie/UA（保登录上下文）；false=旧行为(独立 HttpClient)"), P("dryRun","bool",false,"true=只解析并回显 requestEcho，不发请求") }, new[]{ "默认走浏览器上下文重放，修复丢登录态 302；requestEcho 为实际将发出的 method/url/headers 摘要" }, "2026-08"),
        M("browser.waitForSelector", "browser", new[]{"ok"}, new[]{ P("selector","string",true), P("timeoutMs","int",false) }, null, "2026-08"),
        M("browser.waitForNetworkIdle", "browser", new[]{"ok"}, new[]{ P("timeoutMs","int",false), P("idleMs","int",false) }, null, "2026-08"),
        M("browser.extract", "browser", new[]{"url","title","extracted"}, new[]{ P("fields","array",false,"{name,selector,attr?,maxLen?}；省略则提取 body 文本"), P("pick","array<string>",false,"兼容保留(同 getDom)") }, null, "2026-08"),
        M("browser.extractParams", "browser", new[]{"ok","scope","count","params"}, new[]{ P("tabId","int",false,"默认当前标签"), P("scope","string",false,"forms(表单字段)|dom(表单+链接查询参数)|url(地址栏 query+路径 ID)|all(默认,全部)"), P("idPattern","string",false,"自定义正则,覆盖内置 ID 语义词表(数值/UUID 启发仍生效); 非法正则报错") }, new[]{"params[] 每项 {name,value,type(hidden|input|query|path),suspiciousId,idKind?}；suspiciousId=词表命中或值为纯整数(≥4位)/UUID", "suspiciousId=true 附 suggestedCompare（启发，需人工复核）", "与 recon.fingerprint 互补：它给技术栈，这个给可测 ID 入口"}, "2026-10"),
        M("browser.extractEndpoints", "browser", new[]{"ok","count","endpoints"}, new[]{ P("tabId","int",false,"默认当前标签"), P("filter","string",false,"packetList 过滤,省略则当前页全部"), P("includeStatic","bool",false,"默认 false(排除 Script/静态资源 .js/.css/.png 等)"), P("minReq","int",false,"端点最少出现次数,默认 1") }, new[]{"聚合 XHR/fetch 包流：去重 + 路径模板化(≥4 位纯数段/UUID 段→{id}，版本号保留)；endpoints[] 含 {method,templateUrl,params[],sampleReqId,sampleReqHash,occurrences}", "sampleReqId/sampleReqHash 关联真实包，可回 packetDetail 取证、可重放"}, "2026-10"),

        // ===== packet.* (抓包/拦截) =====
        M("packet.search", "packet", new[]{"count","results"}, new[]{ P("keyword","string",false,"关键字（搜请求体/响应体正文）"), P("q","string",false,"keyword 的兼容别名"), P("scope","string",false,"request/response/both，默认 both"), P("filter","string",false,"先按 packetList 规则过滤"), P("limit","int",false,"默认 200") }, null, "2026-08"),
        M("packet.export", "packet", new[]{"ok","path","count"}, new[]{ P("path","string",true,"导出 HAR 文件路径(必填)，输出恒为 HAR 1.2"), P("filter","string",false,"按 URL/主机/方法过滤要导出的报文，省略则导出全部捕获") }, null, "2026-08"),
        M("packet.import", "packet", new[]{"ok","count"}, new[]{ P("path","string",true,"HAR 文件路径") }, null, "2026-08"),
        M("packet.diff", "packet", new[]{"diff"}, new[]{ P("id1","long",false,"左报文 id"), P("id2","long",false,"右报文 id"), P("a","long",false,"id1 的兼容别名"), P("b","long",false,"id2 的兼容别名"), P("side","string",false,"request/response，默认 response"), P("text1","string",false,"直接比对文本（与 id1 二选一）"), P("text2","string",false,"直接比对文本（与 id2 二选一）") }, null, "2026-08"),
        M("packet.diffText", "packet", new[]{"ok","a","b","part","added","removed","truncatedA","truncatedB","changes","hint"}, new[]{ P("a","long",true,"左报文 id"), P("b","long",true,"右报文 id"), P("part","string",false,"request/response,默认 response"), P("maxLines","int",false,"每侧最多行数,10..5000,默认 500") }, new[]{"行级 LCS diff,适合响应差异人工复核;超大输入退化为位置对比"}, "2026-11"),
        M("packet.intercept.setEnabled", "packet", new[]{"enabled","tabId","registered","replay"}, new[]{ P("enabled","bool",true), P("tabId","int",false,"只开关该标签页的拦截通道；缺省=全局通道(拦所有tab,旧行为)"), P("taskId","string",false,"绑定任务的 tabId(2.11)"), P("replayExisting","bool",false,"true=开启时把当前 tab 抓包里匹配 urlContains 的最近 N 条按 match.replace 改写后用浏览器会话重放(绕开只拦新请求的限制,2026-10)"), P("urlContains","string",false,"replayExisting 过滤(URL 包含)"), P("maxCount","int",false,"replayExisting 条数上限,默认 5(1..50)") }, new[]{ "断点/拦截只对注册后新发起的请求生效(effectScope=new_requests_only)；已加载页面用 replayExisting" }, "2026-08"),
        M("packet.intercept.list", "packet", new[]{"enabled","tabId","items"}, new[]{ P("tabId","int",false,"只列该标签页的挂起项"), P("taskId","string",false,"同 tabId") }, null, "2026-08"),
        M("packet.intercept.forward", "packet", new[]{"ok","id"}, new[]{ P("id","string",true), P("tabId","int",false,"归属校验：非该 tab 的挂起项报 NOT_OWNER"), P("taskId","string",false,"同 tabId") }, null, "2026-08"),
        M("packet.intercept.drop", "packet", new[]{"ok","id"}, new[]{ P("id","string",true), P("tabId","int",false,"归属校验：非该 tab 的挂起项报 NOT_OWNER"), P("taskId","string",false,"同 tabId") }, null, "2026-08"),
        M("packet.intercept.setBreakpoints", "packet", new[]{"ok","count","tabId","registered","applied","effectScope"}, new[]{ P("rules","array",true,"断点条件 {urlContains?,method?,headerContains?,bodyContains?}"), P("tabId","int",false,"只覆盖该标签页的规则(通道隔离)"), P("taskId","string",false,"同 tabId") }, new[]{ "registered=true 仅表示规则已注册；applied=true 需已实际命中挂起(用 listBreakpoints 的 hits 跟进)；rules 非数组时回 warn:rules_unparsed" }, "2026-08"),
        M("packet.intercept.listBreakpoints", "packet", new[]{"tabId","rules","applied","effectScope"}, new[]{ P("tabId","int",false), P("taskId","string",false) }, new[]{ "每条规则含 hits(实际命中挂起次数) 与 applied(是否命中过)" }, "2026-08"),
        M("packet.intercept.get", "packet", new[]{"item","id","tabId"}, new[]{ P("id","string",true), P("tabId","int",false,"归属校验"), P("taskId","string",false) }, null, "2026-08"),

        // ===== match.replace.* =====
        M("match.replace.list", "match.replace", new[]{"enabled","tabId","rules"}, new[]{ P("tabId","int",false,"只看全局规则+该 tab 的规则") }, new[]{ "每条规则含 appliedCount(近 60 秒实际命中并改写次数，未命中显式 0) 与 applied(是否命中过)" }, "2026-08"),
        M("match.replace.add", "match.replace", new[]{"ok","id","tabId","registered","applied"}, new[]{ P("find","string",true), P("replace","string",true), P("scope","string",false,"request/response"), P("target","string",false,"url/header/body，默认 url"), P("isRegex","bool",false,"find 按正则处理"), P("caseSensitive","bool",false,"默认 false"), P("enabled","bool",false,"默认 true"), P("tabId","int",false,"只对该标签页生效；缺省=全局规则"), P("taskId","string",false,"同 tabId") }, new[]{ "registered=true 仅表示规则已注册；applied 当场恒为 false，用 match.replace.list 的 appliedCount 跟进" }, "2026-08"),
        M("match.replace.remove", "match.replace", new[]{"ok"}, new[]{ P("id","int",true) }, null, "2026-08"),
        M("match.replace.clear", "match.replace", new[]{"ok","tabId","removed"}, new[]{ P("tabId","int",false,"只清该标签页的规则；缺省=清全部(旧行为)") }, null, "2026-08"),
        M("match.replace.setEnabled", "match.replace", new[]{"ok","enabled"}, new[]{ P("enabled","bool",true) }, null, "2026-08"),

        // ===== task.*（多任务并发：任务绑定标签页，两个 Agent 各自抓包/改包互不干扰） =====
        M("task.begin", "task", new[]{"ok","taskId","tabId","name","projectId"}, new[]{ P("name","string",false,"任务名"), P("tabId","int",false,"绑定的标签页;缺省=活动标签"), P("taskId","string",false,"与 tabId 同传以 tabId 为准"), P("agentId","string",false,"声明调用方身份:任务打戳归属,task.list {agentId} 只回本项目") }, new[]{ "标签已归属他人项目 → PROJECT_NOT_OWNER" }, "2026-10"),
        M("task.list", "task", new[]{"tasks","count"}, new[]{ P("agentId","string",false,"只回该 agent 当前项目的任务"), P("projectId","string",false,"只回该项目任务(优先于 agentId 推导)") },
            new[]{ "task.begin 建立的每个任务含 {taskId,name,tabId,stale,url,interceptEnabled,heldCount,projectId}" }, "2026-10"),
        M("task.end", "task", new[]{"ok","taskId","tabId","cleaned"},
            new[]{ P("taskId","string",true), P("cleanup","bool",false,"默认 true：关闭该 tab 拦截通道并清该 tab 的 match.replace 规则"), P("agentId","string",false,"结束他人项目任务 → PROJECT_NOT_OWNER") },
            null, "2026-10"),
        // ===== project.*（2026-10 硬隔离：多 agent 并发互不可见，越界 PROJECT_NOT_OWNER） =====
        M("project.create", "project", new[]{"ok","projectId","ownerAgentId","createdAt"},
            new[]{ P("projectId","string",true,"全局唯一，形如 proj-<owner>-<name>，≤64"), P("agentId","string",true,"调用方身份，≤64") },
            new[]{ "创建后该 agentId 的 current 项目即指向新项目；新 newTab/task.begin/session.save 自动打戳归属" }, "2026-10"),
        M("project.use", "project", new[]{"ok","projectId","ownerAgentId"},
            new[]{ P("projectId","string",true), P("agentId","string",true) },
            new[]{ "非 owner 切换 → PROJECT_NOT_OWNER" }, "2026-10"),
        M("project.list", "project", new[]{"ok","projects","count"},
            new[]{ P("agentId","string",false,"只回该 agent 拥有的项目") },
            new[]{ "每项含 {projectId,ownerAgentId,tabCount,taskCount,sessionCount,current}" }, "2026-10"),
        M("project.info", "project", new[]{"ok","projectId","ownerAgentId","createdAt","tabIds","taskIds","sessionNames"},
            new[]{ P("projectId","string",true) }, null, "2026-10"),
        M("project.close", "project", new[]{"ok","projectId","closedTabIds","endedTaskIds"},
            new[]{ P("projectId","string",true), P("agentId","string",true), P("closeTabs","bool",false,"默认 true：关项目内全部标签") },
            new[]{ "非 owner → PROJECT_NOT_OWNER；关闭后项目从注册表移除、指向它的 current 映射清空" }, "2026-10"),

        // ===== cookie.* =====
        M("cookie.list", "cookie", new[]{"cookies"}, new[]{ P("domain","string",false,"作用域域名"), P("includeValue","bool",false,"回真实 value(economy+stripCookieValues 下默认回 <len:N> 占位,2026-10)") }, null, "2026-08"),
        M("cookie.set", "cookie", new[]{"ok"}, new[]{ P("domain","string",true,"作用域域名(不是 url)"), P("name","string",true), P("value","string",true), P("path","string",false,"默认 /") }, null, "2026-08"),
        M("cookie.delete", "cookie", new[]{"ok"}, new[]{ P("domain","string",true), P("name","string",true) }, null, "2026-08"),
        M("cookie.import", "cookie", new[]{"ok","count"}, new[]{ P("domain","string",true), P("cookies","array",true) }, null, "2026-08"),

        // ===== storage.* =====
        M("storage.list", "storage", new[]{"keys"}, new[]{ P("domain","string",true), P("type","string",false,"local/session") }, null, "2026-08"),
        M("storage.get", "storage", new[]{"value"}, new[]{ P("domain","string",true), P("key","string",true) }, null, "2026-08"),
        M("storage.set", "storage", new[]{"ok"}, new[]{ P("domain","string",true), P("key","string",true), P("value","string",true) }, null, "2026-08"),
        M("storage.remove", "storage", new[]{"ok"}, new[]{ P("domain","string",true), P("key","string",true) }, null, "2026-08"),
        M("storage.clear", "storage", new[]{"ok"}, new[]{ P("domain","string",true), P("type","string",false) }, null, "2026-08"),

        // ===== session.* =====
        M("session.export", "session", new[]{"ok"}, new[]{ P("path","string",false) }, null, "2026-08"),
        M("session.import", "session", new[]{"ok","cookies"}, new[]{ P("cookies","array",false,"[{domain,name,value,path?,secure?,httpOnly?,expires?}]"), P("storage","object",false,"{local,session} 键值对象"), P("path","string",false,"导出的 JSON 文件路径（内含 cookies/storage）") }, null, "2026-08"),
        M("session.csrf", "session", new[]{"csrf"}, new[]{ P("token","string",false) }, null, "2026-08"),
        M("session.save", "session", new[]{"ok","name","cookies","savedAt","projectId"}, new[]{ P("name","string",true,"命名会话名；快照当前浏览器 Cookie/Storage"), P("agentId","string",false,"声明调用方身份：有当前项目时会话打戳归属") }, null, "2026-08"),
        M("session.load", "session", new[]{"ok"}, new[]{ P("id","string",true), P("agentId","string",false,"载入他人项目会话 → PROJECT_NOT_OWNER") }, null, "2026-08"),
        M("session.list", "session", new[]{"sessions"}, null, null, "2026-08"),
        M("session.remove", "session", new[]{"ok"}, new[]{ P("id","string",true) }, null, "2026-08"),
        M("session.autoReauth", "session", new[]{"ok"}, new[]{ P("probe","object",false,"探测请求 {url,method?,headers?,body?}"), P("expiryStatus","int",false,"判定登录失效的状态码"), P("expiryBodyContains","string",false,"判定登录失效的响应体关键字"), P("macro","string",false,"命中过期后执行的宏名"), P("enabled","bool",false,"false=直接关闭（无需 probe）") }, null, "2026-08"),

        // ===== codec.* =====
        M("codec.encode", "codec", new[]{"ok","op","result"}, new[]{ P("op","string",true,"base64/url/hex/jwt"), P("text","string",false), P("header","string",false,"jwt 用"), P("payload","string",false,"jwt 用"), P("secret","string",false,"jwt 用") }, null, "2026-08"),
        M("codec.decode", "codec", new[]{"ok","op","result"}, new[]{ P("op","string",true), P("text","string",true) }, null, "2026-08"),
        M("codec.decodeCaptured", "codec", new[]{"ok","packetId","part","op","rawLength","truncated","decodeError","result","hint"}, new[]{ P("id","long",true,"数据包 id"), P("part","string",false,"request/response,默认 response"), P("op","string",false,"auto/text/base64/url/hex/jwt,默认 auto"), P("maxBytes","int",false,"默认 200000,上限 2000000") }, null, "2026-11"),
        M("codec.process", "codec", new[]{"ok","steps","result","length"}, new[]{ P("text","string",true,"初始文本"), P("steps","array",true,"[{op}] 顺序执行,支持 base64/url/hex/html 的 encode/decode 与 rot13") }, new[]{"多步链式编解码,类似 Burp Decoder;解码失败按类型错误返回 INVALID_ARGS"}, "2026-11"),
        M("codec.jwt.verify", "codec", new[]{"ok","valid","alg","header","payload","signaturePresent","error","hint"}, new[]{ P("token","string",true,"JWT 字符串"), P("secret","string",false,"HS256 密钥;省略则只解析不校验") }, new[]{"alg=none 一律判不安全;仅校验签名结构,不判断 claim 语义"}, "2026-11"),

        // ===== repeater.* =====
        M("repeater.add", "repeater", new[]{"ok","id","display","url","method"}, new[]{ P("request","string",false,"原始请求文本（Burp 风格，含 Host 头）"), P("url","string",false,"结构化模式：目标 URL"), P("method","string",false,"默认 GET"), P("headers","object|array",false,"对象式或 [{name,value}] 数组式"), P("body","string",false), P("cookie","string",false), P("files","array",false,"multipart 文件"), P("fields","array",false,"multipart 字段"), P("name","string",false,"显示名") }, null, "2026-08"),
        M("repeater.send", "repeater", new[]{"ok","status","httpOk","blockClass","throttled","retries","waitedMs","hint","responseBody","bodyOmitted","bodyMaxLenEffective","bodyTruncatedBy","bodyTruncated","bodyFullLen","bodyDecodeError","requestEcho","warn","headersType","reqId","reqSha256","reqHash","respSha256","fpLine","diagnostics","redirects","finalUrl"}, new[]{ P("id","long",false), P("request","string",false), P("url","string",false), P("method","string",false), P("headers","object|array",false), P("cookie","string",false), P("body","string",false), P("useBrowserSession","bool",false), P("referer","string",false), P("origin","string",false), P("includeBody","bool",false), P("bodyMaxLen","int",false), P("corsProbe","bool",false), P("corsOrigin","string",false), P("resolveSnapshot","bool",false), P("followRedirects","bool",false,"默认 false;true=遇 3xx 跟随,跨 host 丢 Cookie"), P("maxRedirects","int",false,"0..20,默认 5") }, new[]{"id/request 二选一;headers 错回 warn;method GET;useBrowserSession 套浏览器会话;bodyMaxLen 默认 economy(512),0=全", "corsProbe 嗅探;status>=400 回 blockClass;入册包", "followRedirects 跟随 3xx,回 redirects/finalUrl;重定向改为 GET 且跨 host 丢 Cookie"}, "2026-08"),
        M("repeater.sendInPage", "repeater", new[]{"ok","status","httpOk","finalUrl","responseBody","truncated","timeMs","error","code","hint"}, new[]{ P("url","string",true,"目标 URL(绝对 URL,或 / 开头相对路径按当前页解析)"), P("method","string",false,"默认 GET"), P("headers","object",false,"请求头对象(数组值=同名多值)"), P("body","string",false,"请求体"), P("bodyMaxLen","int",false,"响应体截断长度"), P("tabId","int",false,"在指定标签页内执行,默认活动标签") }, new[]{"页内 fetch(credentials:include 带当前页 Cookie),用于直连被边缘 WAF 按指纹拦截时的替代通道; ok=传输层语义(fetch 完成即 true), 403/429/503→ok:true+httpOk:false+hint; fetchError(跨域/网络)→ok:false" }, "2026-10"),
        M("repeater.abTest", "repeater", new[]{"ok","a","b","diff"}, new[]{ P("url","string",true,"目标 URL"), P("aSession","string",true,"A 侧命名会话(session.save 保存的名字, 如 alice)"), P("bSession","string",true,"B 侧命名会话(不能与 aSession 相同)"), P("method","string",false,"默认 GET"), P("headers","object|array",false,"公共头,A/B 相同(Cookie 由各自会话覆盖)"), P("body","string",false,"公共请求体") }, new[]{"A/B 各用命名会话 cookie 发同一请求，各自入册 packetList", "diff={statusSame,bodySame,keyFieldDiffs}；含 status/json/bodyLength 差异", "respSample 截断 200 字符并打码；同名会话报错", "需 SRC 授权与两个同权限账号；无范围走 blocked"}, "2026-10"),
        M("repeater.list", "repeater", new[]{"items"}, null, null, "2026-08"),
        M("repeater.race", "repeater", new[]{"ok","sent","results"}, new[]{ P("url","string",false,"同一请求并发"), P("method","string",false,"默认 GET"), P("headers","array",false,"[{name,value}]"), P("body","string",false), P("count","int",false,"并发次数，默认 5"), P("requests","array",false,"多条不同请求（每项 {url,method?,headers?,body?}）"), P("concurrency","int",false,"requests 模式的并发度") }, new[]{ "三态在 results 每行（各并发响应长短不一，顶层单一值会误导）：bodyOmitted / bodyMaxLenEffective / bodyTruncatedBy" }, "2026-08"),

        // ===== intruder.* =====
        M("intruder.run", "intruder", new[]{"ok","sent","results","summary","mode","appliedDelayMs","probedWindowSec"}, new[]{ P("url","string",false,"目标 URL(含 §§)"), P("method","string",false,"默认 GET"), P("headers","array",false,"[{name,value}]"), P("body","string",false,"请求体(含 §§)"), P("request","string",false,"原始请求模板(与 url 二选一)"), P("marker","string",false,"标记符,默认§"), P("payloads","array<string>",false,"字典"), P("lists","array",false,"多位置字典"), P("wordlistFile","string",false,"字典文件路径"), P("mode","string",false,"sniper/pitchfork/clusterbomb/batteringram,默认 sniper"), P("concurrency","int",false,"默认 5"), P("maxResults","int",false,"默认 2000"), P("onlyAnomalies","bool",false,"只回异常"), P("payloadProcess","array",false,"载荷加工步骤 [{op,value?}],支持 prefix/suffix/base64/base64url/url/hex/upper/lower/reverse/trim"), P("payloadGen","object",false,"内置生成器 {type:numbers|range|null,count,start,step,from,to},与 payloads/wordlistFile 二选一") }, new[]{ "三态在 results 每行:bodyOmitted/bodyFullLen/previewTruncated(计入 300 硬截)", "batteringram=同一载荷灌进所有 § 位置(位置标记 §0§/§1§ 取同一值)", "payloadProcess 按顺序加工每个载荷,不影响 marker 替换", "payloadGen 无需外部字典;count 上限 10000" }, "2026-08"),

        // ===== macro.* =====
        M("macro.run", "macro", new[]{"ok","vars","steps"}, new[]{ P("spec","object",true,"{steps:[{request:{url,method?,headers?,body?} | sign:{name} | assert:{field,op?,value?} | when?:{} | 嵌套 steps?:[...]}], 可选顶层 vars/iterations/delayMs}"), P("name","string",false,"已存宏名则走 macro.runSaved") }, null, "2026-08"),
        M("macro.runSaved", "macro", new[]{"ok"}, new[]{ P("name","string",true) }, null, "2026-08"),
        M("macro.save", "macro", new[]{"ok"}, new[]{ P("name","string",true), P("spec","object",true) }, null, "2026-08"),
        M("macro.list", "macro", new[]{"macros"}, null, null, "2026-08"),
        M("macro.remove", "macro", new[]{"ok"}, new[]{ P("name","string",true) }, null, "2026-08"),

        // ===== ws.* =====
        M("ws.enable", "ws", new[]{"ok"}, new[]{ P("enabled","bool",true) }, null, "2026-08"),
        M("ws.list", "ws", new[]{"sockets"}, null, null, "2026-08"),
        M("ws.frames", "ws", new[]{"frames"}, new[]{ P("requestId","string",true,"需先建 WS(传 requestId)") }, new[]{ "需先通过 browser/拦截建立 WS 连接" }, "2026-08"),
        M("ws.clear", "ws", new[]{"ok"}, null, null, "2026-08"),

        // ===== proxy / cert =====
        M("proxy.set", "proxy", new[]{"ok"}, new[]{ P("host","string",true), P("port","int",true) }, null, "2026-08"),
        M("proxy.clear", "proxy", new[]{"ok"}, null, null, "2026-08"),
        M("proxy.status", "proxy", new[]{"ok","proxy"}, null, null, "2026-08"),
        M("cert.setIgnoreErrors", "proxy", new[]{"ok","ignoreCertErrors"}, new[]{ P("enabled","bool",false,"默认 true=忽略证书错误(用于被自签 CA 解密的上游代理)") }, null, "2026-08"),

        // ===== mitm.* =====
        M("mitm.start", "mitm", new[]{"ok","state","port","decryptSsl","hint","code","error"}, new[]{ P("port","int",false,"监听端口,默认 8899,范围 1024..65535"), P("decryptSsl","bool",false,"默认 true=解密 HTTPS 并为域名签发证书;false=CONNECT 透传") }, new[]{"只监听 127.0.0.1,不改系统代理;根证书只生成不自动信任,需显式 mitm.cert.trust"}, "2026-11"),
        M("mitm.stop", "mitm", new[]{"ok","state","port","error","code","hint"}, null, null, "2026-11"),
        M("mitm.status", "mitm", new[]{"ok","state","running","port","decryptSsl","interceptEnabled","held","rules","requests","error"}, null, null, "2026-11"),
        M("mitm.cert.trust", "mitm", new[]{"ok","machine","hint","code","error"}, new[]{ P("machine","bool",false,"false=只装当前用户(默认);true=本机信任库,需管理员") }, new[]{"须先 mitm.start;安装后客户端才信任代理签发的域名证书"}, "2026-11"),
        M("mitm.cert.status", "mitm", new[]{"ok","running","hasRootCertificate","subject","issuer","thumbprint","notAfter","hint"}, null, null, "2026-11"),
        M("mitm.cert.regenerate", "mitm", new[]{"ok","hint"}, null, new[]{"重新生成后已信任的旧证书需重新安装才生效"}, "2026-11"),
        M("mitm.cert.export", "mitm", new[]{"ok","subject","pem","hint"}, null, new[]{"只导出公钥证书 PEM,pfx 私钥不外发"}, "2026-11"),
        M("mitm.cert.verifyTrust", "mitm", new[]{"ok","trusted","code","error","hint"}, null, new[]{"查当前用户 Root 存储是否含该证书指纹"}, "2026-11"),
        M("mitm.intercept.setEnabled", "mitm", new[]{"ok","enabled","held","hint"}, new[]{ P("enabled","bool",true,"true=之后请求挂起等 forward/drop;false=放行全部挂起请求") }, new[]{"须先 mitm.start;挂起期间客户端会等待,需尽快处理"}, "2026-11"),
        M("mitm.intercept.list", "mitm", new[]{"ok","enabled","held","items"}, null, null, "2026-11"),
        M("mitm.intercept.get", "mitm", new[]{"ok","id","method","url","body","heldAt"}, new[]{ P("id","long",true,"挂起请求 id") }, null, "2026-11"),
        M("mitm.intercept.forward", "mitm", new[]{"ok","id","url","modifiedBody"}, new[]{ P("id","long",true,"挂起请求 id"), P("url","string",false,"改写目标 URL,省略=不改"), P("body","string",false,"改写请求体,省略=不改") }, null, "2026-11"),
        M("mitm.intercept.drop", "mitm", new[]{"ok","id"}, new[]{ P("id","long",true,"挂起请求 id") }, null, "2026-11"),
        M("mitm.rule.add", "mitm", new[]{"ok","id","scope","target","find","replace"}, new[]{ P("scope","string",false,"request/response,默认 request"), P("target","string",false,"url/body/header,默认 url"), P("name","string",false,"target=header 时指定头名"), P("find","string",true,"匹配文本或正则"), P("replace","string",false,"替换文本,默认空串"), P("isRegex","bool",false,"find 按正则解释,默认 false"), P("caseSensitive","bool",false,"默认 false(忽略大小写)") }, new[]{"规则对经代理的流量自动生效,无需开 intercept;按添加顺序应用", "target=header 按 name 找头并整值替换(移除后重加)"}, "2026-11"),
        M("mitm.rule.list", "mitm", new[]{"ok","count","items"}, null, null, "2026-11"),
        M("mitm.rule.remove", "mitm", new[]{"ok","id","removed"}, new[]{ P("id","long",true,"规则 id") }, null, "2026-11"),
        M("mitm.rule.clear", "mitm", new[]{"ok","removed"}, null, null, "2026-11"),

        // ===== oob.* =====
        M("oob.endpoint", "oob", new[]{"ok","token","url","port","hint","code","error"}, new[]{ P("port","int",false,"本地回调端口,默认 8891") }, new[]{"本地 HTTP 回调模拟,目标必须能回连本机;DNS 与外部(如 Collaborator)不支持"}, "2026-11"),
        M("oob.check", "oob", new[]{"ok","token","count","hits"}, new[]{ P("token","string",true,"oob.endpoint 返回的 token") }, null, "2026-11"),
        M("oob.payload", "oob", new[]{"ok","token","kind","url","payload","hint"}, new[]{ P("token","string",true), P("kind","string",false,"http/img/script/url,默认 http"), P("port","int",false,"回调端口,默认 8891") }, null, "2026-11"),
        M("oob.clear", "oob", new[]{"ok","token","cleared","hint"}, new[]{ P("token","string",true) }, new[]{"WebhookCapture 接收器共享,Clear 会清掉全部 token 的命中"}, "2026-11"),
        M("oob.remote.set", "oob", new[]{"ok","baseUrl","hasApiKey","hint"}, new[]{ P("baseUrl","string",true,"外部服务根地址,须 http(s)://"), P("apiKey","string",false,"可选,轮询时作为 key 参数带出") }, new[]{"只保存配置,不在设置时发请求;外部服务需自行提供 /poll?token=... 接口"}, "2026-11"),
        M("oob.remote.status", "oob", new[]{"ok","configured","baseUrl","hasApiKey"}, null, null, "2026-11"),
        M("oob.remote.endpoint", "oob", new[]{"ok","token","httpUrl","dnsName","payloads","hint"}, null, new[]{"须先 oob.remote.set;DNS 命中需外部服务配置泛域名"}, "2026-11"),
        M("oob.remote.poll", "oob", new[]{"ok","token","count","hits","code","error","hint"}, new[]{ P("token","string",true,"oob.remote.endpoint 返回的 token") }, new[]{"外部服务不可达时回 ok:false+code=POLL_FAILED,不抛异常"}, "2026-11"),
        M("oob.remote.payload", "oob", new[]{"ok","token","protocol","payload","httpUrl","dnsName","hint"}, new[]{ P("token","string",true,"oob.remote.endpoint 返回的 token"), P("protocol","string",false,"http/dns/smtp/header/xss/ssrf,默认 http") }, new[]{"只生成 payload 文本,不代为发送"}, "2026-11"),

        // ===== idr / ratelimit / assert =====
        M("idr.compare", "idr", new[]{"ok","a","b","diff","baseRole","roles","roleCount","denoisedDiff","sameAfterDenoise","verdict","denoisePatternsApplied"}, new[]{ P("requestA","object",false,"N角模式省略; {url,method?,headers?,body?}"), P("requestB","object",false,"同 requestA"), P("requests","array",false,"N 角模式: >=2 个请求规格,逐项与 requests[0] 比对"), P("ignorePatterns","array<string>",false,"追加到内置去噪规则(与 diff.autoBaseline 同参数名)") }, new[]{"denoisedDiff=去噪(时间戳/UUID/epoch 毫秒/nonce·random + ignorePatterns)后的 diff；sameAfterDenoise=去噪后无实质差异", "verdict=safe(相同且状态码一致)|violated(有实质差异且状态码不同或长度差>max(32,10%))|inconclusive；N 角取最坏"}, "2026-08"),
        M("idr.matrix", "idr", new[]{"ok","url","method","baseSession","baseStatus","roleCount","roles","sameAfterDenoise","verdict","denoisePatternsApplied"}, new[]{ P("url","string",true), P("sessions","array<string>",true,"session.save 命名会话名,>=2 个,首个为基线"), P("method","string",false,"默认 GET"), P("headers","array",false,"[{name,value}] 公共头"), P("body","string",false,"请求体"), P("ignorePatterns","array<string>",false,"追加去噪规则") }, new[]{"需先 session.save >=2 条", "S12: 每角色增 denoisedDiff/sameAfterDenoise/verdict,顶层 verdict 取最坏"}, "2026-08"),
        M("ratelimit.probe", "ratelimit", new[]{"ok","total","statusCounts","rateLimited","limitedCount","windowGuessSec","autoFeed","fed","fedHost","fedWindowSec"}, new[]{ P("url","string",true), P("method","string",false), P("headers","array",false,"[{name,value}]"), P("body","string",false), P("count","int",false,"爆发发送次数,默认 20"), P("concurrency","int",false,"并发度,默认 5(1..64)"), P("delayMs","int",false,"每请求间隔,默认 0"), P("autoFeed","bool",false,"探测到限速后自动启用退避(默认 true)") }, null, "2026-08"),
        M("assert.check", "assert", new[]{"ok","pass","actual","expected","op"}, new[]{ P("actual","string",true), P("op","string",true,"eq/ne/contains/exists/empty/gt/lt/regex"), P("expect","string",false) }, null, "2026-08"),
        M("sequence.run", "browser", new[]{"ok","steps","executed","stoppedAt","failedStep","failedError","failedCode","stepResults","captured","finalDiff"}, new[]{ P("steps","array",false,"步骤数组,每步 {type, type参数..., capture?}; type 仅 browser.eval/browser.navigate/wait; ≤50 步"), P("stopOnError","bool",false,"失败即中止(默认 true);false=继续") }, new[]{"步骤参数支持 ${var} 插值;capture 为 JSONPath,未命中降级 $.result.token", "步骤失败=执行异常/ok=false/error 非空/capture 未命中;禁止嵌套 sequence.run;finalDiff 恒 null", "U3: failedCode=首个失败步骤业务码(STATE/TAB_NOT_FOUND 等);失败 entry 带 code;非 RpcException 失败省略/为 null"}, "2026-10"),

        // ===== webhook =====
        M("webhook.start", "webhook", new[]{"ok","port"}, new[]{ P("port","int",false,"默认 0 随机") }, null, "2026-08"),
        M("webhook.stop", "webhook", new[]{"ok"}, null, null, "2026-08"),
        M("webhook.list", "webhook", new[]{"hooks"}, null, null, "2026-08"),
        M("webhook.clear", "webhook", new[]{"ok"}, null, null, "2026-08"),

        // ===== whitebox / diff / graphql / handoff / seed / race =====
        // 2026-10-13 漂移修正：按 AgentActions/SeedService 实际参数读取登记（第七轮 P1 MethodCatalog 项；whitebox.index/map、seed.run、race.distributed、diff.autoBaseline）
        M("whitebox.index", "whitebox", new[]{"ok","cached","files","symbols","routes","indexedAt"}, new[]{ P("repoPath","string",true,"源码根"), P("lang","string",false,"语言,默认 php"), P("force","bool",false,"强制重建索引") }, null, "2026-08"),
        M("whitebox.map", "whitebox", new[]{"ok","file","line","routes","callChain","paramsFound"}, new[]{ P("repoPath","string",true,"源码根"), P("request","object",true,"{method,url}，url 支持全 URL 与 path 两种传法(#23 已统一)"), P("force","bool",false,"强制重建索引") }, null, "2026-08"),
        M("diff.autoBaseline", "diff", new[]{"ok","baselineStable","stableLineCount","ignorePatternsApplied","ignoredNoise","deviations"}, new[]{ P("request","object",true,"重放请求 {url,method,headers,body}"), P("samples","int",false,"基线采样次数,默认 5,最小 1"), P("compareWith","object",false,"对比请求,缺省同 request"), P("ignorePatterns","array<string>",false,"稳定行判定忽略正则") }, null, "2026-08"),
        M("graphql.introspect", "graphql", new[]{"schema"}, new[]{ P("url","string",true), P("headers","object",false) }, null, "2026-08"),
        M("graphql.build", "graphql", new[]{"ok","body","variables"}, new[]{ P("type","string",true,"根字段类型，如 Query"), P("fields","array",true,"字段列表，如 [\"id\",\"name\"]"), P("operation","string",false,"query/mutation，默认 query"), P("args","object",false,"根字段参数") }, null, "2026-08"),
        M("handoff.tool", "handoff", new[]{"ok","tool","mode","proved","exitCode","timedOut","command","output"}, new[]{ P("tool","string",false,"sqlmap/ffuf/hydra"), P("mode","string",false,"仅支持 detect"), P("target","object",false,"{url}"), P("timeoutMs","int",false,"默认 300000"), P("extra","object",false,"白名单透传"), P("cmd","object",false,"兼容 {toolName,target} 形态") }, null, "2026-08"),
        M("seed.setEnabled", "seed", new[]{"ok","enabled"}, new[]{ P("enabled","bool",true) }, null, "2026-08"),
        M("seed.run", "seed", new[]{"ok","target","recipe","created"}, new[]{ P("target","string",true,"目标基址"), P("recipe","string",false,"%LocalAppData%\\SecBrowser\\seed-recipes\\<name>.json 文件名(不含 .json)"), P("steps","array<object>",false,"内联请求序列(与 recipe 二选一,recipe 优先); 每步 {url?,method?,headers?,body?}") }, null, "2026-08"),
        M("race.distributed", "race", new[]{"ok","total","sent","workers","selfCount","perWorker","groups"}, new[]{ P("url","string",true), P("method","string",false,"默认 GET"), P("body","string",false), P("total","int",false,"默认 200"), P("headers","array<object>",false,"[{name,value}]"), P("workers","array<string>",false,"远端 agent RPC 根 URL 列表(如 http://<node>:8890/)"), P("countPerWorker","int",false,"每 worker 发送量,0=按 total 均分") }, null, "2026-08"),

        // ===== ws.mitm / ws.intercept =====
        M("ws.mitm.setEnabled", "ws.mitm", new[]{"ok","enabled"}, new[]{ P("enabled","bool",true) }, null, "2026-08"),
        M("ws.intercept.list", "ws.intercept", new[]{"items"}, null, null, "2026-08"),
        M("ws.intercept.get", "ws.intercept", new[]{"item"}, new[]{ P("id","string",true) }, null, "2026-08"),
        M("ws.intercept.forward", "ws.intercept", new[]{"ok"}, new[]{ P("id","string",true) }, null, "2026-08"),
        M("ws.intercept.drop", "ws.intercept", new[]{"ok"}, new[]{ P("id","string",true) }, null, "2026-08"),
        M("ws.inject", "ws", new[]{"ok","connId","dir","length"}, new[]{ P("connId","string",true,"ws.intercept.list 返回的 connId"), P("dir","string",false,"toUpstream/toClient,默认 toUpstream"), P("payload","string",true,"要注入的帧文本") }, new[]{"连接关闭后 connId 失效;仅授权测试使用"}, "2026-11"),
        M("ws.rule.add", "ws", new[]{"ok","id","dir","find","replace"}, new[]{ P("find","string",true,"匹配文本或正则"), P("replace","string",false,"替换文本"), P("dir","string",false,"both/sent/received,默认 both"), P("isRegex","bool",false,"find 按正则解释") }, new[]{"规则对收发帧自动生效,无需开 intercept"}, "2026-11"),
        M("ws.rule.list", "ws", new[]{"ok","count","items"}, null, null, "2026-11"),
        M("ws.rule.clear", "ws", new[]{"ok","removed"}, null, null, "2026-11"),

        // ===== source.* =====
        M("source.tree", "source", new[]{"tree"}, null, null, "2026-08"),
        M("source.readFile", "source", new[]{"ok","lines","truncated"}, new[]{ P("path","string",true,"如 127.0.0.1:8901/index"), P("start","int",false,"起始行"), P("end","int",false,"结束行"), P("maxLines","int",false,"默认 50(节流开)/200") }, null, "2026-08"),
        M("source.search", "source", new[]{"keyword","count","results"}, new[]{ P("keyword","string",false,"关键字"), P("q","string",false,"keyword 的兼容别名"), P("ext","string",false,"按扩展名过滤，如 .js") }, null, "2026-08"),
        M("source.searchInFile", "source", new[]{"path","keyword","count","results"}, new[]{ P("path","string",true), P("keyword","string",false,"关键字"), P("q","string",false,"keyword 的兼容别名") }, null, "2026-08"),
        M("source.extract", "source", new[]{"path","sourceLen","patterns"}, new[]{ P("path","string",true,"如 127.0.0.1:8901/index"), P("patterns","array",true,"{name,pattern} 正则数组"), P("maxPerPattern","int",false,"每模式最多命中数,默认 20") }, null, "2026-08"),

        // ===== recon.* =====
        M("recon.fingerprint", "recon", new[]{"server","component","technology","framework","security","os","panel","cdn","builder","analytics","cms","jsLibs","versionHints","waf","evidenceCount","savedBytes"}, new[]{ P("host","string",false,"目标主机;缺省=当前会话"), P("deepScan","bool",false,"默认 false;更彻底扫已捕获 JS") }, new[]{"需先 navigate 目标并完成一次捕获"}, "2026-08"),

        // ===== scan.* =====
        M("scan.passive", "scan", new[]{"ok","scanned","findingCount","truncated","minSeverity","findings","hint"}, new[]{ P("afterId","int",false,"只扫 id 大于该值的包,默认 0"), P("limit","int",false,"最多扫描包数,默认 500,上限 5000"), P("sessionId","string",false,"限定会话戳,缺省=全部"), P("minSeverity","string",false,"info/low/medium/high,默认 info") }, new[]{"只读已捕获流量,不发新请求且不改证据;findings 为线索,漏洞判定由调用方完成"}, "2026-11"),
        M("scan.active", "scan", new[]{"ok","sent","checked","baseline","findingCount","findings","hint"}, new[]{ P("url","string",true,"含 § 载荷位的目标 URL"), P("method","string",false,"默认 GET"), P("body","string",false,"请求体,也可含 §"), P("headers","array",false,"[{name,value}]"), P("payloads","array<string>",false,"缺省用内置无害探针"), P("checks","array<string>",false,"reflection/cmd/sqli/xss/traversal/ssrf/crlf/oob/redirect/host/status/length/timing,缺省全开"), P("delayMs","int",false,"每请求间隔,0..60000"), P("maxRequests","int",false,"含基线在内最多请求数,2..50,默认 12"), P("useBrowserSession","bool",false,"套用浏览器登录态,默认 false"), P("oobToken","string",false,"oob.remote/oob.endpoint 的 token,用于带外回显比对") }, new[]{"主动发请求且每发一包都入册;仅注入无害探针字符串;findings 为信号,需授权目标与人工确认"}, "2026-11"),
        M("scan.sequencer", "scan", new[]{"ok","count","unique","uniqueRatio","duplicateRate","adjacentDuplicates","avgLength","minLength","maxLength","entropyBitsPerChar","estimatedEntropyBits","digitRatio","letterRatio","verdict","warnings","hint"}, new[]{ P("tokens","array<string>",false,"显式令牌样本;省略则从抓包 Set-Cookie 提取"), P("header","string",false,"提取令牌的响应头,默认 Set-Cookie"), P("afterId","long",false,"只取 id 大于该值的包"), P("sessionId","string",false,"限定会话"), P("minSamples","int",false,"样本下限,2..1000,默认 10") }, new[]{"熵为字符级 Shannon 启发式估计;verdict=weak/moderate/strong 仅为线索,不是密码学强度证明"}, "2026-11"),
        M("scan.sitemap", "scan", new[]{"ok","scanned","summary","hosts","hint"}, new[]{ P("afterId","long",false,"只汇总 id 大于该值的包"), P("sessionId","string",false,"限定会话"), P("host","string",false,"按 host 子串过滤"), P("limit","int",false,"最多扫描包数,1..10000,默认 1000") }, new[]{"只读抓包不发请求;路径按数字/uuid 模板化,interesting 为启发式标记"}, "2026-11"),
        M("scan.crawl", "scan", new[]{"ok","startUrl","pages","skipped","visited","discovered","hint"}, new[]{ P("startUrl","string",true,"http(s) 绝对起始地址"), P("maxPages","int",false,"最多请求页数,1..200,默认 30"), P("maxDepth","int",false,"最大深度,1..10,默认 3"), P("allowedHosts","array<string>",false,"允许的 host,缺省=起始 host"), P("includeExternal","bool",false,"是否允许外域,默认 false"), P("includeSitemap","bool",false,"默认 true,抓取 robots.txt/sitemap.xml 抽 URL"), P("delayMs","int",false,"每页间隔,0..60000") }, new[]{"所有请求经 repeater.send 入册;只解析 HTML 链接/表单/脚本地址,JS 动态端点用 browser.extractEndpoints"}, "2026-11"),
        M("scan.authMatrix", "scan", new[]{"ok","checked","findingCount","findings","results","hint"}, new[]{ P("endpoints","array<string>",true,"要测试的 URL 列表,最多 200"), P("roles","array",true,"[{name,session}] 至少两个命名角色会话"), P("method","string",false,"默认 GET"), P("headers","array",false,"公共请求头"), P("body","string",false,"公共请求体"), P("delayMs","int",false,"每次请求间隔") }, new[]{"角色需先 session.save;以第一个角色为基线比较状态码与响应体哈希;verdict 为线索不是最终漏洞判定"}, "2026-11"),
    };

    private static MethodMeta M(
        string name, string category, string[] returns, ParamSpec[]? @params = null,
        string[]? preconditions = null, string since = "2026-08", string[]? aliases = null)
        => new(name, category, returns,
            @params ?? System.Array.Empty<ParamSpec>(),
            preconditions,
            since,
            aliases ?? null);

    private static ParamSpec P(string name, string type, bool required = false, string desc = "")
        => new(name, type, required, desc);

    public static IReadOnlyList<string> AllMethodNames()
        => Methods.Select(m => m.Name).Concat(AliasToCanonical.Keys).OrderBy(x => x).ToArray();

    /// <summary>按方法名或别名查找规范元数据；返回 (meta, canonicalName, isAlias)。</summary>
    public static bool TryGet(string name, out MethodMeta? meta, out string? canonical, out bool isAlias)
    {
        meta = null;
        canonical = null;
        isAlias = false;
        foreach (var m in Methods)
        {
            if (m.Name == name)
            {
                meta = m;
                canonical = m.Name;
                return true;
            }
        }

        if (AliasToCanonical.TryGetValue(name, out var c))
        {
            foreach (var m in Methods)
            {
                if (m.Name == c)
                {
                    meta = m;
                    canonical = c;
                    isAlias = true;
                    return true;
                }
            }
        }

        return false;
    }

    public static bool IsAlias(string name) => AliasToCanonical.ContainsKey(name);
}
