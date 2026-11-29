using CefSharp;
using System.Collections.Specialized;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Interop;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Logging;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using SecBrowser.Core.Graphql;
using SecBrowser.Core.Whitebox;
using SecBrowser.Core.Handoff;
using SecBrowser.Core.Seed;
using SecBrowser.Core.WsProxy;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Windows.Forms;
using CefSharp.WinForms;

namespace SecBrowser.Core.Agent;

/// <summary>
/// Implements the browser operations the Agent can request. All operations are
/// gated by the AutomationController and LoginGuard, and DOM access is done via
/// injected JavaScript evaluated in the browser.
/// </summary>
public sealed partial class AgentActions
{
    internal readonly AutomationController _automation;

    internal readonly LoginGuard _loginGuard;

    internal readonly PacketStore _packetStore;

    internal readonly InterceptController _intercept;

    internal readonly InterceptRouter _router;

    internal readonly RepeaterStore _repeater;

    internal readonly SiteSourceStore _sources;

    internal readonly ReplayEngine _replay = new();

    internal readonly MacroEngine _macro;

    internal readonly WebSocketStore _ws = new();

    internal readonly object _wsGate = new();
        internal readonly Dictionary<int, CefSharp.DevTools.DevToolsClient> _wsClients = new();

    // DevTools / proxy / 外部工具集（原声明在 AgentActions.DevTools.cs，供多个服务共享）
    internal string _proxyStatus = "direct";

    internal readonly Lazy<WhiteboxService> _whiteboxLazy = new();

    internal WhiteboxService _whitebox => _whiteboxLazy.Value;

    internal readonly GraphqlService _graphql = new();

    internal readonly ToolHandoff _handoff = new();

    internal readonly SeedService _seed = new();

    internal readonly WsMitmProxy _wsMitm = new();

    internal readonly Dictionary<int, List<(long seq, string evt, string data)>> _dtEvents = new();

    // ===== DevTools dock 状态（RPC 层标记，不实时读控件树：规避最小化 Visible=False 误判）====
    internal sealed class DevToolsDockState
    {
        public bool Docked;
        public string Side = "right";
        public double Ratio = 0.35;
        public string ActivePanel = "elements";

        // D5: Network 子交互状态回读（selectRequest/selectDetailTab 维护，getState 回显）
        public string? SelectedRequest;
        public string? ActiveDetailTab;

        // F1: Network 面板可用性 = Network tab 存在且已选中；每次实时回读，不缓存旧值
        public bool? NetworkPanelAvailable;

        // F1: 面板前端真实 tab 清单（DOM 回读），供调用方判断哪些主面板存在
        public List<string>? PanelTabs;
    }

    internal readonly Dictionary<int, DevToolsDockState> _dtStates = new();

    internal readonly Func<BrowserTab?> _currentTab;

    internal readonly Func<CancellationToken, Task> _navigateTo;

    internal readonly MatchReplaceController _matchReplace;

    internal readonly WsService _wsService;

    internal readonly DevToolsService _devToolsService;

    internal readonly InteractService _interactService;
    internal readonly BrowserService _browserService;
    internal readonly TabsService _tabsService;
    internal readonly RepeaterService _repeaterService;
    internal readonly ExtractService _extractService;

    internal readonly PacketService _packetService;

    // 扫描/代理/OOB 系列服务按领域拆在 Services/，这里只做组合根持有。
    internal readonly PassiveScanService _passiveScanService;
    internal readonly ActiveScanService _activeScanService;
    internal readonly MitmProxyService _mitmProxyService;
    internal readonly OobService _oobService;
    internal readonly SequencerService _sequencerService;
    internal readonly SitemapService _sitemapService;
    internal readonly CrawlService _crawlService;
    internal readonly ProjectExportService _projectExportService;
    internal readonly ScheduleService _scheduleService;
    internal readonly AuthMatrixService _authMatrixService;
    internal readonly FindingService _findingService;
    internal readonly RpcExportService _rpcExportService;
    internal readonly EvidenceAnalysisService _evidenceAnalysisService;
    internal readonly CaptureFilterService _captureFilterService;

    internal readonly InterceptService _interceptService;

    internal readonly MiscService _miscService;

    internal readonly SourceService _sourceService;

    internal readonly SessionService _sessionService;

    internal readonly ProjectService _projectService;

    internal readonly MacroService _macroService;

    internal readonly Func<string?, BrowserTab?>? _createTab;

    internal readonly Action<BrowserTab>? _closeTab;

    internal readonly Action<BrowserTab>? _switchTab;

    internal readonly Func<IEnumerable<BrowserTab>>? _listTabs;

    internal readonly TabManager? _tabManager;

    // 多任务并发：taskId -> 标签页绑定（task.begin/list/end）
    internal sealed class TaskBinding
    {
        public string TaskId { get; init; } = "";
        public string Name { get; init; } = "";
        public int TabId { get; init; }
        public DateTimeOffset BegunAt { get; init; } = DateTimeOffset.Now;
        public string? ProjectId { get; init; }
    }

    internal readonly object _tasksGate = new();

    internal readonly Dictionary<string, TaskBinding> _tasks = new();

    internal long _taskSeq;

    // 项目硬隔离：projectId -> {ownerAgentId, tabs, tasks, sessions}
    internal readonly ProjectRegistry _projects = new();

    // DevTools 事件订阅与队列
    internal readonly object _dtEventGate = new();

    internal readonly Dictionary<int, HashSet<string>> _dtSubscribed = new();

    internal readonly HashSet<int> _dtCatchAll = new();

    internal long _dtEventSeq;

    public AgentActions(
        AutomationController automation,
        LoginGuard loginGuard,
        PacketStore packetStore,
        InterceptController intercept,
        RepeaterStore repeater,
        SiteSourceStore sources,
        Func<BrowserTab?> currentTab,
        Func<CancellationToken, Task> navigateTo,
        MatchReplaceController matchReplace,
        Func<string?, BrowserTab?>? createTab = null,
        Action<BrowserTab>? closeTab = null,
        Action<BrowserTab>? switchTab = null,
        Func<IEnumerable<BrowserTab>>? listTabs = null,
        TabManager? tabManager = null,
        InterceptRouter? router = null)
    {
        _automation = automation;
        _loginGuard = loginGuard;
        _packetStore = packetStore;
        // 多任务并发：拦截通道由 InterceptRouter 按 tab 路由；不带 tabId 的旧调用走全局通道（旧行为不变）。
        _router = router ?? new InterceptRouter(intercept);
        _intercept = _router.Global;
        _repeater = repeater;
        _sources = sources;
        _currentTab = currentTab;
        _navigateTo = navigateTo;
        _matchReplace = matchReplace;
        _macro = new MacroEngine(_replay);
        _createTab = createTab;
        _closeTab = closeTab;
        _switchTab = switchTab;
        _listTabs = listTabs;
        _tabManager = tabManager;
        _wsService = new WsService(this);
        _devToolsService = new DevToolsService(this);
        _interactService = new InteractService(this);
        _browserService = new BrowserService(this);
        _tabsService = new TabsService(this);
        _repeaterService = new RepeaterService(this);
        _extractService = new ExtractService(this);
        _packetService = new PacketService(this);
        _passiveScanService = new PassiveScanService(this);
        _activeScanService = new ActiveScanService(this);
        _mitmProxyService = new MitmProxyService();
        _oobService = new OobService();
        _sequencerService = new SequencerService(this);
        _sitemapService = new SitemapService(this);
        _crawlService = new CrawlService(this);
        _projectExportService = new ProjectExportService(this);
        _scheduleService = new ScheduleService(this);
        _authMatrixService = new AuthMatrixService(this);
        _findingService = new FindingService();
        _rpcExportService = new RpcExportService();
        _evidenceAnalysisService = new EvidenceAnalysisService(this);
        _captureFilterService = new CaptureFilterService();
        _interceptService = new InterceptService(this);
        _miscService = new MiscService(this);
        _sourceService = new SourceService(this);
        _sessionService = new SessionService(this);
        _projectService = new ProjectService(this);
        _macroService = new MacroService(this);
    }
    internal AutomationController Automation => _automation;
    internal WsService Ws => _wsService;
    internal DevToolsService DevToolsSvc => _devToolsService;
    internal InteractService InteractSvc => _interactService;
    internal BrowserService BrowserSvc => _browserService;
    internal TabsService TabsSvc => _tabsService;
    internal RepeaterService RepeaterSvc => _repeaterService;
    internal ExtractService ExtractSvc => _extractService;
    internal PacketService PacketSvc => _packetService;
    internal PassiveScanService PassiveScanSvc => _passiveScanService;
    internal ActiveScanService ActiveScanSvc => _activeScanService;
    internal MitmProxyService MitmSvc => _mitmProxyService;
    internal OobService OobSvc => _oobService;
    internal SequencerService SequencerSvc => _sequencerService;
    internal SitemapService SitemapSvc => _sitemapService;
    internal CrawlService CrawlSvc => _crawlService;
    internal ProjectExportService ProjectExportSvc => _projectExportService;
    internal ScheduleService ScheduleSvc => _scheduleService;
    internal AuthMatrixService AuthMatrixSvc => _authMatrixService;
    internal FindingService FindingSvc => _findingService;
    internal RpcExportService RpcExportSvc => _rpcExportService;
    internal EvidenceAnalysisService EvidenceAnalysisSvc => _evidenceAnalysisService;
    internal CaptureFilterService CaptureFilterSvc => _captureFilterService;
    // AgentServer 构造时注入；schedule 等需要再次进入 RPC 分发的能力通过它调用。
    internal Func<string, System.Text.Json.Nodes.JsonObject?, Task<object>>? RpcInvoke;
    internal InterceptService InterceptSvc => _interceptService;
    internal MiscService MiscSvc => _miscService;

    internal SourceService SourceSvc => _sourceService;

    internal SessionService SessionSvc => _sessionService;

    internal ProjectService ProjectsSvc => _projectService;

    /// <summary>项目硬隔离：每个 RPC 入口先校验 projectId 归属。</summary>
    public void EnsureProjectAccess(string method, System.Text.Json.Nodes.JsonNode? args)
        => _projectService.EnsureProjectAccess(method, args);

    internal static RpcException NotOwner(long id, int? tabId) => ProjectService.NotOwner(id, tabId);

    internal BrowserTab? GetTab(System.Text.Json.Nodes.JsonNode? args) => _tabsService.GetTab(args);

    internal int? ResolveTabId(System.Text.Json.Nodes.JsonNode? args) => _tabsService.ResolveTabId(args);

    internal InterceptController ResolveInterceptChannel(System.Text.Json.Nodes.JsonNode? args, out int? tabId)
        => _tabsService.ResolveInterceptChannel(args, out tabId);

    internal object ListTabs() => _tabsService.ListTabs();

    internal static Task<string?> EvalScriptAsync(BrowserTab tab, string script, CancellationToken ct)
        => InteractService.EvalScriptAsync(tab, script, ct);

    internal static Task<(string? json, string? error)> EvalScriptCoreAsync(
        BrowserTab tab, string script, CancellationToken ct)
        => InteractService.EvalScriptCoreAsync(tab, script, ct);

    internal static string JsonEscape(string value) => InteractService.JsonEscape(value);

    internal Task<(bool ok, bool webdriver, bool canvas, bool stealth, int plugins, string ua)> FingerProbeAsync(
        BrowserTab tab, CancellationToken ct) => _interactService.FingerProbeAsync(tab, ct);

    internal static object? ConvertJsonNode(System.Text.Json.Nodes.JsonNode? node)
        => InteractService.ConvertJsonNode(node);

    internal static string? FormatEvalValue(object raw) => InteractService.FormatEvalValue(raw);

    internal MacroService MacroSvc => _macroService;

    /// <summary>标签页关闭时清理 per-tab 状态（WS/stealth/DevTools 事件）。</summary>
    public void OnTabClosed(int tabId) => _wsService.OnTabClosed(tabId);

    public LoginGuard LoginGuard => _loginGuard;

    /// <summary>原始 DevTools 消息观察者：按消息 id 等待 sessioned 响应。</summary>
    internal sealed class DevtoolsRawObserver : CefSharp.Callback.IDevToolsMessageObserver
    {
        private readonly object _gate = new();
        private readonly Dictionary<int, TaskCompletionSource<string>> _waiters = new();

        private static string ReadAll(Stream s)
        {
            using var sr = new System.IO.StreamReader(s, System.Text.Encoding.UTF8, false, 4096, true);
            return sr.ReadToEnd();
        }

        private void Offer(string json)
        {
            int id;
            try
            {
                using var doc = System.Text.Json.JsonDocument.Parse(json);
                if (!doc.RootElement.TryGetProperty("id", out var idEl) ||
                    idEl.ValueKind != System.Text.Json.JsonValueKind.Number)
                    return;
                id = idEl.GetInt32();
            }
            catch
            {
                return;
            }
            TaskCompletionSource<string>? tcs;
            lock (_gate) { _waiters.TryGetValue(id, out tcs); }
            tcs?.TrySetResult(json);
        }

        public Task<string> WaitAsync(int id, TimeSpan timeout, CancellationToken ct)
        {
            var tcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_gate) { _waiters[id] = tcs; }
            return tcs.Task.WaitAsync(timeout, ct);
        }

        public bool OnDevToolsMessage(IBrowser browser, Stream inputStream)
        {
            Offer(ReadAll(inputStream));
            return true;
        }

        public void OnDevToolsMethodResult(IBrowser browser, int id, bool success, Stream inputStream) => Offer(ReadAll(inputStream));
        public void OnDevToolsEvent(IBrowser browser, string eventName, Stream inputStream) { }
        public void OnDevToolsAgentAttached(IBrowser browser) { }
        public void OnDevToolsAgentDetached(IBrowser browser) { }
        public void Dispose() { }
    }

    internal sealed record CdpEvalOutcome(bool Ok, string? Value, bool Undefined, bool IsPromise, string? Error, string? Code, int Line, int Column);

    internal bool _reqShaDeprecHintShown;

    internal volatile bool _piiRedaction = true;

    internal volatile string _piiMask = "partial";

    internal readonly List<Regex> _customPii = new();

    // 四类默认 PII 模式（顺序敏感：身份证先于银行卡，18 位数字两者皆匹配）
    internal static readonly Regex[] DefaultPii =
    {
        new(@"(?<!\d)1\d{10}(?!\d)", RegexOptions.Compiled),                         // 手机号
        new(@"(?<!\d)\d{17}[\dXx](?!\d)", RegexOptions.Compiled),                    // 身份证
        new(@"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", RegexOptions.Compiled), // 邮箱
        new(@"(?<!\d)\d{16,19}(?!\d)", RegexOptions.Compiled),                       // 银行卡
    };

    // ===== S9：agent 级全局智能退避（F7 全局化） =====
    internal bool _throttleEnabled;

    internal int _throttleBaseMs = 500;

    internal int _throttleMaxMs = 8000;

    internal string _throttleStrategy = "expo";

    internal bool _throttlePerHost;

    // O62: 多 agent/多 task 并发 navigate + repeater.send + ratelimitProbe 会同时读写这两个字典，
    // 原 Dictionary 非线程安全（病态交错可抛 IndexOutOfRange/ArgumentException）——改并发容器。
    internal readonly System.Collections.Concurrent.ConcurrentDictionary<string, int> _throttleHostStreak = new();

    internal readonly System.Collections.Concurrent.ConcurrentDictionary<string, int> _throttleHostWindowSec = new();

    // O62: 全局连续限速计数改原子操作（原 ++ 读改写会丢更新）。
    internal int _throttleGlobalStreak;

    /// <summary>O62: per-host 键容量上限（键为目标可控 host，无界会持续增长）。</summary>
    internal const int MaxThrottleHostKeys = 512;

    internal const int ThrottleMaxRetries = 3;

    // ===== S10：反自动化指纹对抗（stealth） =====
    // 注入脚本在新文档任何页面脚本之前执行：webdriver=false、chrome.runtime 兜底、
    // 2D canvas 输出扰动（getImageData/toDataURL 克隆扰动，均非破坏原画布）。

    internal readonly HashSet<int> _stealthTabs = new();

    internal readonly Dictionary<int, string> _stealthScriptIds = new();

    internal readonly object _stealthGate = new();

    // ===== S11：疑似 ID 参数自动提取（对接假设驱动） =====
    internal static readonly string[] IdVocab =
    {
        "id", "uid", "guid", "uuid", "order", "user", "member", "account", "acct", "doc", "file",
        "no", "code", "sn", "pid", "tid", "seq", "key", "card", "invoice", "item", "prod",
        "post", "blog", "article", "photo", "img", "group", "org", "dept", "msg", "ticket",
    };

    internal const string ExtractParamsScript = @"
JSON.stringify((function(){
  var out={forms:[],links:[],loc:{search:location.search,hash:location.hash,pathname:location.pathname,href:location.href,origin:location.origin}};
  try{
    var fs=document.querySelectorAll('form');
    for(var i=0;i<fs.length;i++){
      var els=fs[i].querySelectorAll('input,select,textarea');
      for(var j=0;j<els.length;j++){
        var el=els[j];
        out.forms.push({name:el.name||el.id||'',value:(el.value===undefined||el.value===null)?'':String(el.value),type:(el.type||el.tagName||'').toLowerCase()});
      }
    }
  }catch(e){}
  try{
    var as=document.querySelectorAll('a[href],iframe[src]');
    for(var k=0;k<as.length;k++){
      var raw=as[k].getAttribute('href')||as[k].getAttribute('src')||'';
      if(!raw||raw.indexOf('#')===0)continue;
      var u;try{u=new URL(raw,location.href);}catch(e2){continue;}
      if(u.search&&u.search.length>1){
        var ps=u.search.substring(1).split('&');
        for(var m=0;m<ps.length;m++){
          try{
            var kv=ps[m].split('=');
            out.links.push({name:decodeURIComponent(kv[0]||''),value:decodeURIComponent((kv[1]||'').replace(/\+/g,' ')),from:u.href});
          }catch(e3){}
        }
      }
    }
  }catch(e){}
  return out;
})())";

    /// <summary>P8：路径父段命中资源词（/user|/member|/account|/profile 等）→ 高置信（路径级启发）；
    /// 仅 query/形参 id → 低置信（弱启发）。纯启发建议，均需人工复核。</summary>
    internal static readonly Regex ResourcePathRe = new(
        @"/(user|users|member|members|account|accounts|profile|profiles|order|orders|machine|machines|address|addresses|invoice|invoices)(/|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    internal static readonly Regex StaticExtRe = new(
        @"\.(js|mjs|css|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    internal sealed record DecodedBody(string? body, bool truncated, int fullLen, string? decodeError);

    /// <summary>task.list 行 DTO：供 agent.status 序列化 + task.list 项目过滤双用。</summary>
    internal sealed class TaskRow
    {
        [System.Text.Json.Serialization.JsonPropertyName("taskId")]
        public string TaskId { get; init; } = "";
        [System.Text.Json.Serialization.JsonPropertyName("name")]
        public string Name { get; init; } = "";
        [System.Text.Json.Serialization.JsonPropertyName("tabId")]
        public int TabId { get; init; }
        [System.Text.Json.Serialization.JsonPropertyName("stale")]
        public bool Stale { get; init; }
        [System.Text.Json.Serialization.JsonPropertyName("url")]
        public string? Url { get; init; }
        [System.Text.Json.Serialization.JsonPropertyName("interceptEnabled")]
        public bool InterceptEnabled { get; init; }
        [System.Text.Json.Serialization.JsonPropertyName("heldCount")]
        public int HeldCount { get; init; }
        [System.Text.Json.Serialization.JsonPropertyName("projectId")]
        public string? ProjectId { get; init; }
    }

    internal sealed class CookieCollector : CefSharp.ICookieVisitor
    {
        private readonly TaskCompletionSource<List<CefSharp.Cookie>> _tcs;
        private readonly string? _domain;
        private readonly List<CefSharp.Cookie> _cookies = new();

        public CookieCollector(TaskCompletionSource<List<CefSharp.Cookie>> tcs, string? domain)
        {
            _tcs = tcs;
            _domain = domain;
        }

        public bool Visit(CefSharp.Cookie cookie, int count, int total, ref bool delete)
        {
            if (string.IsNullOrEmpty(_domain) || (cookie.Domain ?? "").Contains(_domain, StringComparison.OrdinalIgnoreCase))
            {
                _cookies.Add(cookie);
            }

            if (count >= total - 1)
            {
                _tcs.TrySetResult(_cookies);
                return false;
            }

            return true;
        }

        public void Dispose()
        {
        }
    }

    // ===== Web storage (localStorage / sessionStorage) =====

    internal readonly Dictionary<string, JsonNode> _sessions = new(StringComparer.OrdinalIgnoreCase);

    internal static readonly System.Text.RegularExpressions.Regex _positionalMarkerRegex =
        new(@"\§(\d+)\§", System.Text.RegularExpressions.RegexOptions.Compiled);

    // ===== S12：idr 响应去噪后给越权布尔结论（复用 F5 规则解析） =====
    /// <summary>内置噪声模式（掩码替换，保行内容）：ISO 时间戳/日期、UUID、epoch 毫秒、nonce/random 字段。</summary>
    internal static readonly string[] DefaultDenoisePatterns =
    {
        @"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?",
        @"\b\d{4}-\d{2}-\d{2}\b",
        @"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
        @"\b\d{13}\b",
        @"""(?:nonce|rand(?:om)?|traceId|requestId)""\s*:\s*""[^""]*""",
    };

    // matchContext：作用域（字符串与 int 均接受）
    internal static readonly Dictionary<string, int> MatchContextMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["responseBody"] = 0, ["body"] = 0,
        ["responseHeaders"] = 1, ["headers"] = 1,
        ["status"] = 2,
        ["request"] = 3,
    };

    // matchScope：匹配方式
    internal static readonly Dictionary<string, int> MatchScopeMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["contains"] = 0, ["substring"] = 0,
        ["regex"] = 1,
    };

    // O60: grep 正则统一走 RegexCache（带容量上限），不再维护第二个无界静态缓存。

    internal static class Economy
    {
        public static bool Enabled = true;

    public static int MaxBodyLen = 512;

    public static bool StripBase64 = true;

    public static string[] DefaultFields = { "status", "length" };

    // A 扩展：economy 下请求响应头块截断上限（与显式 headersMaxLen 取较小值）
    public static int MaxHeadersLen = 512;

    // A 扩展：economy →cookie.list value →"<len:N>" 占位（includeValue:true 可取真值）。
    public static bool StripCookieValues = true;

    // 2.9 累计已节省的响应体字节（节流截断时累加），用于 agent.getEconomy 反馈
    public static long SavedBytes;

    public static DateTime? SavedSince;

    public static int EffectiveMaxBody(int? perCallMax)
    {
        // P1-1（2026-10-14）：0=显式取全，优先级高于全局 N1——修「N1 开启时传 0 仍截 512」与 api.md 口径不符
        if (perCallMax.HasValue && perCallMax.Value == 0)
        {
            return 0;
        }

        if (perCallMax.HasValue && perCallMax.Value > 0)
        {
            return perCallMax.Value;
        }

        return Enabled && MaxBodyLen > 0 ? MaxBodyLen : 0;
    }

    // 是否应返回响应体：显式 include 或全局节流关闭时为真；开启且未显式 include 时跳回，避免读取/截断
    public static bool WantsBody(bool include) => include || !Enabled;

    // 统一截断入口：先解析上限再截断。
    // S3（2026-10）：失败不再静默伪装成「无体」——复用 DecodedBody，把异常挂到 decodeError，
    // 调用方据此区分「没要体 / 服务端无体 / 截断失败」，不再把「截断失败」读成「服务器没回体」。
    public static DecodedBody TruncateBody(string? rawBody, int? perCallMax)
    {
        int effective = EffectiveMaxBody(perCallMax);
        try
        {
            var (body, truncated) = Truncate(rawBody, effective);
            return new DecodedBody(body, truncated, rawBody?.Length ?? 0, null);
        }
        catch (Exception ex)
        {
            return new DecodedBody(null, false, rawBody?.Length ?? 0, $"truncate_failed: {ex.Message}");
        }
    }

    // S3（2026-10）：计算本次体截断的「决策口径」，供回包字段 bodyMaxLenEffective / bodyTruncatedBy 复用。
    //   - perCallMax==0        -> 0（显式取全），truncatedBy=null
    //   - perCallMax>0         -> perCallMax（调用方显式），truncatedBy="caller"
    //   - perCallMax 缺省/<=0  -> 全局 economy.maxBodyLen（默认 512），truncatedBy="economy"
    public static (int effectiveMax, string? truncatedBy) BodyPlan(int? perCallMax)
    {
        int effective = EffectiveMaxBody(perCallMax);
        string? by = effective == 0
            ? null
            : (perCallMax.HasValue && perCallMax.Value > 0 ? "caller" : "economy");
        return (effective, by);
    }

    // 统一写出「有完整响应体」通道的体字段：repeater.send / packetDetail / race / pageFetch。
    // d 已含 body/truncated/fullLen/decodeError；
    // omitted 标记「因没要而省略」（includeBody 未开）；hardTruncated 来自重放的硬上限截断，
    // 与 economy/caller 截断叠加时 truncated 仍为真，但 truncatedBy 仍指向经济/调用方口径。
    // intruder.run 不走这里：它回的是每组合的 preview（previewMaxLen 口径），
    // 不返回完整响应体，故没有 bodyMaxLenEffective/bodyTruncatedBy 可言。
    // 但它必须有 bodyOmitted/bodyFullLen/previewTruncated 三件套，否则调用方分不清
    // 「没要体」「拿到空 preview」「preview 是切片」——字段在 BuildIntruderDto 里直接写。
    public static void ApplyBody(
        Dictionary<string, object?> resp,
        DecodedBody d,
        bool omitted,
        int effectiveMax,
        string? truncatedBy,
        bool hardTruncated = false,
        string? hardWarn = null)
    {
        resp["responseBody"] = d.body;
        resp["bodyOmitted"] = omitted;
        resp["bodyMaxLenEffective"] = effectiveMax;
        // 没要体（omitted）就没有「被谁截断」这回事：截断决策根本没发生。
        // 报 economy/caller 会让调用方以为体被截过，实际是压根没取。
        resp["bodyTruncatedBy"] = omitted ? null : truncatedBy;
        resp["bodyTruncated"] = d.truncated || hardTruncated;
        resp["bodyFullLen"] = d.fullLen;
        resp["bodyDecodeError"] = d.decodeError;
        resp["truncated"] = d.truncated || hardTruncated;
        resp["warn"] = hardWarn;
    }

    public static (string? body, bool truncated) Truncate(string? body, int max)
    {
        if (body == null || max <= 0)
        {
            return (body, false);
        }

        if (body.Length <= max)
        {
            return (body, false);
        }

        AccountSaved(body.Length, max);
        return (body.Substring(0, max), true);
    }

    // 记录一次截断节省的字节量（线程安全）。
    public static void AccountSaved(int originalLen, int keptLen)
    {
        if (keptLen >= originalLen)
        {
            return;
        }

        Interlocked.Add(ref SavedBytes, originalLen - keptLen);
        if (SavedSince == null)
        {
            SavedSince = DateTime.UtcNow;
        }
    }
    }

}