using System.Text.RegularExpressions;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Graphql;
using SecBrowser.Core.Handoff;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Seed;
using SecBrowser.Core.Sources;
using SecBrowser.Core.Whitebox;
using SecBrowser.Core.WsProxy;

namespace SecBrowser.Core.Agent;

/// <summary>
/// AgentActions 对领域服务暴露的上下文。
///
/// 历史上领域服务继承 <c>AgentServiceBase</c>，把几十项共享状态以 protected 成员白拿——
/// 等价于"每个服务都能摸到全部状态"，服务边界形同虚设。C 阶段改为组合：
/// 服务持有 <see cref="AgentContext"/>（字段名仍是 Owner），用到什么就显式写 Owner.Xxx。
/// 成员与旧基类一一对应，迁移只改调用形态，不改语义。
///
/// 新代码不要再往这里加成员；能用构造函数注入的依赖优先注入。
/// </summary>
internal sealed class AgentContext
{
    internal AgentContext(AgentActions owner) => Owner = owner;

    /// <summary>共享状态与跨服务入口的持有者。</summary>
    internal AgentActions Owner { get; }

    // ===== 共享状态 =====
    internal AutomationController _automation => Owner._automation;
    internal LoginGuard _loginGuard => Owner._loginGuard;
    internal PacketStore _packetStore => Owner._packetStore;
    internal InterceptController _intercept => Owner._intercept;
    internal InterceptRouter _router => Owner._router;
    internal RepeaterStore _repeater => Owner._repeater;
    internal SiteSourceStore _sources => Owner._sources;
    internal ReplayEngine _replay => Owner._replay;
    internal MacroEngine _macro => Owner._macro;
    internal WebSocketStore _ws => Owner._ws;
    internal object _wsGate => Owner._wsGate;
    internal Dictionary<int, CefSharp.DevTools.DevToolsClient> _wsClients => Owner._wsClients;
    internal Dictionary<int, DevToolsDockState> _dtStates => Owner._dtStates;
    internal Func<BrowserTab?> _currentTab => Owner._currentTab;
    internal Func<CancellationToken, Task> _navigateTo => Owner._navigateTo;
    internal MatchReplaceController _matchReplace => Owner._matchReplace;
    internal Func<string?, BrowserTab?>? _createTab => Owner._createTab;
    internal Action<BrowserTab>? _closeTab => Owner._closeTab;
    internal Action<BrowserTab>? _switchTab => Owner._switchTab;
    internal Func<IEnumerable<BrowserTab>>? _listTabs => Owner._listTabs;
    internal TabManager? _tabManager => Owner._tabManager;
    internal object _tasksGate => Owner._tasksGate;
    internal Dictionary<string, TaskBinding> _tasks => Owner._tasks;
    internal long _taskSeq { get => Owner._taskSeq; set => Owner._taskSeq = value; }
    internal ProjectRegistry _projects => Owner._projects;
    internal object _dtEventGate => Owner._dtEventGate;
    internal Dictionary<int, HashSet<string>> _dtSubscribed => Owner._dtSubscribed;
    internal HashSet<int> _dtCatchAll => Owner._dtCatchAll;
    internal long _dtEventSeq { get => Owner._dtEventSeq; set => Owner._dtEventSeq = value; }
    internal bool _reqShaDeprecHintShown { get => Owner._reqShaDeprecHintShown; set => Owner._reqShaDeprecHintShown = value; }
    internal bool _piiRedaction { get => Owner._piiRedaction; set => Owner._piiRedaction = value; }
    internal string _piiMask { get => Owner._piiMask; set => Owner._piiMask = value; }
    internal List<Regex> _customPii => Owner._customPii;
    internal bool _throttleEnabled { get => Owner._throttleEnabled; set => Owner._throttleEnabled = value; }
    internal int _throttleBaseMs { get => Owner._throttleBaseMs; set => Owner._throttleBaseMs = value; }
    internal int _throttleMaxMs { get => Owner._throttleMaxMs; set => Owner._throttleMaxMs = value; }
    internal string _throttleStrategy { get => Owner._throttleStrategy; set => Owner._throttleStrategy = value; }
    internal bool _throttlePerHost { get => Owner._throttlePerHost; set => Owner._throttlePerHost = value; }
    internal System.Collections.Concurrent.ConcurrentDictionary<string, int> _throttleHostStreak => Owner._throttleHostStreak;
    internal System.Collections.Concurrent.ConcurrentDictionary<string, int> _throttleHostWindowSec => Owner._throttleHostWindowSec;
    internal int _throttleGlobalStreak { get => Owner._throttleGlobalStreak; set => Owner._throttleGlobalStreak = value; }
    internal HashSet<int> _stealthTabs => Owner._stealthTabs;
    internal Dictionary<int, string> _stealthScriptIds => Owner._stealthScriptIds;
    internal object _stealthGate => Owner._stealthGate;
    internal Dictionary<string, System.Text.Json.Nodes.JsonNode> _sessions => Owner._sessions;
    internal string _proxyStatus { get => Owner._proxyStatus; set => Owner._proxyStatus = value; }
    internal Lazy<WhiteboxService> _whiteboxLazy => Owner._whiteboxLazy;
    internal WhiteboxService _whitebox => Owner._whitebox;
    internal GraphqlService _graphql => Owner._graphql;
    internal ToolHandoff _handoff => Owner._handoff;
    internal SeedService _seed => Owner._seed;
    internal WsMitmProxy _wsMitm => Owner._wsMitm;
    internal Dictionary<int, List<(long seq, string evt, string data)>> _dtEvents => Owner._dtEvents;
    // ===== 跨服务入口（服务间互调一律经由 AgentActions，避免上下文自身持有服务引用形成环）=====
    internal PacketService PacketSvc => Owner.PacketSvc;

    internal BrowserService BrowserSvc => Owner.BrowserSvc;

    internal DevToolsService DevToolsSvc => Owner.DevToolsSvc;

    internal RepeaterService RepeaterSvc => Owner.RepeaterSvc;

    internal ExtractService ExtractSvc => Owner.ExtractSvc;

    internal InterceptController ResolveInterceptChannel(System.Text.Json.Nodes.JsonNode? args, out int? tabId)
        => Owner.ResolveInterceptChannel(args, out tabId);

    // ===== 跨服务 helper =====
    internal Task<CefSharp.DevTools.DevToolsClient> GetDevToolsAsync(BrowserTab tab, CancellationToken ct)
        => Owner.DevToolsSvc.GetDevToolsAsync(tab, ct);

    internal static RpcException NotOwner(long id, int? tabId) => AgentActions.NotOwner(id, tabId);

    internal int? ResolveTabId(System.Text.Json.Nodes.JsonNode? args) => Owner.ResolveTabId(args);

    internal Task<List<CefSharp.Cookie>> GetAllCookiesAsync(string? domain, CancellationToken ct)
        => Owner.GetAllCookiesAsync(domain, ct);

    internal static List<(string domain, string name, string value, string path, bool secure, bool httpOnly, DateTime? exp)>
        ParseCookieItems(System.Text.Json.Nodes.JsonArray arr) => AgentActions.ParseCookieItems(arr);

    internal static Task<string?> EvalScriptAsync(BrowserTab tab, string script, CancellationToken ct)
        => AgentActions.EvalScriptAsync(tab, script, ct);

    internal static ReplayRequest BuildReplayFromSpec(System.Text.Json.Nodes.JsonNode? spec, string name)
        => RepeaterService.BuildReplayFromSpec(spec, name);

    internal static string TryHost(string url) => AgentActions.TryHost(url);

    internal static Dictionary<string, string> TruncateHeaders(
        System.Collections.Specialized.NameValueCollection? headers, int max)
        => AgentActions.TruncateHeaders(headers, max);

    internal static (List<string> added, List<string> removed, int unchanged) DiffLines(string a, string b)
        => AgentActions.DiffLines(a, b);

    internal static bool ContainsText(string text, string keyword, out string snippet)
        => ExtractService.ContainsText(text, keyword, out snippet);

    internal string? RedactPii(string? value) => Owner.RedactPii(value);

    internal string? RedactPii(string? value, out int count) => Owner.RedactPii(value, out count);

    internal BrowserTab? GetTab(System.Text.Json.Nodes.JsonNode? args) => Owner.GetTab(args);

    internal Task<AgentActions.CdpEvalOutcome> CdpEvaluateAsync(
        BrowserTab tab, string script, bool awaitPromise, CancellationToken ct)
        => Owner.DevToolsSvc.CdpEvaluateAsync(tab, script, awaitPromise, ct);

    internal static ReplayRequest BuildReplayRequest(System.Text.Json.Nodes.JsonNode? args)
        => RepeaterService.BuildReplayRequest(args);

    internal static ReplayRequest BuildReplayRequest(
        System.Text.Json.Nodes.JsonNode? args, out string? headersWarn, out string? headersKind)
        => RepeaterService.BuildReplayRequest(args, out headersWarn, out headersKind);

    internal static string BuildCookieHeader(System.Text.Json.Nodes.JsonNode sessionNode)
        => RepeaterService.BuildCookieHeader(sessionNode);

    internal static int BackoffDelayMs(int attempt) => BrowserService.BackoffDelayMs(attempt);

    internal void BumpThrottleHost(string host, int delta) => Owner.BumpThrottleHost(host, delta);

    internal int ThrottleDelayMs(int retryIndex, string? retryAfter) => Owner.ThrottleDelayMs(retryIndex, retryAfter);

    internal void ThrottleHit(string host) => Owner.ThrottleHit(host);

    internal void ThrottleReset(string host) => Owner.ThrottleReset(host);

    internal static (string? blockClass, string? hint) ClassifyBlock(
        int status, System.Collections.Specialized.NameValueCollection? headers, string? body)
        => AgentActions.ClassifyBlock(status, headers, body);

    internal static string? HeaderValueText(System.Text.Json.Nodes.JsonNode? node)
        => AgentActions.HeaderValueText(node);

    internal static (bool matched, List<string> hits, List<object> grepContext) GrepLines(
        string text, string pattern, bool regex, int ctx)
        => AgentActions.GrepLines(text, pattern, regex, ctx);

    internal static Task<(string? json, string? error)> EvalScriptCoreAsync(
        BrowserTab tab, string script, CancellationToken ct)
        => AgentActions.EvalScriptCoreAsync(tab, script, ct);

    internal Task EnsureStealthAsync(BrowserTab tab, CancellationToken ct) => Owner.DevToolsSvc.EnsureStealthAsync(tab, ct);

    internal Task<bool> ClearStealthAsync(BrowserTab tab, CancellationToken ct) => Owner.DevToolsSvc.ClearStealthAsync(tab, ct);

    internal static string JsonEscape(string value) => AgentActions.JsonEscape(value);

    internal Task<object> ComposeScreenshotWithDevToolsAsync(
        BrowserTab tab,
        byte[] pagePng,
        CefSharp.DevTools.Page.Viewport? pageRetryClip,
        bool pageRetryBeyond,
        string pageMode,
        CancellationToken ct)
        => Owner.DevToolsSvc.ComposeScreenshotWithDevToolsAsync(tab, pagePng, pageRetryClip, pageRetryBeyond, pageMode, ct);

    internal Task<(bool ok, bool webdriver, bool canvas, bool stealth, int plugins, string ua)> FingerProbeAsync(
        BrowserTab tab, CancellationToken ct) => Owner.FingerProbeAsync(tab, ct);

    internal static string HeadlessLikelihood(bool webdriver, bool stealth, int plugins, string ua)
        => AgentActions.HeadlessLikelihood(webdriver, stealth, plugins, ua);

    internal Task<(bool Ok, string? Picked, string Message)> FillCascaderAsync(
        BrowserTab tab, string selector, List<string> candidates, CancellationToken ct)
        => Owner.DevToolsSvc.FillCascaderAsync(tab, selector, candidates, ct);
}
