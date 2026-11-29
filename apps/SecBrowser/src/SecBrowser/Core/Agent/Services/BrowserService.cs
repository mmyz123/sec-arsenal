using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using CefSharp;
using CefSharp.WinForms;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Graphql;
using SecBrowser.Core.Handoff;
using SecBrowser.Core.Interop;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Logging;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Seed;
using SecBrowser.Core.Sources;
using SecBrowser.Core.Whitebox;
using SecBrowser.Core.WsProxy;

namespace SecBrowser.Core.Agent;

internal sealed partial class BrowserService
{
    /// <summary>C 阶段：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal BrowserService(AgentActions owner) => Owner = new AgentContext(owner);

    // O15(2026-10-14): 截图全窗/CDP 采集并发上限——多 agent 同时截图防 GDI/LOH 双压
    private static readonly SemaphoreSlim ScreenshotGate = new(3, 3);

    // O7: eager 导航判定（waitUntil:"eager" 或 eager:true）
    private static bool IsEagerWait(JsonNode? args)
    {
        if (new RpcArgs(args).NullableBool("eager") == true)
        {
            return true;
        }

        var w = new RpcArgs(args).Str("waitUntil");
        return string.Equals(w, "eager", StringComparison.OrdinalIgnoreCase)
            || string.Equals(w, "domcontentloaded", StringComparison.OrdinalIgnoreCase);
    }

    private sealed record NavigationOutcome(
        long BeforeId, string State, string ActualUrl, string Title, int Retries, int WaitedMs);

    private async Task<NavigationOutcome> NavigateWithThrottleAsync(
        BrowserTab tab, string url, int timeoutMs, bool stealthOn, CancellationToken ct)
    {
        string state = "";
        string actualUrl = "";
        string title = "";
        long beforeId = 0;
        int navRetries = 0;
        int navWaitedMs = 0;

        while (true)
        {
            beforeId = Owner._packetStore.MaxIssuedId;

            if (stealthOn)
            {
                await Owner.EnsureStealthAsync(tab, ct);
            }

            tab.LoadUrl(url);
            LogService.Info($"Agent 导航: {url}");

            // Wait for the load to settle, then read the authoritative state from the
            // page itself (location.href + document.title) rather than CefSharp's
            // asynchronously-updated tab properties.
            state = await WaitForLoadAsync(tab, timeoutMs, ct);
            (actualUrl, title) = await ReadPageStateAsync(tab, ct);

            // Determine the true result: chrome-error page => failure.
            if (string.IsNullOrEmpty(actualUrl) || actualUrl.StartsWith("chrome-error://", StringComparison.OrdinalIgnoreCase))
            {
                state = "failed";
                // P5：无论页面脚本是否可执行，都把 chrome-error 态同步给 LoginGuard，保证 agent.status 能探活
                Owner._loginGuard.Analyze(actualUrl, "");
            }
            else if (state != "timeout")
            {
                state = "complete";
            }

            // After navigation, analyze the page for login detection.
            try
            {
                await AnalyzeCurrentPageAsync(ct);
            }
            catch
            {
                // ignore analysis failures
            }

            if (!Owner._throttleEnabled || navRetries >= ThrottleMaxRetries)
            {
                break;
            }

            var navRespPkt = LatestMainFrameAfter(beforeId);
            string? navRetryAfter = navRespPkt?.ResponseHeaders?["Retry-After"];
            bool navThrottleHit = navRespPkt?.StatusCode is 429 or 503
                || !string.IsNullOrEmpty(navRetryAfter);
            if (!navThrottleHit)
            {
                Owner.ThrottleReset(TryHost(url));
                break;
            }

            Owner.ThrottleHit(TryHost(url));
            navRetries++;
            int w = Owner.ThrottleDelayMs(navRetries - 1, navRetryAfter);
            navWaitedMs += w;
            if (w > 0)
            {
                await Task.Delay(w, ct);
            }
        }

        return new NavigationOutcome(beforeId, state, actualUrl, title, navRetries, navWaitedMs);
    }

    /// <summary>T3：跨域跳转检测 + 登录态信号。</summary>
    private static (string RequestedHost, string FinalHost, bool RedirectedCrossHost) ResolveHosts(string url, string actualUrl)
    {
        string requestedHost = "";
        string finalHost = "";
        bool redirectedCrossHost = false;
        try
        {
            var requestedUri = new Uri(url, UriKind.Absolute);
            requestedHost = requestedUri.DnsSafeHost;
            if (!string.IsNullOrEmpty(actualUrl) && actualUrl.StartsWith("http", StringComparison.OrdinalIgnoreCase))
            {
                var finalUri = new Uri(actualUrl, UriKind.Absolute);
                finalHost = finalUri.DnsSafeHost;
                redirectedCrossHost = !string.Equals(requestedHost, finalHost, StringComparison.OrdinalIgnoreCase);
            }
        }
        catch
        {
            // ignore parse errors
        }

        return (requestedHost, finalHost, redirectedCrossHost);
    }

    /// <summary>
    /// S6：导航重定向链 —— 定位本次加载的最终主文档包，ResolveRedirectChain 按 hop ids 组链。
    /// 链解析失败不影响导航结果。
    /// </summary>
    private object? ResolveNavChain(PacketModel? navMainFrame, out bool chainCrossHost)
    {
        object? redirectChain = null;
        chainCrossHost = false;
        try
        {
            if (navMainFrame != null)
            {
                redirectChain = Owner.Owner.PacketSvc.ResolveRedirectChain(navMainFrame);
                if (redirectChain is List<object> entries)
                {
                    chainCrossHost = entries.Cast<dynamic>().Any(e => (bool)e.isCrossHost);
                }
            }
        }
        catch
        {
            // 链解析失败不影响导航结果
        }

        return redirectChain;
    }

    /// <summary>
    /// S10：主文档被 WAF 挑战且当前上下文 headlessLikelihood=high → 建议 stealth/sendInPage。
    /// hint 提示失败不影响导航结果。
    /// </summary>
    private async Task<string?> ProbeWafHintAsync(BrowserTab tab, PacketModel? navMainFrame, CancellationToken ct)
    {
        try
        {
            if (navMainFrame != null && navMainFrame.StatusCode is 403 or 503)
            {
                var (navBlockClass, _) = ClassifyBlock(navMainFrame.StatusCode, navMainFrame.ResponseHeaders, navMainFrame.ResponseBodyText);
                if (navBlockClass == "waf")
                {
                    var fp = await Owner.FingerProbeAsync(tab, ct);
                    if (fp.ok && HeadlessLikelihood(fp.webdriver, fp.stealth, fp.plugins, fp.ua) == "high")
                    {
                        return "导航得到 bot 挑战页且 headlessLikelihood=high，疑似被识别为 headless，建议 navigate 带 stealth:true 或改用 repeater.sendInPage";
                    }
                }
            }
        }
        catch
        {
            // hint 提示失败不影响导航结果
        }

        return null;
    }

    /// <summary>
    /// P5：死页检测（只增不改）——finalUrl/实际 URL 为 chrome-error://、chrome:// 或 about:blank
    /// （且请求目标不是它们），或 title 为空且 body 文本长度为 0 → 页面虽"导航完成"但已死。
    /// </summary>
    private async Task<bool> IsPageDeadAsync(BrowserTab tab, string url, string actualUrl, string title, CancellationToken ct)
    {
        string effective = string.IsNullOrEmpty(actualUrl) ? url : actualUrl;
        bool requestedChrome = url.StartsWith("chrome://", StringComparison.OrdinalIgnoreCase)
            || url.StartsWith("chrome-error://", StringComparison.OrdinalIgnoreCase);
        bool requestedBlank = url.StartsWith("about:blank", StringComparison.OrdinalIgnoreCase);
        bool urlDead = !string.IsNullOrEmpty(effective)
            && (effective.StartsWith("chrome-error://", StringComparison.OrdinalIgnoreCase)
                || (effective.StartsWith("chrome://", StringComparison.OrdinalIgnoreCase) && !requestedChrome)
                || (effective.StartsWith("about:blank", StringComparison.OrdinalIgnoreCase) && !requestedBlank));
        if (urlDead)
        {
            return true;
        }

        if (string.IsNullOrEmpty(title))
        {
            // title 为空才补测 body 文本长度（常规导航不加额外开销）
            try
            {
                string? lenRaw = await EvalScriptAsync(tab, "(document.body&&document.body.innerText||'').length", ct);
                if (lenRaw != null)
                {
                    return JsonNode.Parse(lenRaw)?.GetValue<int>() == 0;
                }
            }
            catch
            {
                // 检测失败不阻断导航结果
            }
        }

        return false;
    }

    /// <summary>Resolve the navigation URL and its timeout. A bare host or path gets
    /// the https:// scheme, and in eager-wait mode the default timeout drops to 5s
    /// (an explicit timeoutMs still wins).</summary>
    private static (string Url, int TimeoutMs) BuildNavRequest(JsonNode? args, string url)
    {
        if (string.IsNullOrEmpty(url))
        {
            throw new ArgumentException("url 不能为空");
        }

        if (!url.Contains("://") && !HasKnownScheme(url))
        {
            url = "https://" + url;
        }

        // Optional wait: how long to wait for the load to finish (default 15s).
        // O7(2026-10-14): eager 优先——waitUntil:"eager" 或 eager:true 时默认超时下压到 5s（仍可显式 timeoutMs 覆盖）。
        int timeoutMs = new RpcArgs(args).NullableInt("timeoutMs")
            ?? (IsEagerWait(args) ? 5000 : 15000);

        return (url, timeoutMs);
    }

    /// <summary>Post-navigation diagnostics: resolve the requested/final hosts and the
    /// cross-host redirect flag, build the cross-host hint (with the A-&gt;B-&gt;A chain
    /// variant) and the redirect chain, then fall back to the WAF probe when nothing
    /// else produced a hint. The hint is null when the navigation looks clean.</summary>
    private async Task<(string RequestedHost, string FinalHost, bool RedirectedCrossHost,
        string? Hint, object? RedirectChain)> BuildNavHintsAsync(
        BrowserTab tab, string url, string actualUrl, bool onLoginPage, long beforeId, CancellationToken ct)
    {
        // T3: 跨域跳转检测 + 登录态信号
        var (requestedHost, finalHost, redirectedCrossHost) = ResolveHosts(url, actualUrl);

        // O63: 本次导航的最终主文档包只查一次（原三处各自全量 Snapshot+OrderByDescending）。
        var navMainFrame = LatestMainFrameAfter(beforeId);

        var redirectChain = ResolveNavChain(navMainFrame, out bool chainCrossHost);

        string? hint = null;
        if ((redirectedCrossHost || chainCrossHost) && !onLoginPage)
        {
            hint = chainCrossHost && !redirectedCrossHost
                ? $"重定向链中存在跨主机跳转（A→B→A 类链）但首尾主机同为 {finalHost}，且未检出登录页，可能是登录态失效或风控跳转，建议先确认会话状态"
                : $"最终落在非请求主机 {finalHost} 且未检出登录页，可能是登录态失效或风控跳转，建议先确认会话状态";
        }

        if (hint == null)
        {
            hint = await ProbeWafHintAsync(tab, navMainFrame, ct);
        }

        return (requestedHost, finalHost, redirectedCrossHost, hint, redirectChain);
    }

    public async Task<object> NavigateAsync(JsonNode? args, CancellationToken ct)
    {
        string url = new RpcArgs(args).RequireString("url");
        var (navUrl, timeoutMs) = BuildNavRequest(args, url);
        url = navUrl;

        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        await Owner._navigateTo(ct);
        var tab = Owner.GetTab(args);
        if (tab == null)
        {
            throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        }

        // 2.7 导航预检：先 DNS+TCP 连通性探测，快速失败并分类错误语义（dns_fail/refused/transient_failure）
        await PrecheckReachableAsync(url, ct);

        // S6：记加载前最大包 id，之后据此圈定本次导航的主文档包与 3xx 跳
        // S9：全局退避 —— 主文档响应 429/503(或 Retry-After) 时按策略退避重试(最多 3 次,
        // 默认关,agent.setThrottle {enabled:true} 启用)
        // 同一个字段读两遍、两次严格度不同，会留出「stealthOn=false 但不清理注册」的空档：
        // 旧写法 stealthExplicitOff 走裸 TryGetValue<bool>，传 "false" 时不是「显式关」。
        // 一次解析同时喂两个判断。
        bool? stealth = new RpcArgs(args).NullableBool("stealth");
        bool stealthOn = stealth == true;
        bool stealthExplicitOff = stealth == false;
        if (stealthExplicitOff)
        {
            // S10: explicit stealth:false clears this tab's onNewDocument registration.
            await Owner.ClearStealthAsync(tab, ct);
        }

        var nav = await NavigateWithThrottleAsync(tab, url, timeoutMs, stealthOn, ct);
        long beforeId = nav.BeforeId;
        string state = nav.State;
        string actualUrl = nav.ActualUrl;
        string title = nav.Title;
        int navRetries = nav.Retries;
        int navWaitedMs = nav.WaitedMs;

        // T3: 跨域跳转检测 + 登录态信号
        bool onLoginPage = Owner._loginGuard.IsOnLoginPage;

        var (requestedHost, finalHost, redirectedCrossHost, hint, redirectChain) =
            await BuildNavHintsAsync(tab, url, actualUrl, onLoginPage, beforeId, ct).ConfigureAwait(false);

        bool pageDead = await IsPageDeadAsync(tab, url, actualUrl, title, ct);

        if (pageDead)
        {
            return new
            {
                ok = state != "failed",
                url,
                state,              // complete / timeout / failed
                title,
                finalUrl = actualUrl,
                redirectedCrossHost,
                requestedHost,
                finalHost,
                onLoginPage,
                redirectChain,
                throttled = navRetries > 0,
                retries = navRetries,
                waitedMs = navWaitedMs,
                hint,
                pageDead = true,
                warning = "页面加载失败或已崩溃（chrome-error），建议改用 networkidle 重试或检查网络/证书",
            };
        }

        return new
        {
            ok = state != "failed",
            url,
            state,              // complete / timeout / failed
            title,
            finalUrl = actualUrl,
            redirectedCrossHost,
            requestedHost,
            finalHost,
            onLoginPage,
            redirectChain,
            throttled = navRetries > 0,
            retries = navRetries,
            waitedMs = navWaitedMs,
            hint,
        };
    }


    // ===== C：domSearch — 按应用内 DOM 检索，只回命中片段（对齐 source.search / packet.search） =====

    public async Task<object> DomSearchAsync(JsonNode? args, CancellationToken ct)
    {
        string? keyword = new RpcArgs(args).Str("keyword");
        string? regex = new RpcArgs(args).Str("regex");
        if (string.IsNullOrEmpty(keyword) && string.IsNullOrEmpty(regex))
        {
            throw new ArgumentException("缺少 keyword  regex（二选一");
        }

        if (!string.IsNullOrEmpty(keyword) && !string.IsNullOrEmpty(regex))
        {
            throw new ArgumentException("keyword ?regex 二选一");
        }

        int maxHits = Math.Clamp((new RpcArgs(args).NullableInt("maxHits") ?? (10)), 1, 50);
        int contextLen = Math.Clamp((new RpcArgs(args).NullableInt("contextLen") ?? (120)), 16, 1000);
        string? root = new RpcArgs(args).Str("root");

        // 与 source.search/packet.search 对齐：keyword 走大小写不敏感字面量；regex 先在 C# 侧校验语法快速失败
        string reSource;
        if (!string.IsNullOrEmpty(regex))
        {
            try
            {
                _ = RegexCache.Get(regex, RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
            }
            catch (ArgumentException ex)
            {
                throw new ArgumentException($"regex 无效: {ex.Message}");
            }

            reSource = regex;
        }
        else
        {
            reSource = Regex.Escape(keyword!);
        }

        var tab = Owner.GetTab(args);
        if (tab == null)
        {
            throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        }

        string rootJson = JsonSerializer.Serialize(root); // O25: 提局部变量，同串复用
        string js =
            "(function(){" +
            "try{" +
            "var rootEl=document;" +
            "if(" + rootJson + "){rootEl=document.querySelector(" + rootJson + ");" +
            "if(!rootEl){return JSON.stringify({url:location.href,title:document.title,count:0,hits:[],truncated:true,rootMissing:true});}}" +
            "var html=(rootEl===document?document.documentElement:rootEl).outerHTML;" +
            "var truncated=false;" +
            "if(html.length>500000){html=html.substring(0,500000);truncated=true;}" +
            "var re=new RegExp(" + JsonSerializer.Serialize(reSource) + ",'gi');" +
            "var hits=[],count=0,m;" +
            "while((m=re.exec(html))!==null){" +
            "count++;" +
            "if(hits.length<" + maxHits + "){" +
            "var s=Math.max(0,m.index-Math.floor(" + contextLen + "/2));" +
            "var e=Math.min(html.length,m.index+m[0].length+Math.ceil(" + contextLen + "/2));" +
            "var ctx=html.substring(s,e).replace(/\\s+/g,' ');" +
            "hits.push({snippet:m[0].substring(0,200),context:ctx.length>" + contextLen + "?ctx.substring(0," + contextLen + "):ctx});" +
            "}" +
            "if(m[0].length===0){re.lastIndex++;}" +
            "if(count>=5000){truncated=true;break;}" +
            "}" +
            "if(count>hits.length){truncated=true;}" +
            "return JSON.stringify({url:location.href,title:document.title,count:count,hits:hits,truncated:truncated});" +
            "}catch(ex){return JSON.stringify({url:(location&&location.href)||'',title:(document&&document.title)||'',count:0,hits:[],truncated:false,error:String(ex)});}" +
            "})();";

        string? raw = await EvalScriptAsync(tab, js, ct);
        if (raw == null)
        {
            throw new InvalidOperationException("domSearch 执行失败");
        }

        return JsonNode.Parse(raw) ?? throw new InvalidOperationException("domSearch 返回解析失败");
    }

    // ===== D：navigateAndCapture — 导航 + 静默捕获窗口，一跳回命中包摘要 =====

    /// <summary>O63: 只物化 id&gt;beforeId 的主文档非跳转包并取最新一个——用 O48 的增量快照
    /// 替代全量 Snapshot()+OrderByDescending（导航是最高频操作，快照还持 _gate 与捕获线程争锁）。</summary>
    private PacketModel? LatestMainFrameAfter(long beforeId)
    {
        var newer = Owner._packetStore.SnapshotNewerThan(beforeId, null);
        PacketModel? latest = null;
        foreach (var pkt in newer)
        {
            if (pkt.IsRedirectHop || pkt.ResourceType != "MainFrame")
            {
                continue;
            }

            if (latest == null || pkt.Id > latest.Id)
            {
                latest = pkt;
            }
        }

        return latest;
    }

    public async Task<object> NavigateAndCaptureAsync(JsonNode? args, CancellationToken ct)
    {
        long beforeId = Owner._packetStore.MaxIssuedId; // O27: 已签发最大 id（单调、含已淘汰），免全量 Snapshot 求 Max
        var nav = await NavigateAsync(args, ct);

        // 静默窗口：导航完成后给 XHR/JSONP 留出的抓包时间（默认 800ms）。
        int waitMs = Math.Clamp((new RpcArgs(args).NullableInt("waitMs") ?? (800)), 0, 10_000);
        if (waitMs > 0)
        {
            await Task.Delay(waitMs, ct);
        }

        string? filter = new RpcArgs(args).Str("filter");
        int maxPackets = Math.Clamp((new RpcArgs(args).NullableInt("maxPackets") ?? (20)), 1, 100);
        // O48: 按 id 下界在 store 锁内直接物化增量包，避免 Snapshot 全量 ToArray（最多 1500）后二次过滤。
        var newPackets = Owner._packetStore.SnapshotNewerThan(beforeId, filter);
        int matchedCount = newPackets.Count;
        var briefs = newPackets.Take(maxPackets).Select(p => new
        {
            id = p.Id,
            method = p.Method,
            url = p.Url,
            status = p.StatusCode,
            reqLen = p.RequestBody?.Length ?? 0,
            respLen = p.ResponseBody?.Length ?? 0,
        }).ToList();

        // O43: SerializeToNode 直出节点，去掉 Parse(Serialize()) 的字符串中间体（逐字段等价）。
        var navNode = JsonSerializer.SerializeToNode(nav)!;
        var capResp = new JsonObject
        {
            ["ok"] = navNode["ok"]?.GetValue<bool>() ?? false,
            ["finalUrl"] = navNode["finalUrl"]?.GetValue<string>() ?? "",
            ["state"] = navNode["state"]?.GetValue<string>() ?? "",
            ["title"] = navNode["title"]?.GetValue<string>() ?? "",
            ["redirectedCrossHost"] = navNode["redirectedCrossHost"]?.GetValue<bool>() ?? false,
            ["newPacketCount"] = matchedCount,
            ["matched"] = JsonSerializer.SerializeToNode(new { count = matchedCount, packets = briefs }),
        };
        // P5：navigate 判死时同步透传 pageDead/warning（正常页面不出现该键）
        if (navNode["pageDead"] != null)
        {
            capResp["pageDead"] = navNode["pageDead"]!.DeepClone();
            capResp["warning"] = navNode["warning"]?.DeepClone();
        }

        return capResp;
    }

    /// <summary>Step 1: parse url into host + port (defaulting 80/443). Returns false when the
    /// url is unusable, in which case navigation proceeds without a precheck.</summary>
    private static bool TryParseTarget(string url, out string host, out int port)
    {
        host = "";
        port = 0;
        try
        {
            var uri = new Uri(url, UriKind.Absolute);
            host = uri.DnsSafeHost;
            port = uri.Port;
            if (port == -1)
            {
                port = uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) ? 443 : 80;
            }
        }
        catch
        {
            return false;
        }

        return !string.IsNullOrEmpty(host);
    }

    /// <summary>Step 2: resolve addresses (a literal IP skips DNS), classify dns_fail, and
    /// best-effort query the CNAME so dns_fail still carries "what did it ever resolve to".</summary>
    private static async Task<(System.Net.IPAddress[] Addrs, bool Literal, string? Cname)> ResolveAddressesAsync(
        string host, int port, CancellationToken ct)
    {
        System.Net.IPAddress[] addrs;
        bool literal = System.Net.IPAddress.TryParse(host, out var literalAddr);
        string? cname = null;
        if (literal)
        {
            addrs = new[] { literalAddr! };
        }
        else
        {
            try
            {
                addrs = await System.Net.Dns.GetHostAddressesAsync(host).WaitAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (SocketException sx)
            {
                throw new RpcException(
                    "TARGET_UNREACHABLE",
                    $"主机不可达: {host}:{port}（DNS 解析失败: {sx.SocketErrorCode}）",
                    "DNS 解析失败（NXDOMAIN/无记录）：重试无用，请核对域名拼写与解析记录。注意连接超时是另一类错误（TARGET_TIMEOUT），可能是瞬时失败应重试",
                    "browser.navigate",
                    diagnostics: new { dnsResolved = false, dnsCname = (string?)null, verdict = "dns_fail", attempts = Array.Empty<object>() },
                    jsonRpcCode: -32602);
            }

            if (addrs.Length == 0)
            {
                throw new RpcException(
                    "TARGET_UNREACHABLE",
                    $"主机不可达: {host}:{port}（DNS 返回 0 条记录）",
                    "DNS 解析返回空：重试无用，请核对域名拼写与解析记录。注意连接超时是另一类错误（TARGET_TIMEOUT），可能是瞬时失败应重试",
                    "browser.navigate",
                    diagnostics: new { dnsResolved = false, dnsCname = (string?)null, verdict = "dns_fail", attempts = Array.Empty<object>() },
                    jsonRpcCode: -32602);
            }

            cname = await TryQueryCnameAsync(host, ct).ConfigureAwait(false);
        }

        return (addrs, literal, cname);
    }

    /// <summary>Step 3: build the TCP probe sequence -- preferred family first, one opposite
    /// family if available, then padded with repeats up to 3 attempts.</summary>
    private static List<System.Net.IPAddress> BuildProbeSequence(System.Net.IPAddress[] addrs)
    {
        var preferred = addrs.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).ToList();
        var seq = new List<System.Net.IPAddress> { preferred[0] };
        var otherFamily = preferred.FirstOrDefault(a => a.AddressFamily != seq[0].AddressFamily);
        if (otherFamily != null)
        {
            seq.Add(otherFamily);
        }
        while (seq.Count < 3)
        {
            seq.Add(preferred[0]);
        }

        return seq;
    }

    /// <summary>Step 4: try each address in turn. Returns null on the first successful connect,
    /// true when the port explicitly refused (fatal), false for timeouts / other errors (retryable).</summary>
    private static async Task<bool?> TryConnectAsync(
        List<System.Net.IPAddress> seq, int port, List<object> attempts, CancellationToken ct)
    {
        bool refused = false;
        for (int i = 0; i < seq.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var addr = seq[i];
            string family = addr.AddressFamily == AddressFamily.InterNetwork ? "ipv4" : "ipv6";
            var sw = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                using var client = new TcpClient(addr.AddressFamily);
                await client.ConnectAsync(addr, port).WaitAsync(TimeSpan.FromMilliseconds(1500), ct).ConfigureAwait(false);
                sw.Stop();
                attempts.Add(new { n = i + 1, family, ms = sw.ElapsedMilliseconds, ok = true });
                return null;
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (TimeoutException)
            {
                sw.Stop();
                attempts.Add(new { n = i + 1, family, ms = sw.ElapsedMilliseconds, err = "timeout" });
            }
            catch (SocketException sx) when (sx.SocketErrorCode == SocketError.ConnectionRefused)
            {
                sw.Stop();
                attempts.Add(new { n = i + 1, family, ms = sw.ElapsedMilliseconds, err = "refused" });
                refused = true;
                break;
            }
            catch (Exception ex)
            {
                sw.Stop();
                attempts.Add(new { n = i + 1, family, ms = sw.ElapsedMilliseconds, err = ex.Message });
            }

            if (i < seq.Count - 1)
            {
                await Task.Delay(500, ct).ConfigureAwait(false);
            }
        }

        return refused;
    }

    // 2.7 导航预检（2026-10 加固）：DNS 解析 + 最多 3 次 TCP 连接尝试（500ms 间隔, ipv4/ipv6 轮换），
    // 失败分类：dns_fail=解析失败不可重试 / refused=端口拒绝不可重试 / transient_failure=超时类应重试。

    private static async Task PrecheckReachableAsync(string url, CancellationToken ct)
    {
        if (!TryParseTarget(url, out var host, out var port))
        {
            return;
        }

        var (addrs, literal, cname) = await ResolveAddressesAsync(host, port, ct).ConfigureAwait(false);
        var seq = BuildProbeSequence(addrs);
        var attempts = new List<object>();
        bool? outcome = await TryConnectAsync(seq, port, attempts, ct).ConfigureAwait(false);
        if (outcome == null)
        {
            return;
        }

        bool refused = outcome == true;
        var diagnostics = new { dnsResolved = !literal, dnsCname = cname, verdict = refused ? "refused" : "transient_failure", attempts };
        if (refused)
        {
            throw new RpcException(
                "TARGET_UNREACHABLE",
                $"主机不可达: {host}:{port}（连接被明确拒绝 refused）",
                "端口明确拒绝连接：目标在线但该端口未开放服务，这不是超时，重试无用",
                "browser.navigate",
                diagnostics: diagnostics,
                jsonRpcCode: -32602);
        }

        throw new RpcException(
            "TARGET_TIMEOUT",
            $"连接超时: {host}:{port}（{attempts.Count} 次尝试均失败）",
            "连接超时很可能瞬时失败（CDN 冷启动/网络抖动）：建议间隔后重试 2-3 次再决定资产状态，不要据此标暂弃；见 error.data.diagnostics.attempts 各次耗时",
            "browser.navigate",
            diagnostics: diagnostics,
            data: new { deprecatedCode = "TARGET_UNREACHABLE" },
            jsonRpcCode: -32602);
    }

    // CNAME 查询（best-effort, UDP 800ms/服务器, 失败回 null）：给 dns_fail 场景补"曾解析到什么"证据

    internal static int BackoffDelayMs(int attempt)
    {
        int baseMs = 250;
        int cap = 8000;
        long delay = baseMs * (1L << Math.Min(Math.Max(attempt, 1), 5));
        delay = Math.Min(delay, cap);
        delay += Random.Shared.Next(0, (int)(delay * 0.3) + 1);
        return (int)Math.Min(delay, cap);
    }


    private static bool HasKnownScheme(string url)
    {
        // 匹配 scheme: 前缀（data:, javascript:, about:, file:, blob: 等，不含 "://"）
        int colon = url.IndexOf(':');
        if (colon <= 0 || colon > 20) return false;
        for (int i = 0; i < colon; i++)
        {
            char c = url[i];
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'));
            if (!ok) return false;
        }
        return true;
    }

    internal async Task CloseCascaderPanels(BrowserTab tab, CancellationToken ct)
    {
        // 1) 把焦点移开 + 派发 mousedown/mouseup/click 触发 Ant outside-click 收起
        await EvalScriptAsync(tab, @"(function(){
  var a=document.activeElement; if(a && a.blur) a.blur();
  ['mousedown','mouseup','click'].forEach(function(t){
    document.body.dispatchEvent(new MouseEvent(t,{bubbles:true}));
  });
  return 'CLOSED';
})();", ct);

        // 2) 轮询直到所有 .ant-cascader-menus 为 display:none（最多 10×200ms）。
        for (int i = 0; i < 10; i++)
        {
            await Task.Delay(200, ct);
            var r = await EvalScriptAsync(tab, @"(function(){
  var vis = Array.from(document.querySelectorAll('.ant-cascader-menus'))
    .filter(function(m){ return getComputedStyle(m).display !== 'none'; });
  return JSON.stringify({visible: vis.length});
})();", ct);
            if (r != null && JsonNode.Parse(r)?["visible"]?.GetValue<int>() == 0) return;
        }

        // 3) 兜底：对 focused 态的 picker 派发 Escape
        await EvalScriptAsync(tab, @"(function(){
  var inps = Array.from(document.querySelectorAll('input.ant-cascader-input'));
  inps.forEach(function(el){
    var wrap = el.closest('.ant-cascader-picker');
    if (wrap && wrap.className.indexOf('ant-cascader-picker-focused') >= 0) {
      el.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',keyCode:27,bubbles:true}));
    }
  });
  return 'ESC';
})();", ct);
        await Task.Delay(300, ct);
    }

    public async Task<object> RenderHtmlAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        string? html = new RpcArgs(args).Str("html");
        if (html == null && new RpcArgs(args).NullableLong("packetId") is long pid)
        {
            var p = Owner._packetStore.GetById(pid) ?? throw RpcException.NotFound($"未找到数据包 {pid}", "packetId");
            html = p.ResponseBodyText;
        }

        if (string.IsNullOrEmpty(html))
        {
            throw new ArgumentException("缺少 html ?packetId");
        }

        string dataUrl = "data:text/html;charset=utf-8;base64," +
                         Convert.ToBase64String(Encoding.UTF8.GetBytes(html));
        await CefHost.Instance.RunOnCefThreadAsync(() =>
        {
            tab.LoadUrl(dataUrl);
            return 0;
        });
        LogService.Info("Agent 渲染响应为页面预");
        return new { ok = true, url = dataUrl.Substring(0, Math.Min(dataUrl.Length, 80)) + "..." };
    }

    // ===== Macro / dynamic-token correlation engine =====

    public async Task<object> WaitForSelectorAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        string selector = new RpcArgs(args).RequireString("selector");
        int timeoutMs = (new RpcArgs(args).NullableInt("timeoutMs") ?? (5000));
        bool visible = (new RpcArgs(args).NullableBool("visible") ?? (false));
        string selJson = JsonSerializer.Serialize(selector);
        string check = visible
            ? $"!document.querySelector({selJson}) ? false : (function(){{var el=document.querySelector({selJson});return !!(el.offsetWidth||el.offsetHeight||el.getClientRects().length);}})()"
            : $"!!document.querySelector({selJson})";

        var sw = System.Diagnostics.Stopwatch.StartNew();
        bool found = false;
        while (sw.ElapsedMilliseconds < timeoutMs)
        {
            ct.ThrowIfCancellationRequested();
            string? r = await EvalScriptAsync(tab, $"JSON.stringify({check})", ct);
            if (r == "true")
            {
                found = true;
                break;
            }

            await Task.Delay(150, ct);
        }

        return new { found, elapsedMs = sw.ElapsedMilliseconds, selector };
    }

    public async Task<object> WaitForNetworkIdleAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        int idleMs = (new RpcArgs(args).NullableInt("idleMs") ?? (500));
        int timeoutMs = (new RpcArgs(args).NullableInt("timeoutMs") ?? (15000));

        var client = await Owner.GetDevToolsAsync(tab, ct);
        await client.Network.EnableAsync();

        int inFlight = 0;
        int total = 0;
        long lastZero = -1;
        var gate = new object();
        EventHandler<CefSharp.DevTools.Network.RequestWillBeSentEventArgs> onReq =
            (s, e) => { lock (gate) { inFlight++; total++; } };
        EventHandler<CefSharp.DevTools.Network.LoadingFinishedEventArgs> onFin =
            (s, e) => { lock (gate) { if (inFlight > 0) inFlight--; } };
        EventHandler<CefSharp.DevTools.Network.LoadingFailedEventArgs> onFail =
            (s, e) => { lock (gate) { if (inFlight > 0) inFlight--; } };

        client.Network.RequestWillBeSent += onReq;
        client.Network.LoadingFinished += onFin;
        client.Network.LoadingFailed += onFail;

        bool idle = false;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                await Task.Delay(100, ct);
                int cur;
                lock (gate)
                {
                    cur = inFlight;
                }

                if (cur == 0)
                {
                    if (lastZero < 0)
                    {
                        lastZero = sw.ElapsedMilliseconds;
                    }
                    else if (sw.ElapsedMilliseconds - lastZero >= idleMs)
                    {
                        idle = true;
                        break;
                    }
                }
                else
                {
                    lastZero = -1;
                }
            }
        }
        finally
        {
            client.Network.RequestWillBeSent -= onReq;
            client.Network.LoadingFinished -= onFin;
            client.Network.LoadingFailed -= onFail;
        }

        return new { idle, waitedMs = sw.ElapsedMilliseconds, requests = total };
    }

    // ===== 限流探测 / 不变量断言 =====

}
