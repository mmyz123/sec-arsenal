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
    private static async Task<(string url, string title)> ReadPageStateAsync(BrowserTab tab, CancellationToken ct)
    {
        const string script = "JSON.stringify({url: location.href, title: document.title})";
        try
        {
            var json = await EvalScriptAsync(tab, script, ct);
            if (json != null)
            {
                var node = JsonNode.Parse(json);
                return (
                    node?["url"]?.GetValue<string>() ?? "",
                    node?["title"]?.GetValue<string>() ?? "");
            }
        }
        catch
        {
            // fall through
        }

        // Fallback to tab properties if JS evaluation fails.
        return CefHost.Instance.RunOnCefThread(() => (tab.Address, tab.Title));
    }

    private static async Task<string> WaitForLoadAsync(BrowserTab tab, int timeoutMs, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);

        // LoadUrl 后 CEF 异步提交导航：IsLoading 可能尚未置位，此时不能直接判 complete
        //（否则读到上一页 URL 的假 complete）。先等导航启动（loading 置位或 URL 变化），
        // 启动等待最多 1s 且不超出总超时。
        string startUrl = CefHost.Instance.RunOnCefThread(() => tab.Address ?? "");
        var startupDeadline = DateTime.UtcNow.AddMilliseconds(Math.Min(1000, timeoutMs));
        while (DateTime.UtcNow < startupDeadline && DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            bool started = CefHost.Instance.RunOnCefThread(() => tab.IsLoading);
            if (!started)
            {
                string cur = CefHost.Instance.RunOnCefThread(() => tab.Address ?? "");
                started = !string.IsNullOrEmpty(startUrl) && !string.Equals(cur, startUrl, StringComparison.OrdinalIgnoreCase);
            }

            if (started)
            {
                break;
            }

            await Task.Delay(100, ct);
        }

        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();

            bool loading = CefHost.Instance.RunOnCefThread(() => tab.IsLoading);

            if (!loading)
            {
                // Wait a brief moment for frame/title to settle after load ends.
                await Task.Delay(300, ct);
                return "complete";
            }

            await Task.Delay(200, ct);
        }

        bool stillLoading = CefHost.Instance.RunOnCefThread(() => tab.IsLoading);
        return stillLoading ? "timeout" : "complete";
    }

    private async Task AnalyzeCurrentPageAsync(CancellationToken ct)
    {
        var tab = Owner._currentTab();
        if (tab == null)
        {
            return;
        }

        const string script = @"JSON.stringify({
  url: location.href,
  text: (document.body? document.body.innerText:'').slice(0,4000),
  hasPassword: !!document.querySelector('input[type=password]')
})";
        var json = await EvalScriptAsync(tab, script, ct);
        if (json == null)
        {
            return;
        }

        try
        {
            var node = JsonNode.Parse(json);
            string url = node?["url"]?.GetValue<string>() ?? "";
            string text = node?["text"]?.GetValue<string>() ?? "";
            bool hasPassword = node?["hasPassword"]?.GetValue<bool>() ?? false;
            Owner._loginGuard.Analyze(url, text, hasPassword);
        }
        catch
        {
            // ignore parse errors
        }
    }

    // O5(2026-10-14): getDom 变更缓存（opt-in useCache:true）；导航/换 tab 即失效。
    private readonly System.Collections.Concurrent.ConcurrentDictionary<int, (string Key, object Result, DateTime At)> _domCache = new();

    /// <summary>Build the page-side DOM extraction script for the requested scope (root
    /// selector, which of inputs/links/text to include) and text limit.</summary>
    private static string BuildDomScript(string? root, JsonArray? pick, int textMax, bool pIn, bool pLi, bool pTx)
    {
        string rootLit = root == null ? "null" : JsonSerializer.Serialize(root);

        string script = @"
(function(){
  var rootSel = " + rootLit + @";
  var scope = rootSel ? document.querySelector(rootSel) : document;
  if (!scope) scope = document;
  var mkSel = function(el){
    var s='';
    if(el.id) s = '#'+el.id;
    else if(el.name) s = el.tagName.toLowerCase()+'[name='+JSON.stringify(el.name)+']';
    else if(el.placeholder) s = el.tagName.toLowerCase()+'[placeholder='+JSON.stringify(el.placeholder)+']';
    else s = el.tagName.toLowerCase();
    return s;
  };
  var inputs = Array.from(scope.querySelectorAll('input,select,textarea')).slice(0,100).map(function(el){
    return { tag: el.tagName, type: el.type||'', name: el.name||'', id: el.id||'', placeholder: el.placeholder||'', value: (el.value||'').slice(0,200), visible: !!(el.offsetWidth||el.offsetHeight), recommendedSelector: mkSel(el) };
  });
  var textLimit = " + textMax.ToString(System.Globalization.CultureInfo.InvariantCulture) + @";
  var txt = '';
  try { txt = (scope.innerText || (scope.body ? scope.body.innerText : '')); } catch(e) { txt=''; }
  txt = (txt||'').slice(0, textLimit);
  var links = Array.from(scope.querySelectorAll('a')).slice(0,50).map(function(a){return {text:(a.innerText||'').trim().slice(0,60), href:a.href}});
  var ae = document.activeElement;
  var out = { url: location.href, title: document.title };
  " + (pIn ? "out.inputs = inputs;" : "out.inputs = null;") + @"
  " + (pLi ? "out.links = links;" : "out.links = null;") + @"
  " + (pTx ? "out.text = txt;" : "out.text = null;") + @"
  var active = ae ? {tag: ae.tagName, name: ae.name||'', id: ae.id||'', type: ae.type||''} : null;
  out.activeElement = active;
  return JSON.stringify(out);
})();";
        return script;
    }

    /// <summary>Evaluate the script, retrying up to 20 times with a 500ms backoff while it
    /// returns null (page still loading) or throws. Returns the JSON, or the last failure.</summary>
    private static async Task<(string? Json, Exception? LastError)> TryEvalWithRetriesAsync(
        BrowserTab tab, string script, CancellationToken ct)
    {
        string? json = null;
        Exception? lastError = null;
        for (int attempt = 0; attempt < 20; attempt++)
        {
            try
            {
                json = await EvalScriptAsync(tab, script, ct);
                if (json != null)
                {
                    break;
                }
            }
            catch (Exception ex)
            {
                lastError = ex;
            }

            await Task.Delay(500, ct);
        }

        return (json, lastError);
    }

    /// <summary>Parse the payload and feed the login guard: url, page text and whether any
    /// input is a password field. Returns the parsed DOM.</summary>
    private JsonNode? ParseDom(string json)
    {
        var dom = JsonNode.Parse(json);
        string url = dom?["url"]?.GetValue<string>() ?? "";
        string text = dom?["text"]?.GetValue<string>() ?? "";
        bool hasPassword = false;
        if (dom?["inputs"] is JsonArray inputs)
        {
            hasPassword = inputs.Any(i =>
                string.Equals(i?["type"]?.GetValue<string>(), "password", StringComparison.OrdinalIgnoreCase));
        }

        Owner._loginGuard.Analyze(url, text, hasPassword);
        return dom;
    }

    public async Task<object> GetDomAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = Owner.GetTab(args);
        if (tab == null)
        {
            throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        }

        // O3 范围裁剪
        string? root = new RpcArgs(args).Str("root");
        var pick = args?["pick"] as JsonArray;
        int textMax = Math.Clamp((new RpcArgs(args).NullableInt("textMaxLen") ?? ((Economy.Enabled ? 2000 : 20000))), 0, 200000);
        bool pIn = pick == null || pick.Any(p => string.Equals(p?.GetValue<string>(), "inputs", StringComparison.OrdinalIgnoreCase));
        bool pLi = pick == null || pick.Any(p => string.Equals(p?.GetValue<string>(), "links", StringComparison.OrdinalIgnoreCase));
        bool pTx = pick == null || pick.Any(p => string.Equals(p?.GetValue<string>(), "text", StringComparison.OrdinalIgnoreCase));

        // O5: useCache:true 时，同 tab+同参数+地址未变(±1.5s TTL)直接回缓存
        bool useCache = (new RpcArgs(args).NullableBool("useCache") ?? (false));
        string cacheKey = ""; // O33: 仅 useCache 时才构建（默认 false 的热路径零分配）
        if (useCache)
        {
            cacheKey = $"{root}|{(pick == null ? "*" : string.Join(",", pick.Select(p => p?.GetValue<string>())))}|{textMax}|{pIn}|{pLi}|{pTx}|{tab.Id}";
            if (_domCache.TryGetValue(tab.Id, out var hit)
                && hit.Key == cacheKey && (DateTime.UtcNow - hit.At).TotalMilliseconds < 1500)
            {
                return hit.Result;
            }
        }

        string script = BuildDomScript(root, pick, textMax, pIn, pLi, pTx);

        var (json, lastError) = await TryEvalWithRetriesAsync(tab, script, ct).ConfigureAwait(false);
        if (json == null)
        {
            throw RpcException.State(lastError?.Message ?? "无法获取 DOM（页面可能过大或尚未加载完成）",
            "页面未加载完成或 DOM 过大：稍后重试，或缩小操作范围（指定 selector）");
        }

        var dom = ParseDom(json);

        if (useCache)
        {
            _domCache[tab.Id] = (cacheKey, dom!, DateTime.UtcNow);
        }

        return dom!;
    }

    // ===== 2.4 结构化提取 =====

    /// <summary>source.extract: 对捕获的源码文件应用一组正则，提取命中（支持命名分组捕获）</summary>
    public object SourceExtractAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        string path = new RpcArgs(args).RequireString("path");
        string? content = Owner._sources.ReadFile(path);
        if (content == null)
        {
            throw RpcException.NotFound(
                $"未找到源码文件 {path}。请 navigate 让页面产生请求（源码来自捕获 HTTP 响应体），再 source.tree 查看可用路径", "path");
        }

        var patterns = args?["patterns"] as JsonArray ?? throw new ArgumentException("缺少 patterns（正则数组，元素 {name,pattern}）");
        int maxPer = Math.Clamp((new RpcArgs(args).NullableInt("maxPerPattern") ?? (20)), 1, 500);

        var results = new List<object>();
        foreach (var p in patterns)
        {
            string name = p?["name"]?.GetValue<string>() ?? "";
            string? pat = p?["pattern"]?.GetValue<string>();
            if (string.IsNullOrWhiteSpace(pat))
            {
                results.Add(new { name, error = "?pattern", count = 0, matches = Array.Empty<string>() });
                continue;
            }

            Regex re;
            try
            {
                re = RegexCache.Get(pat, RegexOptions.Singleline | RegexOptions.IgnoreCase);
            }
            catch (Exception ex)
            {
                results.Add(new { name, error = ex.Message, count = 0, matches = Array.Empty<string>() });
                continue;
            }

            var ms = re.Matches(content).Cast<Match>().Take(maxPer)
                .Select(m => m.Groups.Count > 1 ? m.Groups[1].Value : m.Value).ToList();
            results.Add(new { name, pattern = pat, count = ms.Count, matches = ms });
        }

        return new { path, sourceLen = content.Length, patterns = results };
    }

    /// <summary>browser.extract: 用 CSS 选择器从页面提取结构化字段（text 或属性），自动节省 token。</summary>
    public async Task<object> BrowserExtractAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = Owner._currentTab();
        if (tab == null)
        {
            throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        }

        var fields = args?["fields"] as JsonArray;
        int defaultMax = Economy.Enabled ? 512 : 4000;

        var fieldList = new List<object>();
        if (fields != null)
        {
            foreach (var f in fields)
            {
                string name = f?["name"]?.GetValue<string>() ?? "";
                string? sel = f?["selector"]?.GetValue<string>();
                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(sel))
                {
                    continue;
                }

                string attr = f?["attr"]?.GetValue<string>() ?? "";
                int maxLen = f?["maxLen"]?.GetValue<int>() ?? defaultMax;
                fieldList.Add(new { name, selector = sel, attr, maxLen });
            }
        }
        else
        {
            fieldList.Add(new { name = "text", selector = "body", attr = "", maxLen = defaultMax });
        }

        string fieldsLit = JsonSerializer.Serialize(fieldList);
        string script = @"(function(){
  var fields = " + fieldsLit + @";
  var out = {};
  for (var i=0;i<fields.length;i++){
    var f = fields[i];
    var el = null;
    try { el = document.querySelector(f.selector); } catch(e){ el=null; }
    var v = null;
    if (el){ v = f.attr ? el.getAttribute(f.attr) : (el.textContent||el.innerText||''); }
    if (typeof v === 'string' && f.maxLen && v.length > f.maxLen) v = v.slice(0, f.maxLen);
    out[f.name] = v;
  }
  return JSON.stringify({url: location.href, title: document.title, extracted: out});
})();";

        string? json = await EvalScriptAsync(tab, script, ct);
        if (json == null)
        {
            throw new InvalidOperationException("无法提取页面字段");
        }

        return JsonNode.Parse(json)!;
    }

    /// <summary>
    /// Captures a PNG screenshot of the current page via the DevTools protocol.
    /// Supports fullPage, selector, clip, and chrome parameters.
    /// Returns base64-encoded PNG bytes or saved file path.
    /// </summary>
}
