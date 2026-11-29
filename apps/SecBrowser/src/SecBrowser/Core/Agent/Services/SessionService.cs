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

internal sealed partial class SessionService
{
    /// <summary>C 阶层：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal SessionService(AgentActions owner) => Owner = new AgentContext(owner);

    private static object ToCookieDto(CefSharp.Cookie c) => new
    {
        domain = c.Domain,
        name = c.Name,
        value = c.Value,
        path = c.Path,
        secure = c.Secure,
        httpOnly = c.HttpOnly,
        expires = c.Expires?.ToString("o"),
        sameSite = c.SameSite.ToString(),
    };

    // A：economy →value →"<len:N>" 占位（保留全部属性字段，仅隐藏真值）。
    private static object StripCookieDto(CefSharp.Cookie c) => new
    {
        domain = c.Domain,
        name = c.Name,
        value = "<len:" + (c.Value?.Length ?? 0) + ">",
        path = c.Path,
        secure = c.Secure,
        httpOnly = c.HttpOnly,
        expires = c.Expires?.ToString("o"),
        sameSite = c.SameSite.ToString(),
    };

    public async Task<object> CookieList(JsonNode? args, CancellationToken ct)
    {
        string? domain = new RpcArgs(args).Str("domain");
        bool includeValue = (new RpcArgs(args).NullableBool("includeValue") ?? (false));
        var cookies = await Owner.GetAllCookiesAsync(domain, ct);
        // A：economy + stripCookieValues 下回占位，includeValue:true 取真值；economy 关闭保持全量（旧行为）。
        bool strip = Economy.Enabled && Economy.StripCookieValues && !includeValue;
        return new { count = cookies.Count, cookies = cookies.Select(c => strip ? StripCookieDto(c) : ToCookieDto(c)) };
    }

    public async Task<object> CookieSet(JsonNode? args, CancellationToken ct)
    {
        string? domain = new RpcArgs(args).RequireString("domain");
        string? name = new RpcArgs(args).RequireString("name");
        string? value = (new RpcArgs(args).Str("value") ?? (""));
        string path = (new RpcArgs(args).Str("path") ?? ("/"));
        bool secure = (new RpcArgs(args).NullableBool("secure") ?? (false));
        bool httpOnly = (new RpcArgs(args).NullableBool("httpOnly") ?? (false));
        DateTime? exp = null;
        var expStr = new RpcArgs(args).Str("expires");
        if (!string.IsNullOrEmpty(expStr) && DateTime.TryParse(expStr, out var dt))
        {
            exp = dt;
        }

        bool ok = await CefHost.Instance.RunOnCefThreadAsync(() =>
        {
            var cookie = new CefSharp.Cookie
            {
                Domain = domain,
                Name = name,
                Value = value,
                Path = path,
                Secure = secure,
                HttpOnly = httpOnly,
            };
            if (exp.HasValue)
            {
                cookie.Expires = exp.Value;
            }

            return CefSharp.Cef.GetGlobalCookieManager().SetCookie("https://" + domain.TrimStart('.'), cookie);
        });

        return new { ok, domain, name };
    }

    public async Task<object> CookieDelete(JsonNode? args, CancellationToken ct)
    {
        string? domain = new RpcArgs(args).RequireString("domain");
        string? name = new RpcArgs(args).Str("name");
        string url = "https://" + domain.TrimStart('.');
        await CefHost.Instance.RunOnCefThreadAsync(() =>
        {
            var cm = CefSharp.Cef.GetGlobalCookieManager();
            cm.DeleteCookies(url, name ?? "");
            return 0;
        });

        return new { ok = true };
    }

    public async Task<object> CookieImport(JsonNode? args, CancellationToken ct)
    {
        if (args?["cookies"] is not JsonArray arr)
        {
            throw new ArgumentException("缺少 cookies 数组");
        }

        var items = ParseCookieItems(arr);

        int imported = await CefHost.Instance.RunOnCefThreadAsync(() =>
        {
            var cm = CefSharp.Cef.GetGlobalCookieManager();
            int n = 0;
            foreach (var it in items)
            {
                var cookie = new CefSharp.Cookie
                {
                    Domain = it.domain,
                    Name = it.name,
                    Value = it.value,
                    Path = it.path,
                    Secure = it.secure,
                    HttpOnly = it.httpOnly,
                };
                if (it.exp.HasValue)
                {
                    cookie.Expires = it.exp.Value;
                }

                if (cm.SetCookie("https://" + it.domain.TrimStart('.'), cookie))
                {
                    n++;
                }
            }

            return n;
        });

        return new { ok = true, imported };
    }

    private async Task<string?> EvalCurrentAsync(string script, CancellationToken ct)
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

        return await EvalScriptAsync(tab, script, ct);
    }

    private static string StoreVar(string? type) =>
        string.Equals(type, "session", StringComparison.OrdinalIgnoreCase) ? "sessionStorage" : "localStorage";

    public async Task<object> StorageList(JsonNode? args, CancellationToken ct)
    {
        string type = (new RpcArgs(args).Str("type") ?? ("local"));
        string script = $"JSON.stringify(Object.keys({StoreVar(type)}))";
        var r = await EvalCurrentAsync(script, ct);
        return new { type, keys = JsonNode.Parse(r ?? "[]") };
    }

    public async Task<object> StorageGet(JsonNode? args, CancellationToken ct)
    {
        string type = (new RpcArgs(args).Str("type") ?? ("local"));
        string key = new RpcArgs(args).RequireString("key");
        string script = $"({StoreVar(type)}.getItem({JsonSerializer.Serialize(key)}) ?? null)";
        var r = await EvalCurrentAsync(script, ct);
        return new { type, key, value = r };
    }

    public async Task<object> StorageSet(JsonNode? args, CancellationToken ct)
    {
        string type = (new RpcArgs(args).Str("type") ?? ("local"));
        string key = new RpcArgs(args).RequireString("key");
        string value = (new RpcArgs(args).Str("value") ?? (""));
        string script = $"{StoreVar(type)}.setItem({JsonSerializer.Serialize(key)}, {JsonSerializer.Serialize(value)})";
        await EvalCurrentAsync(script, ct);
        return new { ok = true, type, key };
    }

    public async Task<object> StorageRemove(JsonNode? args, CancellationToken ct)
    {
        string type = (new RpcArgs(args).Str("type") ?? ("local"));
        string key = new RpcArgs(args).RequireString("key");
        string script = $"{StoreVar(type)}.removeItem({JsonSerializer.Serialize(key)})";
        await EvalCurrentAsync(script, ct);
        return new { ok = true, type, key };
    }

    public async Task<object> StorageClear(JsonNode? args, CancellationToken ct)
    {
        string type = (new RpcArgs(args).Str("type") ?? ("local"));
        await EvalCurrentAsync($"{StoreVar(type)}.clear()", ct);
        return new { ok = true, type };
    }

    // ===== Session export / import / CSRF =====

    private async Task<JsonNode> BuildSessionExportJsonAsync(CancellationToken ct)
    {
        var cookies = await Owner.GetAllCookiesAsync(null, ct);

        var localScript = "JSON.stringify(Object.fromEntries(Object.keys(localStorage).map(function(k){return [k,localStorage.getItem(k)];})))";
        var sessionScript = "JSON.stringify(Object.fromEntries(Object.keys(sessionStorage).map(function(k){return [k,sessionStorage.getItem(k)];})))";
        var localJson = await EvalCurrentAsync(localScript, ct);
        var sessionJson = await EvalCurrentAsync(sessionScript, ct);

        var ca = new JsonArray();
        foreach (var c in cookies)
        {
            ca.Add(JsonSerializer.SerializeToNode(ToCookieDto(c)));
        }

        return new JsonObject
        {
            ["cookies"] = ca,
            ["storage"] = new JsonObject
            {
                ["local"] = JsonNode.Parse(localJson ?? "{}"),
                ["session"] = JsonNode.Parse(sessionJson ?? "{}"),
            },
        };
    }

    private async Task ImportStorageBucket(JsonNode? bucket, string type, CancellationToken ct)
    {
        if (bucket is not JsonObject obj || obj.Count == 0)
        {
            return;
        }

        string json = obj.ToJsonString();
        string script = $"(function(){{var d={json};var s={StoreVar(type)};for(var k in d){{s.setItem(k, d[k]);}}}})()";
        await EvalCurrentAsync(script, ct);
    }

}
