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
    public async Task<object> SessionExport(JsonNode? args, CancellationToken ct)
        => await BuildSessionExportJsonAsync(ct);

    public async Task<object> SessionSave(JsonNode? args, CancellationToken ct)
    {
        string name = new RpcArgs(args).RequireString("name");
        string? agentId = new RpcArgs(args).Str("agentId");
        string? proj = agentId != null ? Owner._projects.CurrentProject(agentId) : null;
        if (proj != null) Owner._projects.TagSession(name, proj);
        var node = await BuildSessionExportJsonAsync(ct);
        JsonNode stored = node.DeepClone()!; // O24: 深拷贝免序列化往返（等价旧 Parse(ToJsonString)）
        lock (Owner._sessions)
        {
            Owner._sessions[name] = stored;
        }

        return new { ok = true, name, cookies = node["cookies"]?.AsArray().Count ?? 0, savedAt = DateTime.Now.ToString("o"), projectId = proj };
    }

    public async Task<object> SessionLoad(JsonNode? args, CancellationToken ct)
    {
        string name = new RpcArgs(args).RequireString("name");
        string? agentId = new RpcArgs(args).Str("agentId");
        string? ownerProj = Owner._projects.OwnerOfSession(name);
        if (ownerProj != null) Owner._projects.EnsureOwnership(agentId, "session", name, ownerProj);
        JsonNode node;
        lock (Owner._sessions)
        {
            if (!Owner._sessions.TryGetValue(name, out var s) || s == null)
            {
                throw RpcException.NotFound($"未找到会话 {name}", "name");
            }

            node = s.DeepClone()!; // O24: 深拷贝，SessionImport 可变而存储保持原样
        }

        var r = await SessionImport(node, ct);
        return new { ok = true, name, result = r };
    }

    public object SessionList()
    {
        lock (Owner._sessions)
        {
            return new { ok = true, sessions = Owner._sessions.Keys.OrderBy(k => k).ToList() };
        }
    }

    public object SessionRemove(JsonNode? args)
    {
        string name = new RpcArgs(args).RequireString("name");
        bool removed;
        lock (Owner._sessions)
        {
            removed = Owner._sessions.Remove(name);
        }

        return new { ok = true, removed };
    }

    public async Task<object> SessionImport(JsonNode? args, CancellationToken ct)
    {
        // 兼容 path 形态：从导出的 JSON 文件回灌（文件内含 cookies/storage 两个键）
        if (args?["cookies"] == null && args?["storage"] == null &&
            new RpcArgs(args).Str("path") is string sessionFile && !string.IsNullOrEmpty(sessionFile))
        {
            if (!File.Exists(sessionFile))
            {
                throw RpcException.NotFound($"文件不存在: {sessionFile}", "file");
            }

            if (JsonNode.Parse(File.ReadAllText(sessionFile)) is JsonObject fromFile)
            {
                args = fromFile;
            }
        }

        int cookiesImported = 0;
        if (args?["cookies"] is JsonArray cookies)
        {
            var items = ParseCookieItems(cookies);

            cookiesImported = await CefHost.Instance.RunOnCefThreadAsync(() =>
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
        }

        if (args?["storage"] is JsonObject storage)
        {
            await ImportStorageBucket(storage["local"], "local", ct);
            await ImportStorageBucket(storage["session"], "session", ct);
        }

        return new { ok = true, cookies = cookiesImported };
    }

    public async Task<object> SessionCsrf(JsonNode? args, CancellationToken ct)
    {
        string script = @"(function(){
  var c=[];
  var m=document.querySelector('meta[name*=""csrf"" i], meta[name*=""token"" i]');
  if(m&&m.content) c.push({where:'meta',name:m.name,value:m.content});
  document.querySelectorAll('input[name*=""csrf"" i],input[name*=""token"" i]').forEach(function(el){c.push({where:'input',name:el.name,value:el.value});});
  for(var i=0;i<localStorage.length;i++){var k=localStorage.key(i);if(/csrf|token/i.test(k))c.push({where:'localStorage',name:k,value:localStorage.getItem(k)});}
  for(var j=0;j<sessionStorage.length;j++){var k2=sessionStorage.key(j);if(/csrf|token/i.test(k2))c.push({where:'sessionStorage',name:k2,value:sessionStorage.getItem(k2)});}
  return JSON.stringify(c);
})();";
        var r = await EvalCurrentAsync(script, ct);
        return new { tokens = JsonNode.Parse(r ?? "[]") };
    }

    // ===== Repeater =====

    public async Task<object> SessionAutoReauth(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        // 兼容 enabled 形态：enabled=false 直接关闭，不需要 probe
        if (args?["probe"] == null && new RpcArgs(args).NullableBool("enabled") == false)
        {
            return new { ok = true, enabled = false, hint = "未提供 probe，自动重认证未启用" };
        }

        var probe = AgentContext.BuildReplayFromSpec(args?["probe"], "probe");
        int expiryStatus = (new RpcArgs(args).NullableInt("expiryStatus") ?? (0));
        string? expiryBody = new RpcArgs(args).Str("expiryBodyContains");
        string? macroName = new RpcArgs(args).Str("macro");
        JsonNode? macroSpec = args?["macroSpec"];

        var pr = await Owner._replay.SendAsync(probe, ct);
        bool expired = (expiryStatus > 0 && pr.StatusCode == expiryStatus) ||
                       (!string.IsNullOrEmpty(expiryBody) &&
                        (pr.ResponseBodyText ?? "").Contains(expiryBody, StringComparison.OrdinalIgnoreCase));

        object? reauth = null;
        if (expired)
        {
            if (!string.IsNullOrEmpty(macroName))
            {
                reauth = await Owner._macro.RunSavedAsync(macroName, args, ct);
            }
            else if (macroSpec != null)
            {
                reauth = await Owner._macro.RunSpecAsync(macroSpec, ct);
            }
        }

        return new { ok = true, expired, probeStatus = pr.StatusCode, reauth };
    }

    // ===== SPA / DOM fidelity =====

}
