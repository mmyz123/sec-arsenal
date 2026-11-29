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

internal sealed partial class RepeaterService
{
    /// <summary>C 阶层：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal RepeaterService(AgentActions owner) => Owner = new AgentContext(owner);

    // O12(2026-10-14): repeater.race 回环 worker 共享 HttpClient（keep-alive 连接池）。
    // 仅用于向本机 agent 端口回环发 JSON-RPC；repeater.send 主路径仍走 ReplayEngine._http。
    private static readonly HttpClient RaceLoopbackHttp = new(new SocketsHttpHandler
    {
        UseCookies = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
        MaxConnectionsPerServer = 32,
    })
    {
        Timeout = TimeSpan.FromSeconds(60),
    };

    public async Task<object> ReplayAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        long id = (new RpcArgs(args).NullableLong("id") ?? (0));
        var packet = Owner._packetStore.GetById(id) ?? throw RpcException.NotFound($"未找到数据包 {id}", "id");

        // 任务5：复用捕获时的原始请求头（含 accesstoken 等自定义头），而非当前 jar 的快照
        var request = ReplayEngine.BuildFromPacket(packet);

        // Allow override.
        if (new RpcArgs(args).Str("url") is string u && !string.IsNullOrEmpty(u))
        {
            request = request with { Url = u };
        }

        if (new RpcArgs(args).Str("method") is string m && !string.IsNullOrEmpty(m))
        {
            request = request with { Method = m };
        }

        // 任务5：默认套用浏览器上下文（Cookie/UA，与任务2共用实现），修复重放丢登录后 302 的问题；
        // 传 useBrowserSession:false 可退回旧行为（独立 HttpClient）。
        bool useBrowserSession = (new RpcArgs(args).NullableBool("useBrowserSession") ?? (true));
        var replayExplicitCookieNames = ParseCookieNames(request.Headers?["Cookie"]);
        var replaySess = default((ReplayRequest request, int cookieCount, int? cookieTabId, bool domainMatched, bool uaFromSession,
            List<(string name, string domain)> injectedCookies, List<string> jarDomains, int jarTotal));
        if (useBrowserSession)
        {
            replaySess = await ApplyBrowserSessionAsync(request, args, ct);
            request = replaySess.request;
        }

        var requestEcho = BuildRequestEcho(request);

        // 任务5：dryRun — 只做参数解析与回显，不发请求（先确认改包正确再真发）。
        bool dryRun = (new RpcArgs(args).NullableBool("dryRun") ?? (false));
        if (dryRun)
        {
            // P10：dryRun 预演即返回完整解析快照（零发包可确认最终头/cookie 及来源归因）
            var drySnap = BuildResolveSnapshot(request, useBrowserSession, replayExplicitCookieNames,
                useBrowserSession ? replaySess.injectedCookies ?? new List<(string, string)>() : new List<(string, string)>(),
                useBrowserSession ? replaySess.jarDomains ?? new List<string>() : new List<string>(),
                useBrowserSession ? replaySess.jarTotal : 0,
                TryHost(request.Url ?? ""),
                new RpcArgs(args).Str("referer") is string rf2 && !string.IsNullOrWhiteSpace(rf2),
                new RpcArgs(args).Str("origin") is string og2 && !string.IsNullOrEmpty(og2),
                useBrowserSession && replaySess.uaFromSession);
            return new
            {
                ok = true,
                dryRun = true,
                useBrowserSession,
                requestEcho,
                resolvedHeaders = drySnap["resolvedHeaders"],
                resolvedCookies = drySnap["resolvedCookies"],
                note = "dryRun=true：未发送请求，requestEcho 为将要发出的请求摘要",
            };
        }

        var result = await Owner._replay.SendAsync(request, ct);
        LogService.Info($"Agent 重放 {request.Method} {request.Url} -> {result.StatusCode}" +
                        (useBrowserSession ? " (浏览器会话)" : ""));
        return new
        {
            ok = result.Success,
            status = result.StatusCode,
            error = result.Error,
            timeMs = result.TotalTimeMs,
            responseBody = result.ResponseBodyText,
            useBrowserSession,
            requestEcho,
        };
    }

    // ===== Interception =====

    public object RepeaterAdd(JsonNode? args)
    {
        // 支持原始报文（Burp 风格）：给了 request 且没给 url 时先解析成结构化请求。
        if (string.IsNullOrEmpty(new RpcArgs(args).Str("url")) &&
            new RpcArgs(args).Str("request") is string rawRequest)
        {
            args = RawRequestParser.ToArgs(rawRequest, args);
        }

        // headers 对象式/数组式、顶层 cookie、files/fields 统一交给 BuildReplayRequest。
        var req = AgentContext.BuildReplayRequest(args, out var headersWarn, out var headersKind);
        string? bodyText = req.Body == null ? null : Encoding.UTF8.GetString(req.Body);
        var item = Owner._repeater.Add(req.Url, req.Method, req.Headers, bodyText);
        LogService.Info($"Agent 加入重放 {item.Method} {item.Url}");
        return new { ok = true, id = item.Id, display = item.Display, url = item.Url, method = item.Method, headersWarn, headersKind };
    }

    /// <summary>从入参构造 ReplayRequest，支持结构化 files[]/fields[] 自动拼装 multipart。</summary>

    private static object FinishResponse(object resp, object? diagnostics, object? extra = null)
    {
        if (diagnostics == null && extra == null)
        {
            return resp;
        }

        var node = JsonSerializer.SerializeToNode(resp) as JsonObject;
        if (node == null)
        {
            return resp;
        }

        if (extra is JsonObject eo)
        {
            foreach (var p in eo)
            {
                node[p.Key] = p.Value?.DeepClone();
            }
        }

        if (diagnostics != null)
        {
            node["diagnostics"] = JsonSerializer.SerializeToNode(diagnostics);
        }

        return node;
    }

    // ===== Repeater list =====

    private static ReplayRequest ItemToReplayRequest(RepeaterItem item)
    {
        var headers = new System.Collections.Specialized.NameValueCollection();
        headers.Add(item.Headers);
        return new ReplayRequest(item.Url, item.Method, headers,
            string.IsNullOrEmpty(item.Body) ? null : Encoding.UTF8.GetBytes(item.Body));
    }

    public object RepeaterList()
    {
        return new
        {
            items = Owner._repeater.Snapshot().Select(i => new
            {
                id = i.Id,
                method = i.Method,
                url = i.Url,
                display = i.Display,
            }),
        };
    }

    // ===== Race-condition sending (logic vuln: concurrent operations) =====
}
