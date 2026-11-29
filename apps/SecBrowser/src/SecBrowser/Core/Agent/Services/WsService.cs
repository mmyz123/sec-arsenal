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

internal sealed class WsService
{
    /// <summary>C 阶层：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal WsService(AgentActions owner) => Owner = new AgentContext(owner);

    public async Task<object> WsEnable(CancellationToken ct)
    {
        var tabs = (Owner._listTabs?.Invoke() ?? Enumerable.Empty<BrowserTab>()).ToList();
        int subscribed = 0;
        foreach (var tab in tabs)
        {
            if (tab == null)
            {
                continue;
            }

            int tid = tab.Id;
            lock (Owner._wsGate)
            {
                if (Owner._wsClients.ContainsKey(tid))
                {
                    subscribed++;
                    continue;
                }
            }

            CefSharp.DevTools.DevToolsClient client;
            try
            {
                client = await Owner.GetDevToolsAsync(tab, ct);
            }
            catch
            {
                continue;
            }

            await client.Network.EnableAsync();
            int localTid = tid;
            client.Network.WebSocketCreated += (s, e) => Owner._ws.Created(localTid, e.RequestId, e.Url);
            client.Network.WebSocketFrameReceived += (s, e) =>
                Owner._ws.Frame(e.RequestId, "received", (int)(e.Response?.Opcode ?? 0), e.Response?.Mask ?? false, e.Response?.PayloadData ?? "");
            client.Network.WebSocketFrameSent += (s, e) =>
                Owner._ws.Frame(e.RequestId, "sent", (int)(e.Response?.Opcode ?? 0), e.Response?.Mask ?? false, e.Response?.PayloadData ?? "");
            client.Network.WebSocketClosed += (s, e) => Owner._ws.Closed(e.RequestId, null);

            lock (Owner._wsGate)
            {
                Owner._wsClients[tid] = client;
            }

            subscribed++;
        }

        return new { ok = true, subscribed };
    }

    /// <summary>§3.4 泄漏修复：tab 关闭时释放其长生命周期 per-tab 状态——
    /// _wsClients（DevTools WS 客户端，原只增不减）、stealth/DevTools 事件簿记。</summary>
    public void OnTabClosed(int tabId)
    {
        CefSharp.DevTools.DevToolsClient? client;
        lock (Owner._wsGate)
        {
            if (!Owner._wsClients.Remove(tabId, out client))
            {
                client = null;
            }
        }

        if (client != null)
        {
            try { client.Dispose(); }
            catch { /* browser 已销毁，客户端随之失效 */ }
        }

        lock (Owner._stealthGate)
        {
            Owner._stealthTabs.Remove(tabId);
            Owner._stealthScriptIds.Remove(tabId);
        }

        lock (Owner._dtEventGate)
        {
            Owner._dtSubscribed.Remove(tabId);
            Owner._dtCatchAll.Remove(tabId);
            // O61: DevTools 事件簿记同样按 tab 清理（原只清订阅标记，事件表永久驻留，最多 5000 条/表）
            Owner._dtEvents.Remove(tabId);
        }

        lock (Owner._dtStates)
        {
            Owner._dtStates.Remove(tabId);
        }
    }

    public object WsList() =>
        new
        {
            connections = Owner._ws.Snapshot().Select(c => new
            {
                requestId = c.RequestId,
                tabId = c.TabId,
                url = c.Url,
                createdAt = c.CreatedAt.ToString("o"),
                closedAt = c.ClosedAt?.ToString("o"),
                frameCount = c.Frames.Count,
                sent = c.SentCount,
                received = c.ReceivedCount,
                // O52: 最早帧超过单连接 2000 帧上限后被限长丢弃，此处显式回告，勿把 frameCount 当累计总量。
                framesTruncated = c.FramesTruncated,
            }),
            // O70: 连接记录超上限发生过淘汰时如实回显（早期连接已不可查）
            connectionsTruncated = Owner._ws.ConnectionsTruncated,
        };

    public object WsFrames(JsonNode? args)
    {
        string requestId = new RpcArgs(args).RequireString("requestId");
        var c = Owner._ws.Get(requestId) ?? throw RpcException.NotFound($"未找到 WS 连接 {requestId}", "requestId");
        return new
        {
            requestId = c.RequestId,
            url = c.Url,
            // O52: 超 2000 帧上限的连接最早帧已丢弃，frames 为保留窗口（最早帧会被限长丢弃）。
            framesTruncated = c.FramesTruncated,
            frames = c.Frames.Select(f => new
            {
                ts = f.Ts.ToString("o"),
                dir = f.Direction,
                opcode = f.Opcode,
                masked = f.Masked,
                payload = f.Payload,
            }),
        };
    }

    public object WsClear()
    {
        Owner._ws.Clear();
        return new { ok = true };
    }

    // ===== Upstream proxy chaining + TLS cert handling =====

    public async Task<object> ProxySet(JsonNode? args, CancellationToken ct)
    {
        string host = new RpcArgs(args).RequireString("host");
        int port = (new RpcArgs(args).NullableInt("port") ?? (8080));
        string scheme = (new RpcArgs(args).Str("scheme") ?? ("http"));
        bool ignoreCert = (new RpcArgs(args).NullableBool("ignoreCertErrors") ?? (false));

        RequestCaptureHandler.IgnoreCertErrors = ignoreCert;

        var dict = new System.Collections.Generic.Dictionary<string, object>
        {
            ["mode"] = "fixed_servers",
            ["server"] = $"{scheme}://{host}:{port}",
        };

        bool ok = await CefHost.Instance.RunOnCefThreadAsync(() =>
        {
            try
            {
                var ctx = CefSharp.Cef.GetGlobalRequestContext();
                ctx.SetPreference("proxy", dict, out string? error);
                return error == null;
            }
            catch
            {
                return false;
            }
        });

        Owner._proxyStatus = $"fixed_servers|{scheme}://{host}:{port}";
        return new { ok, proxy = Owner._proxyStatus, ignoreCertErrors = ignoreCert };
    }

    public async Task<object> ProxyClear(CancellationToken ct)
    {
        RequestCaptureHandler.IgnoreCertErrors = false;
        var dict = new System.Collections.Generic.Dictionary<string, object> { ["mode"] = "direct" };
        bool ok = await CefHost.Instance.RunOnCefThreadAsync(() =>
        {
            try
            {
                var ctx = CefSharp.Cef.GetGlobalRequestContext();
                ctx.SetPreference("proxy", dict, out string? error);
                return error == null;
            }
            catch
            {
                return false;
            }
        });

        Owner._proxyStatus = "direct";
        return new { ok, proxy = Owner._proxyStatus };
    }

    public object ProxyStatus() => new { proxy = Owner._proxyStatus, ignoreCertErrors = RequestCaptureHandler.IgnoreCertErrors };

    public object CertSetIgnoreErrors(JsonNode? args)
    {
        bool enabled = (new RpcArgs(args).NullableBool("enabled") ?? (true));
        RequestCaptureHandler.IgnoreCertErrors = enabled;
        return new { ok = true, ignoreCertErrors = enabled };
    }

    // ===== Cross-account IDOR/BOLA helper =====

    public async Task<object> WsMitmSetEnabled(JsonNode? args, CancellationToken ct)
    {
        bool enabled = (new RpcArgs(args).NullableBool("enabled") ?? (false));
        int port = (new RpcArgs(args).NullableInt("port") ?? (8892));
        bool intercept = (new RpcArgs(args).NullableBool("intercept") ?? (true));
        return await Owner._wsMitm.SetEnabledAsync(enabled, port, intercept).ConfigureAwait(false); // O28
    }

    public object WsFrameRuleAdd(JsonNode? args) => Owner._wsMitm.FrameRuleAdd(args);
    public object WsFrameRuleList(JsonNode? args) => Owner._wsMitm.FrameRuleList(args);
    public object WsFrameRuleClear(JsonNode? args) => Owner._wsMitm.FrameRuleClear(args);
    public Task<object> WsInjectFrame(JsonNode? args, CancellationToken ct) => Owner._wsMitm.InjectFrame(args);

    public object WsInterceptList() => Owner._wsMitm.ListIntercepts();

    public object WsInterceptGet(JsonNode? args) => Owner._wsMitm.GetIntercept((new RpcArgs(args).NullableLong("id") ?? (0)));

    public object WsInterceptForward(JsonNode? args) => Owner._wsMitm.ForwardIntercept((new RpcArgs(args).NullableLong("id") ?? (0)), new RpcArgs(args).Str("payload"));

    public object WsInterceptDrop(JsonNode? args) => Owner._wsMitm.DropIntercept((new RpcArgs(args).NullableLong("id") ?? (0)));

    // ===== F2 分布式竞态（多机编排 barrier）=====

}
