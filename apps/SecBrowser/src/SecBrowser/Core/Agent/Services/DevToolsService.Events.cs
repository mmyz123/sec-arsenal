using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using CefSharp;
using CefSharp.WinForms;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Logging;


namespace SecBrowser.Core.Agent;

internal sealed partial class DevToolsService
{
    public async Task<object> DevToolsSendAsync(JsonNode? args, CancellationToken ct)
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

        string method = new RpcArgs(args).RequireString("method");
        var client = await Owner.GetDevToolsAsync(tab, ct);

        Dictionary<string, object>? parameters = null;
        var pNode = args?["params"];
        if (pNode is JsonObject pObj && pObj.Count > 0)
        {
            parameters = new Dictionary<string, object>();
            foreach (var kv in pObj)
            {
                parameters[kv.Key] = ConvertJsonNode(kv.Value)!;
            }
        }

        // D1: sessionId 透传——CefSharp 的 ExecuteDevToolsMethodAsync 不带 sessionId（会被吞到页面 target），
        // 提供 sessionId 时走原始 SendDevToolsMessage 通道原样下发；不提供时行为与原来逐字一致。
        // 只做转发：不自动 attach、不缓存会话，sessionId 生命周期由调用方管理（Target.attachToTarget 获取）。
        string? sessionId = new RpcArgs(args).Str("sessionId");
        if (!string.IsNullOrEmpty(sessionId))
        {
            var mainBrowser = tab.Browser.BrowserCore
                ?? throw new InvalidOperationException("主浏览器 BrowserCore 为空");
            var obs = new DevtoolsRawObserver();
            string paramsJson = pNode is JsonObject po2 ? po2.ToJsonString() : "{}";
            string methodJson = System.Text.Json.JsonSerializer.Serialize(method);
            string sidJson = System.Text.Json.JsonSerializer.Serialize(sessionId);
            var (reg, msgId) = await global::CefSharp.Cef.UIThreadTaskFactory.StartNew(() =>
            {
                var h = mainBrowser.GetHost();
                var r = h.AddDevToolsMessageObserver(obs);
                int id = h.GetNextDevToolsMessageId();
                string j = $"{{\"id\":{id},\"method\":{methodJson},\"params\":{paramsJson},\"sessionId\":{sidJson}}}";
                if (!h.SendDevToolsMessage(j))
                {
                    throw new InvalidOperationException("SendDevToolsMessage 返回 false");
                }

                return (r, id);
            }).WaitAsync(ct);

            try
            {
                string resp = await obs.WaitAsync(msgId, TimeSpan.FromSeconds(30), ct);
                using var doc = System.Text.Json.JsonDocument.Parse(resp);
                var root = doc.RootElement;
                bool hasError = root.TryGetProperty("error", out var errEl);
                string resultJson = hasError
                    ? errEl.GetRawText()
                    : root.TryGetProperty("result", out var resEl) ? resEl.GetRawText() : "{}";
                return new
                {
                    ok = !hasError,
                    method,
                    messageId = msgId,
                    result = resultJson,
                    tabId = tab.Id,
                };
            }
            finally
            {
                try { reg.Dispose(); } catch { /* registry dispose is best-effort */ }
            }
        }

        var resp2 = await client.ExecuteDevToolsMethodAsync(method, parameters ?? new Dictionary<string, object>());
        return new
        {
            ok = resp2.Success,
            method,
            result = resp2.ResponseAsJsonString,
            tabId = tab.Id,
        };
    }
    /// <summary>订阅 DevTools 域事件（Runtime/Console/Network/DOM 等）</summary>
    public async Task<object> DevToolsSubscribeAsync(JsonNode? args, CancellationToken ct)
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

        var domainsNode = args?["domains"];
        var domains = new List<string>();
        if (domainsNode is JsonArray arr)
        {
            foreach (var item in arr)
            {
                string? d = item?.GetValue<string>();
                if (!string.IsNullOrEmpty(d)) domains.Add(d);
            }
        }
        if (domains.Count == 0)
        {
            domains.AddRange(new[] { "Runtime", "Console", "Network" });
        }

        var client = await Owner.GetDevToolsAsync(tab, ct);

        // 更新订阅域集合
        lock (Owner._dtEventGate)
        {
            if (!Owner._dtSubscribed.TryGetValue(tab.Id, out var set))
            {
                set = new HashSet<string>();
                Owner._dtSubscribed[tab.Id] = set;
            }
            foreach (var d in domains) set.Add(d);
        }

        // catch-all：每 tab 只挂一个 DevToolsEvent，按订阅域前缀过滤入队
        bool firstRegistration;
        lock (Owner._dtEventGate) { firstRegistration = Owner._dtCatchAll.Add(tab.Id); }
        if (firstRegistration)
        {
            client.DevToolsEvent += (s, e) =>
            {
                HashSet<string>? subs;
                lock (Owner._dtEventGate) { Owner._dtSubscribed.TryGetValue(tab.Id, out subs); }
                if (subs == null) return;
                foreach (var d in subs)
                {
                    if (e.EventName.StartsWith(d + ".", StringComparison.Ordinal) ||
                        e.EventName.Equals(d, StringComparison.Ordinal))
                    {
                        EnqueueDtEvent(tab.Id, e.EventName, e.ParametersAsJsonString);
                        break;
                    }
                }
            };
        }

        // 为每个域发送 domain.enable 真正开启事件流
        foreach (var domain in domains)
        {
            try
            {
                await client.ExecuteDevToolsMethodAsync(domain + ".enable", new Dictionary<string, object>());
            }
            catch { /* 某些域没有 enable 方法 */ }
        }

        string[] subsArr;
        lock (Owner._dtEventGate) { subsArr = Owner._dtSubscribed.TryGetValue(tab.Id, out var s2) ? s2.ToArray() : domains.ToArray(); }

        return new { ok = true, subscribed = subsArr, tabId = tab.Id };
    }

    /// <summary>拉取已订阅的 DevTools 事件。</summary>
    public Task<object> DevToolsEventsAsync(JsonNode? args, CancellationToken ct)
    {
        var tab = Owner.GetTab(args);
        if (tab == null)
        {
            throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        }

        long since = (new RpcArgs(args).NullableLong("since") ?? (0));
        int limit = (new RpcArgs(args).NullableInt("limit") ?? (100));
        if (limit <= 0) limit = 100;
        if (limit > 1000) limit = 1000;

        List<object> events = new();
        long maxSeq = since;
        lock (Owner._dtEventGate)
        {
            if (Owner._dtEvents.TryGetValue(tab.Id, out var list))
            {
                foreach (var (seq, evt, data) in list)
                {
                    if (seq <= since) continue;
                    if (events.Count >= limit) break;
                    events.Add(new { seq, evt, data });
                    if (seq > maxSeq) maxSeq = seq;
                }
        // 清理已取出的旧事件
                list.RemoveAll(x => x.seq <= maxSeq);
            }
        }

        return Task.FromResult<object>(new { ok = true, events, count = events.Count, nextSince = maxSeq, tabId = tab.Id });
    }

    private void EnqueueDtEvent(int tabId, string evt, string data)
    {
        lock (Owner._dtEventGate)
        {
            if (!Owner._dtEvents.TryGetValue(tabId, out var list))
            {
                list = new List<(long, string, string)>();
                Owner._dtEvents[tabId] = list;
            }
            long seq = ++Owner._dtEventSeq;
            list.Add((seq, evt, data));
            // 防止无限增长
            if (list.Count > 5000) list.RemoveRange(0, list.Count - 5000);
        }
    }

    // 2026-10 eval 加固：主路径走 CDP Runtime.evaluate（awaitPromise/undefined/语法错误行列 语义化），
    // CDP 通道不可用时同步脚本回退 CEF EvaluateScriptAsync（旧行为）。
}
