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

internal sealed class InterceptService
{
    /// <summary>C 阶层：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal InterceptService(AgentActions owner) => Owner = new AgentContext(owner);

    public async Task<object> InterceptSetEnabledAsync(JsonNode? args, CancellationToken ct)
    {
        bool enabled = (new RpcArgs(args).NullableBool("enabled") ?? (false));
        var channel = Owner.ResolveInterceptChannel(args, out int? tabId);
        channel.Enabled = enabled;
        if (!enabled)
        {
        // 只关本通道并只 Drop 本通道挂起项：关全局不会误伤 per-tab 通道，反之亦然
            channel.DropAll();
        }

        // 任务4：拦截只对新发起的请求生效；replayExisting 用改写后的参数重放当前页面已存在的请求
        // （复用 ReplayEngine + 浏览器会话），绕开"已加载页面的 XHR 挂不起来"的限制
        object? replay = null;
        if (enabled && new RpcArgs(args).NullableBool("replayExisting") == true)
        {
            replay = await ReplayExistingAsync(args, tabId, ct);
        }

        LogService.Info($"Agent 设置拦截: {enabled}{(tabId.HasValue ? $" (tab {tabId.Value})" : " (全局)")}{(replay != null ? " +replayExisting" : "")}");
        return new
        {
            enabled,
            tabId,
            registered = enabled,
            replay,
            note = "断点/拦截只对注册后新发起的请求生效（effectScope=new_requests_only）；已加载页面用 replayExisting 重放",
        };
    }

    /// <summary>任务4：把当前 tab 抓包列表里匹配 urlContains 的最多 N 条请求，用 match.replace 改写后用浏览器会话重放。</summary>
    private async Task<object> ReplayExistingAsync(JsonNode? args, int? tabId, CancellationToken ct)
    {
        string? urlContains = new RpcArgs(args).Str("urlContains");
        int maxCount = Math.Clamp((new RpcArgs(args).NullableInt("maxCount") ?? (5)), 1, 50);
        var candidates = Owner._packetStore
            .Snapshot(string.IsNullOrWhiteSpace(urlContains) ? null : urlContains)
            .Where(p => !tabId.HasValue || p.TabId == tabId.Value)
            .TakeLast(maxCount)
            .ToList();

        var items = new List<object>(candidates.Count);
        int replayed = 0;
        int applied = 0;
        foreach (var p in candidates)
        {
            try
            {
        // 复用捕获时的原始请求头（含 accesstoken 等自定义头），再套 match.replace + 浏览器会话
                var request = ReplayEngine.BuildFromPacket(p);
                request = Owner._matchReplace.ApplyToReplayRequest(request, tabId, out var appliedRuleIds);
                applied += appliedRuleIds.Count;
                request = (await Owner.RepeaterSvc.ApplyBrowserSessionAsync(request, null, ct)).request;
                var result = await Owner._replay.SendAsync(request, ct);
                replayed++;
                items.Add(new { id = p.Id, url = request.Url, status = result.StatusCode, ok = result.Success, appliedRuleIds });
            }
            catch (Exception ex)
            {
        // 异常不打断：单条失败记录后继续重放其余请求
                LogService.Warn($"replayExisting 重放包{p.Id} 失败: {ex.Message}");
                items.Add(new { id = p.Id, url = p.Url, error = ex.Message });
            }
        }

        return new
        {
            urlContains,
            maxCount,
            matched = candidates.Count,
            replayed,
            applied,
            items,
        };
    }

    public object InterceptList(JsonNode? args)
    {
        int? tabId = Owner.ResolveTabId(args);
        var channel = tabId.HasValue ? Owner._router.Channel(tabId.Value) : Owner._router.Global;
        return new
        {
            enabled = channel.Enabled,
            tabId,
            items = Owner._router.SnapshotFor(tabId).Select(i => new
            {
                id = i.Id,
                method = i.Method,
                url = i.Url,
                state = i.State.ToString(),
                tabId = i.TabId,
            }).ToList(),
        };
    }

    public object InterceptForward(JsonNode? args)
    {
        long id = (new RpcArgs(args).NullableLong("id") ?? (0));
        string? url = new RpcArgs(args).Str("url");
        string? method = new RpcArgs(args).Str("method");

        NameValueCollection? headers = null;
        if (args?["headers"] is JsonArray hArr)
        {
            headers = new NameValueCollection();
            foreach (var h in hArr)
            {
                var n = h?["name"]?.GetValue<string>();
                var v = h?["value"]?.GetValue<string>() ?? "";
                if (n != null)
                {
                    headers[n] = v;
                }
            }
        }

        byte[]? body = null;
        string? bodyStr = new RpcArgs(args).Str("body");
        if (bodyStr != null)
        {
            body = Encoding.UTF8.GetBytes(bodyStr);
        }

        int? tabId = Owner.ResolveTabId(args);
        var status = Owner._router.Lookup(id, tabId, out _, out var owner);
        if (status == InterceptLookup.WrongOwner)
        {
            throw NotOwner(id, tabId);
        }

        bool ok = status == InterceptLookup.Found && owner!.Forward(id, url, method, headers, body);
        return new { ok, id };
    }

    public object InterceptDrop(JsonNode? args)
    {
        long id = (new RpcArgs(args).NullableLong("id") ?? (0));
        int? tabId = Owner.ResolveTabId(args);
        var status = Owner._router.Lookup(id, tabId, out _, out var owner);
        if (status == InterceptLookup.WrongOwner)
        {
            throw NotOwner(id, tabId);
        }

        bool ok = status == InterceptLookup.Found && owner!.Drop(id);
        return new { ok, id };
    }

    // ===== Conditional breakpoints =====

    public object InterceptSetBreakpoints(JsonNode? args)
    {
        var rules = new List<BreakpointRule>();
        string? warn = null;
        if (args?["rules"] is JsonArray arr)
        {
            foreach (var r in arr)
            {
                rules.Add(new BreakpointRule
                {
                    UrlContains = r?["urlContains"]?.GetValue<string>(),
                    Method = r?["method"]?.GetValue<string>(),
                    HeaderContains = r?["headerContains"]?.GetValue<string>(),
                    BodyContains = r?["bodyContains"]?.GetValue<string>(),
                });
            }
        }
        else if (args?["rules"] != null)
        {
        // 不静默：rules 传了但不是数组则解析 0 条，显式告警
            warn = "rules_unparsed";
        }

        var channel = Owner.ResolveInterceptChannel(args, out int? tabId);
        channel.SetBreakpoints(rules);
        // 任务4：registered=规则已注册；applied=已实际命中挂起（注册当刻为 false，用 listBreakpoints 的 hits 跟进）。
        return new
        {
            ok = true,
            count = rules.Count,
            tabId,
            registered = true,
            applied = false,
            effectScope = "new_requests_only",
            warn,
        };
    }

    public object InterceptListBreakpoints(JsonNode? args)
    {
        var channel = Owner.ResolveInterceptChannel(args, out int? tabId);
        var list = channel.ListBreakpoints();
        return new
        {
            tabId,
            effectScope = "new_requests_only",
            applied = list.Any(r => r.Hits > 0),
            rules = list.Select(r => new
            {
                urlContains = r.UrlContains,
                method = r.Method,
                headerContains = r.HeaderContains,
                bodyContains = r.BodyContains,
                hits = r.Hits,
                applied = r.Hits > 0,
            }),
        };
    }

    // ===== Match & replace =====

    public object MatchReplaceList(JsonNode? args)
    {
        int? tabId = Owner.ResolveTabId(args);
        var rules = Owner._matchReplace.List();
        if (tabId.HasValue)
        {
        // 该任务视角：全局规则(Rule.TabId==null) + 本 tab 的规则
            rules = rules.Where(r => r.TabId == null || r.TabId == tabId.Value).ToList();
        }

        // 任务4：appliedCount = 近 60 秒实际命中并改写次数，未命中显式 0（注册成功不等于已生效）。
        var counts = Owner._matchReplace.AppliedCounts60s();
        return new
        {
            enabled = Owner._matchReplace.Enabled,
            tabId,
            rules = rules.Select(r => new
            {
                id = r.Id,
                enabled = r.Enabled,
                scope = r.Scope.ToString(),
                target = r.Target.ToString(),
                find = r.Find,
                replace = r.Replace,
                isRegex = r.IsRegex,
                caseSensitive = r.CaseSensitive,
                tabId = r.TabId,
                appliedCount = counts.GetValueOrDefault(r.Id, 0),
                applied = counts.ContainsKey(r.Id),
            }).ToList(),
        };
    }

    public object MatchReplaceAdd(JsonNode? args)
    {
        var rule = new MatchReplaceRule
        {
            Enabled = (new RpcArgs(args).NullableBool("enabled") ?? (true)),
            Scope = ParseEnum(new RpcArgs(args).Str("scope"), MatchReplaceScope.Request),
            Target = ParseEnum(new RpcArgs(args).Str("target"), MatchReplaceTarget.Url),
            Find = (new RpcArgs(args).Str("find") ?? ("")),
            Replace = (new RpcArgs(args).Str("replace") ?? ("")),
            IsRegex = (new RpcArgs(args).NullableBool("isRegex") ?? (false)),
            CaseSensitive = (new RpcArgs(args).NullableBool("caseSensitive") ?? (false)),
            TabId = Owner.ResolveTabId(args),
        };
        Owner._matchReplace.AddRule(rule);
        // 任务4：registered=规则已入列；applied=实际产生过改写（新规则恒为 false，用 list 的 appliedCount 跟进）。
        return new { ok = true, id = rule.Id, tabId = rule.TabId, registered = true, applied = false };
    }

    public object MatchReplaceRemove(JsonNode? args)
    {
        long id = (new RpcArgs(args).NullableLong("id") ?? (0));
        return new { ok = Owner._matchReplace.RemoveRule(id), id };
    }

    public object MatchReplaceClear(JsonNode? args)
    {
        int? tabId = Owner.ResolveTabId(args);
        int removed = tabId.HasValue ? Owner._matchReplace.ClearTab(tabId.Value) : Owner._matchReplace.Clear();
        return new { ok = true, tabId, removed };
    }

    public object MatchReplaceSetEnabled(JsonNode? args)
    {
        Owner._matchReplace.Enabled = (new RpcArgs(args).NullableBool("enabled") ?? (true));
        return new { ok = true, enabled = Owner._matchReplace.Enabled };
    }

    // ===== 多任务并发（task.*）：任务绑定标签页，两个 Agent 各抓各的包互不干扰 =====

    public object InterceptGet(JsonNode? args)
    {
        long id = (new RpcArgs(args).NullableLong("id") ?? (0));
        int? tabId = Owner.ResolveTabId(args);
        var status = Owner._router.Lookup(id, tabId, out var item, out _);
        if (status == InterceptLookup.WrongOwner)
        {
            throw NotOwner(id, tabId);
        }

        if (status != InterceptLookup.Found)
        {
            throw RpcException.NotFound($"未找到被拦截的请求 {id}", "id");
        }

        return new
        {
            id = item!.Id,
            tabId = item.TabId,
            method = item.Method,
            url = item.Url,
            state = item.State.ToString(),
            headers = AgentActions.ToDict(item.Headers),
            body = item.Body == null ? null : Encoding.UTF8.GetString(item.Body),
        };
    }

    // ===== Form & parameter-tampering helpers (logic vuln surface) =====

}
