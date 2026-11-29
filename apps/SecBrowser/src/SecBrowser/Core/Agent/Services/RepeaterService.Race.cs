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
    public async Task<object> RaceAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        // 兼容 {requests:[{url,method,headers,body},...], concurrency}：并发发送不同请求。
        if (args?["requests"] is JsonArray multiReqs && multiReqs.Count > 0 &&
            string.IsNullOrEmpty(new RpcArgs(args).Str("url")))
        {
            int conc = Math.Clamp((new RpcArgs(args).NullableInt("concurrency") ?? (5)), 1, 50);
            var specs = multiReqs.Select(r => AgentContext.BuildReplayRequest(r)).ToList();
            using var sem = new SemaphoreSlim(conc, conc);
            var raceTasks = specs.Select(async spec =>
            {
                await sem.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    return await Owner._replay.SendAsync(spec, ct).ConfigureAwait(false);
                }
                finally
                {
                    sem.Release();
                }
            }).ToArray();
            var raceResults = await Task.WhenAll(raceTasks).ConfigureAwait(false);
            return new { ok = true, sent = specs.Count, source = "requests", results = raceResults.Select(RaceResultDto).ToList() };
        }

        string url = new RpcArgs(args).RequireString("url");
        string method = (new RpcArgs(args).Str("method") ?? ("GET"));
        string? body = new RpcArgs(args).Str("body");
        int count = (new RpcArgs(args).NullableInt("count") ?? (5));
        if (count < 1) count = 1;
        if (count > 200) count = 200;

        var headers = new NameValueCollection();
        if (args?["headers"] is JsonArray arr)
        {
            foreach (var h in arr)
            {
                var name = h?["name"]?.GetValue<string>();
                var value = h?["value"]?.GetValue<string>();
                if (name != null)
                {
                    headers[name] = value ?? "";
                }
            }
        }

        var request = new ReplayRequest(url, method, headers,
            string.IsNullOrEmpty(body) ? null : Encoding.UTF8.GetBytes(body));

        bool rbInclude = new RpcArgs(args).Bool("includeBody");
        bool rbEffective = Economy.WantsBody(rbInclude);
        var (effectiveMax, truncatedBy) = Economy.BodyPlan(new RpcArgs(args).NullableInt("bodyMaxLen"));
        var tasks = Enumerable.Range(0, count)
            .Select(_ => Owner._replay.SendAsync(request, ct));
        var results = await Task.WhenAll(tasks);

        return new
        {
            ok = true,
            sent = count,
            results = results.Select(r =>
            {
                DecodedBody d = rbEffective
                    ? Economy.TruncateBody(r.ResponseBodyText, new RpcArgs(args).NullableInt("bodyMaxLen"))
                    : new DecodedBody(null, false, r.ResponseBodyText?.Length ?? 0, null);

                return new
                {
                    status = r.StatusCode,
                    error = r.Error,
                    timeMs = r.TotalTimeMs,
                    truncated = d.truncated,
                    body = d.body,
                    // S3（2026-10）：与 repeater.send / packetDetail 口径一致（增量字段）
                    bodyOmitted = !rbEffective,
                    bodyMaxLenEffective = effectiveMax,
                    bodyTruncatedBy = rbEffective ? truncatedBy : null,
                    bodyFullLen = d.fullLen,
                    bodyDecodeError = d.decodeError,
                };
            }),
        };
    }

    // ===== Held-intercept inspection (read request before tampering) =====


    internal static string BuildCookieHeader(JsonNode sessionNode)
    {
        if (sessionNode["cookies"] is not JsonArray cookies)
        {
            return "";
        }

        var parts = new List<string>();
        foreach (var c in cookies)
        {
            var n = c?["name"]?.GetValue<string>();
            var v = c?["value"]?.GetValue<string>();
            if (!string.IsNullOrEmpty(n))
            {
                parts.Add($"{n}={v ?? ""}");
            }
        }

        return string.Join("; ", parts);
    }

    /// <summary>P11：从命名会话（session.save 存的 {cookies:[...]}）按 host 域匹配构建 Cookie 头 + 注入统计。
    /// 不碰全局 jar——A/B 两会话各自独立，隔离不串。</summary>
    internal static (string cookieHeader, int count, bool domainMatched, List<string> domains, int edgeCount, List<(string name, string domain)> injected)
        BuildSessionCookieStats(JsonNode sessionNode, string? host)
    {
        var parts = new List<string>();
        var domains = new List<string>();
        var injected = new List<(string, string)>();
        int edgeCount = 0;
        bool domainMatched = false;
        if (sessionNode["cookies"] is JsonArray cookies)
        {
            foreach (var c in cookies)
            {
                var n = c?["name"]?.GetValue<string>();
                var v = c?["value"]?.GetValue<string>() ?? "";
                var d = c?["domain"]?.GetValue<string>() ?? "";
                if (string.IsNullOrEmpty(n))
                {
                    continue;
                }

                if (!string.IsNullOrEmpty(d) && host != null)
                {
                    if (!CookieDomainMatchesHost(d, host))
                    {
                        continue;
                    }

                    domainMatched = true;
                    if (!domains.Contains(d, StringComparer.OrdinalIgnoreCase))
                    {
                        domains.Add(d);
                    }

                    if (!host.Equals(d.TrimStart('.'), StringComparison.OrdinalIgnoreCase))
                    {
                        edgeCount++;
                    }
                }

                parts.Add($"{n}={v}");
                injected.Add((n, d));
            }
        }

        return (string.Join("; ", parts), injected.Count, domainMatched || host == null, domains, edgeCount, injected);
    }

    /// <summary>P11：校验并深拷贝两个命名会话节点（session.save 命名会话隔离）。</summary>
    private (JsonNode ANode, JsonNode BNode) ResolveAbSessions(JsonNode? args)
    {
        string aName = new RpcArgs(args).RequireString("aSession");
        string bName = new RpcArgs(args).RequireString("bSession");
        if (aName.Equals(bName, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("aSession 与 bSession 不能相同");
        }

        lock (Owner._sessions)
        {
            if (!Owner._sessions.TryGetValue(aName, out var an) || an == null)
            {
                throw RpcException.NotFound($"未找到命名会话 {aName}（先 session.save {aName}）", "nameA");
            }

            if (!Owner._sessions.TryGetValue(bName, out var bn) || bn == null)
            {
                throw RpcException.NotFound($"未找到命名会话 {bName}（先 session.save {bName}）", "nameB");
            }

            // O24: DeepClone 免序列化往返
            return (an.DeepClone()!, bn.DeepClone()!);
        }
    }

    /// <summary>把命名会话的 Cookie 注入请求副本（A/B 各自独立 Cookie 头，不混用、不碰全局 jar）。</summary>
    private static ReplayRequest WithCookieHeader(ReplayRequest req, string cookie)
    {
        var h = new NameValueCollection();
        if (req.Headers != null)
        {
            h.Add(req.Headers);
        }

        h["Cookie"] = cookie;
        return req with { Headers = h };
    }

    /// <summary>截断响应体取样并做 PII 脱敏。</summary>
    private static string SampleRedacted(string body, Func<string, string?> redact)
    {
        var t = body.Length > 200 ? body[..200] : body;
        return redact(t) ?? t;
    }

    /// <summary>解析两侧响应体为 JsonObject；非 JSON 返回 null。</summary>
    private static JsonObject? TryParseJsonObject(string body)
    {
        try
        {
            return JsonNode.Parse(body) as JsonObject;
        }
        catch
        {
            // 非 JSON
            return null;
        }
    }

    /// <summary>P11：比对两份响应的 status / body / JSON 字段，产出差异清单。</summary>
    private static (bool StatusSame, bool BodySame, List<string> KeyDiffs) CompareAbResponses(
        ReplayResult ra, ReplayResult rb, string bodyA, string bodyB)
    {
        bool statusSame = ra.StatusCode == rb.StatusCode;
        bool bodySame = string.Equals(bodyA.Trim(), bodyB.Trim(), StringComparison.Ordinal);
        var keyDiffs = new List<string>();
        if (!statusSame)
        {
            keyDiffs.Add($"status:{ra.StatusCode}vs{rb.StatusCode}");
        }

        var joA = TryParseJsonObject(bodyA);
        var joB = TryParseJsonObject(bodyB);
        if (joA != null && joB != null)
        {
            var keys = new HashSet<string>(joA.Select(x => x.Key), StringComparer.OrdinalIgnoreCase);
            keys.UnionWith(joB.Select(x => x.Key));
            foreach (var k in keys.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            {
                string va = joA[k]?.ToJsonString() ?? "null";
                string vb = joB[k]?.ToJsonString() ?? "null";
                if (!string.Equals(va, vb, StringComparison.Ordinal))
                {
                    keyDiffs.Add("json:" + k);
                }
            }
        }
        else if (bodyA.Length != bodyB.Length)
        {
            keyDiffs.Add($"bodyLength:{bodyA.Length}vs{bodyB.Length}");
        }

        return (statusSame, bodySame, keyDiffs);
    }

    /// <summary>P11：双账号 A/B 对比（BOLA/IDOR/越权一键取证）——分别以 aSession/bSession（session.save 命名会话）
    /// 发同一请求并比对；A/B 各自独立 Cookie 头（命名会话隔离，不混用、不碰全局 jar）；两份响应各自入册
    /// packetList（origin:"repeater"，沿用 P2），带 respSha256/fpLine/diagnostics（P6）。
    /// 前置条件：仅在 SRC 有登录授权、能拿到两个同权限账号时适用；无登录范围不应调用（走 blocked(需凭证) 出口）。</summary>
    public async Task<object> AbTestAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        string url = new RpcArgs(args).RequireString("url");
        var (aNode, bNode) = ResolveAbSessions(args);

        string host = TryHost(url);
        var baseReq = AgentContext.BuildReplayRequest(args);
        var (aCookie, aCount, aMatched, aDomains, aEdge, aInjected) = BuildSessionCookieStats(aNode, host);
        var (bCookie, bCount, bMatched, bDomains, bEdge, bInjected) = BuildSessionCookieStats(bNode, host);

        var reqA = WithCookieHeader(baseReq, aCookie);
        var reqB = WithCookieHeader(baseReq, bCookie);
        var ra = await Owner._replay.SendAsync(reqA, ct);
        var rb = await Owner._replay.SendAsync(reqB, ct);

        // 两份响应各自入册 packetList（origin:"repeater"，沿用 P2）
        PacketModel? pa = null;
        PacketModel? pb = null;
        try
        {
            pa = BuildRepeaterPacket(reqA, ra);
            Owner._packetStore.Add(pa);
            pb = BuildRepeaterPacket(reqB, rb);
            Owner._packetStore.Add(pb);
        }
        catch (Exception ex)
        {
            LogService.Error("abTest packet register failed", ex);
        }

        string bodyA = ra.ResponseBodyText ?? "";
        string bodyB = rb.ResponseBodyText ?? "";
        var (statusSame, bodySame, keyDiffs) = CompareAbResponses(ra, rb, bodyA, bodyB);

        var diagA = BuildRepeaterDiagnostics(ra.StatusCode, ra.Success, null,
            true, aCount, null, aMatched, false, reqA.Headers, aInjected, aDomains, 0, host);
        var diagB = BuildRepeaterDiagnostics(rb.StatusCode, rb.Success, null,
            true, bCount, null, bMatched, false, reqB.Headers, bInjected, bDomains, 0, host);

        return new
        {
            ok = true,
            a = new
            {
                status = ra.StatusCode,
                respSha256 = pa?.RespSha256 ?? "",
                fpLine = pa != null ? PacketService.BuildFpLine(pa) : "",
                respSample = SampleRedacted(bodyA, Owner.RedactPii),
                diagnostics = diagA,
            },
            b = new
            {
                status = rb.StatusCode,
                respSha256 = pb?.RespSha256 ?? "",
                fpLine = pb != null ? PacketService.BuildFpLine(pb) : "",
                respSample = SampleRedacted(bodyB, Owner.RedactPii),
                diagnostics = diagB,
            },
            diff = new
            {
                statusSame,
                bodySame,
                keyFieldDiffs = keyDiffs,
            },
        };
    }

    internal static ReplayRequest BuildReplayFromSpec(JsonNode? spec, string name)
    {
        if (spec == null)
        {
            throw new ArgumentException($"缺少 {name}");
        }

        return AgentContext.BuildReplayRequest(spec);
    }

    // ===== Session auto-reauth (probe + conditional macro) =====

    private static int ParseScopeInt(JsonNode? args, string key, IReadOnlyDictionary<string, int> map, int def)
    {
        var v = args?[key];
        if (v == null)
        {
            return def;
        }

        string? s = null;
        try
        {
            s = v.GetValue<string>();
        }
        catch
        {
            s = null;
        }

        if (s != null)
        {
            return map.TryGetValue(s.Trim(), out int m) ? m : def;
        }

        try
        {
            return v.GetValue<int>();
        }
        catch
        {
            return def;
        }
    }

    private static string ScopeText(ReplayResult result, ReplayRequest? req, int scope)
    {
        return scope switch
        {
            1 => HeadersToText(result.ResponseHeaders),
            2 => StatusToText(result),
            3 => RequestToText(req),
            _ => result.ResponseBodyText,
        };
    }

    private static string HeadersToText(System.Collections.Specialized.NameValueCollection? h)
    {
        if (h == null)
        {
            return "";
        }

        var sb = new StringBuilder();
        foreach (string? k in h.AllKeys)
        {
            if (k != null)
            {
                sb.Append(k).Append(": ").Append(h[k] ?? "").Append('\n');
            }
        }

        return sb.ToString();
    }

    private static string StatusToText(ReplayResult r)
    {
        return $"{r.StatusCode} {StatusReason(r.StatusCode)}";
    }

    private static string RequestToText(ReplayRequest? req)
    {
        if (req == null)
        {
            return "";
        }

        var sb = new StringBuilder();
        sb.Append(req.Method).Append(' ').Append(req.Url).Append('\n');
        sb.Append(HeadersToText(req.Headers));
        if (req.Body != null && req.Body.Length > 0)
        {
            sb.Append(Encoding.UTF8.GetString(req.Body)).Append('\n');
        }

        return sb.ToString();
    }

    private static string StatusReason(int code) => code switch
    {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    };

    private static JsonObject BuildProbeArgs(ReplayRequest req)
    {
        var o = new JsonObject
        {
            ["url"] = req.Url,
            ["method"] = req.Method,
            ["count"] = 10,
            ["concurrency"] = 5,
        };
        var ha = new JsonArray();
        if (req.Headers != null)
        {
            foreach (string? k in req.Headers.AllKeys)
            {
                if (k != null)
                {
                    ha.Add(new JsonObject { ["name"] = k, ["value"] = req.Headers[k] ?? "" });
                }
            }
        }

        o["headers"] = ha;
        if (req.Body != null)
        {
            o["body"] = Encoding.UTF8.GetString(req.Body);
        }

        return o;
    }

    // ===== F8 GraphQL 自省 + 构造 =====

    /// <summary>Resolve the distributed plan: how many requests each worker sends, how many
    /// the local worker sends, and the parsed headers shared by all of them.</summary>
    private (string Url, string Method, string? Body, int Total, int NWorkers, int Per, int SelfCount,
        NameValueCollection Headers) ResolveRacePlan(JsonNode? args)
    {
        string url = new RpcArgs(args).RequireString("url");
        string method = (new RpcArgs(args).Str("method") ?? ("GET"));
        string? body = new RpcArgs(args).Str("body");
        int total = (new RpcArgs(args).NullableInt("total") ?? (200));
        if (total < 1)
        {
            total = 1;
        }

        var workers = args?["workers"] as JsonArray;
        int countPerWorker = (new RpcArgs(args).NullableInt("countPerWorker") ?? (0));
        int nWorkers = workers?.Count ?? 0;
        int groups = nWorkers + 1;
        int per = countPerWorker > 0 ? countPerWorker : total / groups;
        int selfCount = total - per * nWorkers;
        if (selfCount < 0)
        {
            selfCount = 0;
        }

        var headers = new NameValueCollection();
        if (args?["headers"] is JsonArray arr)
        {
            foreach (var h in arr)
            {
                var n = h?["name"]?.GetValue<string>();
                var v = h?["value"]?.GetValue<string>();
                if (n != null)
                {
                    headers[n] = v ?? "";
                }
            }
        }

        return (url, method, body, total, nWorkers, per, selfCount, headers);
    }

    /// <summary>Local group: replay selfCount requests through the shared in-process replay
    /// engine and project each result.</summary>
    private async Task<object> RunSelfGroupAsync(ReplayRequest req, int selfCount, CancellationToken ct)
    {
        var selfTasks = Enumerable.Range(0, selfCount).Select(_ => Owner._replay.SendAsync(req, ct));
        var rs = await Task.WhenAll(selfTasks);
        return (object)new { source = "self", count = rs.Length, results = rs.Select(RaceResultDto).ToList() };
    }

    /// <summary>Remote worker group: one loopback JSON-RPC repeater.race call carrying the
    /// shared headers, so the worker's connection pool is reused instead of rebuilt per
    /// request. Transport failures degrade to a zero-count group rather than failing the
    /// whole race.</summary>
    private async Task<object> RunWorkerGroupAsync(
        string url, string method, string? body, int count, NameValueCollection headers, string workerUrl, CancellationToken ct)
    {
        string wu = workerUrl;
        try
        {
            var rpc = new JsonObject
            {
                ["jsonrpc"] = "2.0",
                ["id"] = 1,
                ["method"] = "repeater.race",
                ["params"] = new JsonObject
                {
                    ["url"] = url,
                    ["method"] = method,
                    ["body"] = body,
                    ["count"] = count,
                },
            };
            var ha = new JsonArray();
            foreach (string? k in headers.AllKeys)
            {
                if (k != null)
                {
                    ha.Add(new JsonObject { ["name"] = k, ["value"] = headers[k] ?? "" });
                }
            }

            ((JsonObject)rpc["params"]!)["headers"] = ha;
                        // O12(2026-10-14): 回环静态 HttpClient——race worker 复用连接池，不每条新建
            var content = new StringContent(rpc.ToJsonString(), Encoding.UTF8, "application/json");
            var resp = await RaceLoopbackHttp.PostAsync(wu.TrimEnd('/') + "/", content, ct);
            var txt = await resp.Content.ReadAsStringAsync(ct);
            var node = JsonNode.Parse(txt);
            var resArr = node?["result"]?["results"] as JsonArray;
            var list = new List<object>();
            if (resArr != null)
            {
                foreach (var r in resArr)
                {
                    list.Add(r!);
                }
            }

            return (object)new { source = wu, count = list.Count, results = list, ok = node?["error"] == null };
        }
        catch (Exception ex)
        {
            return (object)new { source = wu, count = 0, results = new List<object>(), error = ex.Message };
        }
    }

    public async Task<object> RaceDistributed(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var (url, method, body, total, nWorkers, per, selfCount, headers) = ResolveRacePlan(args);
        var req = new ReplayRequest(url, method, headers, body == null ? null : Encoding.UTF8.GetBytes(body));

        var tasks = new List<Task<object>>();
        tasks.Add(RunSelfGroupAsync(req, selfCount, ct));

        var workers = args?["workers"] as JsonArray;
        if (workers != null)
        {
            foreach (var w in workers)
            {
                string wurl = w?.GetValue<string>() ?? "";
                if (string.IsNullOrEmpty(wurl))
                {
                    continue;
                }

                tasks.Add(RunWorkerGroupAsync(url, method, body, per, headers, wurl, ct));
            }
        }

        var done = await Task.WhenAll(tasks);
        return new
        {
            ok = true,
            total,
            sent = selfCount + per * nWorkers,
            workers = nWorkers,
            selfCount,
            perWorker = per,
            groups = done.ToList(),
        };
    }

    private static object RaceResultDto(ReplayResult r) => new
    {
        status = r.StatusCode,
        error = r.Error,
        timeMs = r.TotalTimeMs,
        body = (r.ResponseBodyText ?? "").Length > 800
            ? (r.ResponseBodyText ?? "").Substring(0, 800)
            : (r.ResponseBodyText ?? ""),
    };

    // ===== helpers =====
}
