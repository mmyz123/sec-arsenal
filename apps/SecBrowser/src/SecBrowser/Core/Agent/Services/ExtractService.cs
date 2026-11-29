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

internal sealed partial class ExtractService
{
    /// <summary>C 阶层：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal ExtractService(AgentActions owner) => Owner = new AgentContext(owner);


    internal static bool ContainsText(string text, string keyword, out string snippet)
    {
        snippet = "";
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        int idx = text.IndexOf(keyword, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            return false;
        }

        int start = Math.Max(0, idx - 60);
        int end = Math.Min(text.Length, idx + keyword.Length + 60);
        snippet = text.Substring(start, end - start).Replace("\n", " ").Replace("\r", " ");
        return true;
    }

    private static List<Regex> ParseIgnorePatterns(JsonArray? arr)
    {
        var ignores = new List<Regex>();
        if (arr != null)
        {
            foreach (var p in arr)
            {
                var s = p?.GetValue<string>();
                if (!string.IsNullOrEmpty(s))
                {
                    ignores.Add(RegexCache.Get(s, RegexOptions.IgnoreCase | RegexOptions.Compiled));
                }
            }
        }

        return ignores;
    }

    /// <summary>S12：idr 去噪规则集 = 内置默认 + 调用方 ignorePatterns（与 diff.autoBaseline 同参数名）。</summary>
    private static List<Regex> BuildIdrDenoisePatterns(JsonObject? args)
    {
        var list = new List<Regex>();
        foreach (var p in DefaultDenoisePatterns)
        {
            list.Add(RegexCache.Get(p, RegexOptions.IgnoreCase | RegexOptions.Compiled));
        }

        list.AddRange(ParseIgnorePatterns(args?["ignorePatterns"] as JsonArray));
        return list;
    }

    private static string DenoiseText(string text, List<Regex> patterns)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        foreach (var re in patterns)
        {
            text = re.Replace(text, "<noise>");
        }

        return text;
    }

    /// <summary>S12：去噪 diff + 三态裁决。
    /// safe=去噪后相同且状态码一致；violated=去噪后仍有实质差异且状态码不同或长度差超阈（>max(32,10%长)）；
    /// inconclusive=其余（需人工）。</summary>
    private static (object denoisedDiff, bool same, string verdict) BuildDenoiseVerdict(
        string textA, int statusA, int lenA, string textB, int statusB, int lenB, List<Regex> patterns)
    {
        string da = DenoiseText(textA, patterns);
        string db = DenoiseText(textB, patterns);
        var (added, removed, unchanged) = DiffLines(da, db);
        bool same = added.Count == 0 && removed.Count == 0;
        bool statusAnomaly = statusA != statusB;
        bool lengthAnomaly = Math.Abs(lenA - lenB) > Math.Max(32, Math.Max(lenA, lenB) * 0.1);
        string verdict = same
            ? (statusAnomaly ? "inconclusive" : "safe")
            : (statusAnomaly || lengthAnomaly) ? "violated" : "inconclusive";
        object denoisedDiff = new
        {
            addedCount = added.Count,
            removedCount = removed.Count,
            unchangedCount = unchanged,
            added,
            removed,
        };
        return (denoisedDiff, same, verdict);
    }

    private static string AggregateVerdict(List<string> verdicts)
        => verdicts.Contains("violated") ? "violated"
            : verdicts.Contains("inconclusive") ? "inconclusive" : "safe";

    public async Task<object> IdorCompare(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        // N 角色：requests 数组（>=2），逐项与 requests[0] 做 Diff
        if (args?["requests"] is JsonArray reqs && reqs.Count >= 2)
        {
            var built = new List<ReplayRequest>();
            foreach (var r in reqs)
            {
                built.Add(AgentContext.BuildReplayFromSpec(r, "requests[]"));
            }

            var s12Patterns = BuildIdrDenoisePatterns(args as JsonObject);
            var results = await Task.WhenAll(built.Select(req => Owner._replay.SendAsync(req, ct)));
            var baseText = results[0].ResponseBodyText ?? "";
            var roles = new List<object>();
            var verdictList = new List<string> { "safe" };
            bool allSame = true;
            for (int i = 1; i < results.Length; i++)
            {
                var (added, removed, unchanged) = DiffLines(baseText, results[i].ResponseBodyText ?? "");
                var (dd, same, verdict) = BuildDenoiseVerdict(
                    baseText, results[0].StatusCode, results[0].ResponseBody?.Length ?? 0,
                    results[i].ResponseBodyText ?? "", results[i].StatusCode, results[i].ResponseBody?.Length ?? 0,
                    s12Patterns);
                verdictList.Add(verdict);
                allSame = allSame && same;
                roles.Add(new
                {
                    index = i,
                    status = results[i].StatusCode,
                    length = results[i].ResponseBody?.Length ?? 0,
                    setCookies = results[i].SetCookies,
                    diff = new { addedCount = added.Count, removedCount = removed.Count, unchangedCount = unchanged, added, removed },
                    denoisedDiff = dd,
                    sameAfterDenoise = same,
                    verdict,
                });
            }

            return new
            {
                ok = true,
                baseRole = new { status = results[0].StatusCode, length = results[0].ResponseBody?.Length ?? 0, setCookies = results[0].SetCookies },
                roleCount = results.Length,
                roles,
                sameAfterDenoise = allSame,
                verdict = AggregateVerdict(verdictList),
                denoisePatternsApplied = s12Patterns.Select(r => r.ToString()).ToList(),
            };
        }

        var s12PatternsAB = BuildIdrDenoisePatterns(args as JsonObject);
        var reqA = AgentContext.BuildReplayFromSpec(args?["requestA"], "requestA");
        var reqB = AgentContext.BuildReplayFromSpec(args?["requestB"], "requestB");

        var ra = await Owner._replay.SendAsync(reqA, ct);
        var rb = await Owner._replay.SendAsync(reqB, ct);

        var (added2, removed2, unchanged2) = DiffLines(ra.ResponseBodyText ?? "", rb.ResponseBodyText ?? "");
        var (dd2, same2, verdict2) = BuildDenoiseVerdict(
            ra.ResponseBodyText ?? "", ra.StatusCode, ra.ResponseBody?.Length ?? 0,
            rb.ResponseBodyText ?? "", rb.StatusCode, rb.ResponseBody?.Length ?? 0,
            s12PatternsAB);
        return new
        {
            ok = true,
            a = new { status = ra.StatusCode, length = ra.ResponseBody?.Length ?? 0, error = ra.Error, setCookies = ra.SetCookies },
            b = new { status = rb.StatusCode, length = rb.ResponseBody?.Length ?? 0, error = rb.Error, setCookies = rb.SetCookies },
            diff = new { addedCount = added2.Count, removedCount = removed2.Count, unchangedCount = unchanged2, added = added2, removed = removed2 },
            denoisedDiff = dd2,
            sameAfterDenoise = same2,
            verdict = verdict2,
            denoisePatternsApplied = s12PatternsAB.Select(r => r.ToString()).ToList(),
        };
    }

    public async Task<object> IdorMatrix(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var sessions = ParseIdorSessions(args);

        string url = new RpcArgs(args).RequireString("url");
        string method = (new RpcArgs(args).Str("method") ?? ("GET"));
        var headers = ParseIdorHeaders(args);

        string? body = new RpcArgs(args).Str("body");

        var built = BuildIdorRequests(sessions, url, method, headers, body);

        var s12Patterns = BuildIdrDenoisePatterns(args as JsonObject);
        var results = await Task.WhenAll(built.Select(req => Owner._replay.SendAsync(req, ct)));
        var (roles, s12Verdicts, s12AllSame) = BuildIdorRoles(sessions, results, s12Patterns);

        return new
        {
            ok = true,
            url,
            method,
            baseSession = sessions[0]?.GetValue<string>(),
            baseStatus = results[0].StatusCode,
            roleCount = results.Length,
            roles,
            sameAfterDenoise = s12AllSame,
            verdict = AggregateVerdict(s12Verdicts),
            denoisePatternsApplied = s12Patterns.Select(r => r.ToString()).ToList(),
        };
    }

    /// <summary>从 args 构造 ReplayRequest（headers 数组 → NameValueCollection）。</summary>
    private static ReplayRequest BuildProbeRequest(JsonNode? args, out string url)
    {
        url = new RpcArgs(args).RequireString("url");
        string method = (new RpcArgs(args).Str("method") ?? ("GET"));
        var headers = new NameValueCollection();
        if (args?["headers"] is JsonArray ha)
        {
            foreach (var h in ha)
            {
                var n = h?["name"]?.GetValue<string>();
                var v = h?["value"]?.GetValue<string>();
                if (n != null)
                {
                    headers[n] = v ?? "";
                }
            }
        }

        string? body = new RpcArgs(args).Str("body");
        return new ReplayRequest(url, method, headers, body == null ? null : Encoding.UTF8.GetBytes(body));
    }

    /// <summary>汇总 WhenAll 结果：状态码分布 / 限流计数 / Retry-After 列表 / 首次与末次限流时刻。</summary>
    private static (
        Dictionary<int, int> StatusCounts,
        List<int> RetryAfters,
        int? FirstLimitedIndex,
        int LimitedCount,
        long FirstLimitedStart,
        long LastLimitedStart)
        SummarizeProbeResults((int Idx, ReplayResult Result, long Start)[] done)
    {
        var statusCounts = new Dictionary<int, int>();
        var retryAfters = new List<int>();
        int? firstLimitedIndex = null;
        int limitedCount = 0;
        long firstLimitedStart = 0;
        long lastLimitedStart = 0;
        foreach (var d in done)
        {
            int sc = d.Result.StatusCode;
            statusCounts.TryGetValue(sc, out int c);
            statusCounts[sc] = c + 1;

            bool limited = sc == 429 || sc == 403;
            if (sc == 429)
            {
                limited = true;
                var ra = d.Result.ResponseHeaders["Retry-After"];
                if (!string.IsNullOrEmpty(ra) && int.TryParse(ra, out int raSec))
                {
                    retryAfters.Add(raSec);
                }
            }

            if (!limited)
            {
                continue;
            }

            limitedCount++;
            if (firstLimitedIndex == null)
            {
                firstLimitedIndex = d.Idx;
                firstLimitedStart = d.Start;
            }

            lastLimitedStart = d.Start;
        }

        return (statusCounts, retryAfters, firstLimitedIndex, limitedCount, firstLimitedStart, lastLimitedStart);
    }

    /// <summary>由首尾限流时刻估算主机限流窗口（秒）；样本不足时返回 null。</summary>
    private static int? GuessWindow(int limitedCount, long firstLimitedStart, long lastLimitedStart)
    {
        if (limitedCount < 2)
        {
            return null;
        }

        long span = lastLimitedStart - firstLimitedStart;
        return (int)Math.Max(1, Math.Round((double)span / (limitedCount - 1)));
    }

    /// <summary>
    /// S9 autoFeed：探测到限速后自动喂回 throttle 状态——启用退避并记录主机窗口，
    /// 后续同 host 连发无需手工 setThrottle 即自动退避。
    /// Requested 是 args 原文意图（默认 true），Fed 是本次是否真的喂回了。
    /// </summary>
    private bool[] AutoFeedThrottle(JsonNode? args, string url, int limitedCount, int? windowGuess, IReadOnlyList<int> retryAfters, out string feedHost)
    {
        feedHost = TryHost(url);

        bool autoFeed = (new RpcArgs(args).NullableBool("autoFeed") ?? (true));
        if (!autoFeed || limitedCount <= 0)
        {
            return new[] { autoFeed, false };
        }

        Owner._throttleEnabled = true;
        Owner._throttlePerHost = true;
        Interlocked.Add(ref Owner.Owner._throttleGlobalStreak, limitedCount);
        if (feedHost.Length > 0)
        {
            Owner.BumpThrottleHost(feedHost, limitedCount);
        }

        int win = windowGuess ?? (retryAfters.Count > 0 ? retryAfters.Max() : 0);
        if (win > 0 && feedHost.Length > 0)
        {
            Owner._throttleHostWindowSec[feedHost] = Math.Min(win, 300);
        }

        return new[] { autoFeed, true };
    }

    public async Task<object> RatelimitProbe(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var req = BuildProbeRequest(args, out string url);
        int count = (new RpcArgs(args).NullableInt("count") ?? (20));
        if (count < 1) count = 1;
        int concurrency = (new RpcArgs(args).NullableInt("concurrency") ?? (5));
        if (concurrency < 1) concurrency = 1;
        if (concurrency > 64) concurrency = 64;
        int delayMs = (new RpcArgs(args).NullableInt("delayMs") ?? (0));

        var sem = new SemaphoreSlim(concurrency);
        var sw = System.Diagnostics.Stopwatch.StartNew();

        // 2.5 限流感知：一旦观察到 429/403，后续请求指数退避+抖动，避免过度轰炸。
        int limitedSeen = 0;

        async Task<(int, ReplayResult, long)> SendOne(int idx)
        {
            if (limitedSeen > 0)
            {
                await Task.Delay(AgentContext.BackoffDelayMs(limitedSeen), ct);
            }

            await sem.WaitAsync(ct);
            try
            {
                long start = sw.ElapsedMilliseconds;
                var r = await Owner._replay.SendAsync(req, ct);
                int sc = r.StatusCode;
                if (sc == 429 || sc == 403)
                {
                    Interlocked.Increment(ref limitedSeen);
                }

                return (idx, r, start);
            }
            finally
            {
                sem.Release();
                if (delayMs > 0)
                {
                    await Task.Delay(delayMs, ct);
                }
            }
        }

        var tasks = new List<Task<(int, ReplayResult, long)>>();
        for (int i = 0; i < count; i++)
        {
            tasks.Add(SendOne(i));
        }

        var done = await Task.WhenAll(tasks);

        var (statusCounts, retryAfters, firstLimitedIndex, limitedCount, firstLimitedStart, lastLimitedStart)
            = SummarizeProbeResults(done);

        int? windowGuess = GuessWindow(limitedCount, firstLimitedStart, lastLimitedStart);

        var at = AutoFeedThrottle(args, url, limitedCount, windowGuess, retryAfters, out string feedHost);
        bool autoFeed = at[0];
        bool fed = at[1];

        return new
        {
            ok = true,
            total = count,
            statusCounts,
            rateLimited = limitedCount > 0,
            limitedCount,
            firstLimitedIndex,
            retryAfters,
            windowGuessSec = windowGuess,
            autoFeed,
            fed,
            fedHost = fed ? feedHost : (string?)null,
            fedWindowSec = fed && feedHost.Length > 0 && Owner._throttleHostWindowSec.TryGetValue(feedHost, out int fw) ? fw : (int?)null,
        };
    }

    public object AssertCheck(JsonNode? args)
    {
        string actual = (new RpcArgs(args).Str("actual") ?? (""));
        string op = (new RpcArgs(args).Str("op") ?? ("eq"));
        string? expect = new RpcArgs(args).Str("expect");
        bool pass = EvalScalar(actual, op, expect);
        return new { ok = true, pass, actual, expected = expect, op };
    }

    private static bool EvalScalar(string actual, string op, string? expect)
    {
        switch (op.ToLowerInvariant())
        {
            case "eq": return actual == expect;
            case "ne": return actual != expect;
            case "contains": return actual.Contains(expect ?? "", StringComparison.OrdinalIgnoreCase);
            case "exists": return !string.IsNullOrEmpty(actual);
            case "empty": return string.IsNullOrEmpty(actual);
            case "gt": return int.TryParse(actual, out var a) && int.TryParse(expect, out var b) && a > b;
            case "lt": return int.TryParse(actual, out var a2) && int.TryParse(expect, out var b2) && a2 < b2;
            case "regex":
            case "matches":
                try { return Regex.IsMatch(actual ?? "", expect ?? ""); }
                catch (ArgumentException) { return false; }
            default: return false;
        }
    }

    // ===== Webhook 回调模拟 =====

    public async Task<object> DiffAutoBaseline(JsonNode? args, CancellationToken ct)
    {
        var request = AgentContext.BuildReplayRequest(args?["request"] ?? throw new ArgumentException("缺少 request"));
        int samples = (new RpcArgs(args).NullableInt("samples") ?? (5));
        if (samples < 1)
        {
            samples = 1;
        }

        var ignores = ParseIgnorePatterns(args?["ignorePatterns"] as JsonArray);

        var compareReq = args?["compareWith"] != null ? AgentContext.BuildReplayRequest(args["compareWith"]) : request;

        var baselines = new List<string>();
        for (int i = 0; i < samples; i++)
        {
            var r = await Owner._replay.SendAsync(request, ct);
            baselines.Add(r.ResponseBodyText ?? "");
        }

        var filtered = baselines.Select(t => FilterStableLines(t, ignores)).ToList();
        var stable = new HashSet<string>(filtered[0]);
        foreach (var s in filtered.Skip(1))
        {
            stable.IntersectWith(s);
        }

        bool baselineStable = filtered.Count > 0 && filtered.Skip(1).All(s => s.SequenceEqual(filtered[0]));

        var cmp = await Owner._replay.SendAsync(compareReq, ct);
        var cmpLines = FilterStableLines(cmp.ResponseBodyText ?? "", ignores);
        var added = cmpLines.Except(stable).ToList();
        var removed = stable.Except(cmpLines).ToList();
        int ignoredNoise = CountIgnored(cmp.ResponseBodyText ?? "", ignores);

        return new
        {
            ok = true,
            baselineStable,
            stableLineCount = stable.Count,
            ignorePatternsApplied = ignores.Select(r => r.ToString()).ToList(),
            ignoredNoise,
            deviations = new { added, removed },
        };
    }

    private static List<string> FilterStableLines(string text, List<Regex> ignores)
    {
        var outLines = new List<string>();
        foreach (var l in text.Replace("\r\n", "\n").Split('\n'))
        {
            var t = l.Trim();
            if (t.Length == 0)
            {
                continue;
            }

            if (ignores.Any(re => re.IsMatch(t)))
            {
                continue;
            }

            outLines.Add(t);
        }

        return outLines;
    }

    private static int CountIgnored(string text, List<Regex> ignores)
    {
        if (ignores.Count == 0)
        {
            return 0;
        }

        int n = 0;
        foreach (var l in text.Replace("\r\n", "\n").Split('\n'))
        {
            if (ignores.Any(re => re.IsMatch(l.Trim())))
            {
                n++;
            }
        }

        return n;
    }

    // ===== F6 响应 grep 前置过滤（辅助） =====
    private static JsonArray ParseIdorSessions(JsonNode? args)
    {
        var sessions = args?["sessions"] as JsonArray ?? throw new ArgumentException("缺少 sessions 数组");
        if (sessions.Count < 2)
        {
            throw new ArgumentException("sessions 至少需 2 个命名会话");
        }

        return sessions;
    }

    private static NameValueCollection ParseIdorHeaders(JsonNode? args)
    {
        var headers = new NameValueCollection();
        if (args?["headers"] is JsonArray ha)
        {
            foreach (var h in ha)
            {
                var n = h?["name"]?.GetValue<string>();
                var v = h?["value"]?.GetValue<string>();
                if (n != null)
                {
                    headers[n] = v ?? "";
                }
            }
        }

        return headers;
    }

    private List<ReplayRequest> BuildIdorRequests(
        JsonArray sessions, string url, string method, NameValueCollection headers, string? body)
    {
        var built = new List<ReplayRequest>();
        lock (Owner._sessions)
        {
            foreach (var s in sessions)
            {
                string name = s?.GetValue<string>() ?? throw new ArgumentException("sessions 元素须为字符");
                if (!Owner._sessions.TryGetValue(name, out var node) || node == null)
                {
                    throw RpcException.NotFound($"未找到命名会话 {name}", "sessions");
                }

                var cookie = AgentContext.BuildCookieHeader(node);
                var hdrs = new NameValueCollection();
                hdrs.Add(headers);
                if (!string.IsNullOrEmpty(cookie))
                {
                    hdrs["Cookie"] = cookie;
                }

                built.Add(new ReplayRequest(url, method, hdrs,
                    body == null ? null : Encoding.UTF8.GetBytes(body)));
            }
        }

        return built;
    }

    private static (List<object> Roles, List<string> Verdicts, bool AllSame) BuildIdorRoles(
        JsonArray sessions, ReplayResult[] results, List<Regex> s12Patterns)
    {
        var baseText = results[0].ResponseBodyText ?? "";
        var roles = new List<object>();
        var s12Verdicts = new List<string> { "safe" };
        bool s12AllSame = true;
        for (int i = 1; i < results.Length; i++)
        {
            var (added, removed, unchanged) = DiffLines(baseText, results[i].ResponseBodyText ?? "");
            var (dd, same, verdict) = BuildDenoiseVerdict(
                baseText, results[0].StatusCode, results[0].ResponseBody?.Length ?? 0,
                results[i].ResponseBodyText ?? "", results[i].StatusCode, results[i].ResponseBody?.Length ?? 0,
                s12Patterns);
            s12Verdicts.Add(verdict);
            s12AllSame = s12AllSame && same;
            roles.Add(new
            {
                session = sessions[i]?.GetValue<string>(),
                status = results[i].StatusCode,
                length = results[i].ResponseBody?.Length ?? 0,
                diff = new { addedCount = added.Count, removedCount = removed.Count, unchangedCount = unchanged, added, removed },
                denoisedDiff = dd,
                sameAfterDenoise = same,
                verdict,
            });
        }

        return (roles, s12Verdicts, s12AllSame);
    }

}
