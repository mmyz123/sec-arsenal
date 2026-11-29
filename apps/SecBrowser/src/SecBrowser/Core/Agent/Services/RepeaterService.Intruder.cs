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
    private static async Task<List<List<string>>> ParseIntruderPayloadsAsync(JsonNode? args, CancellationToken ct)
    {
        var lists = new List<List<string>>();
        if (args?["lists"] is JsonArray multi)
        {
            foreach (var l in multi)
            {
                var inner = new List<string>();
                if (l is JsonArray la)
                {
                    foreach (var x in la)
                    {
                        var s = x?.GetValue<string>();
                        if (s != null)
                        {
                            inner.Add(s);
                        }
                    }
                }

                lists.Add(inner);
            }
        }
        else if (args?["payloads"] is JsonArray pa)
        {
            var sniper = new List<string>();
            foreach (var x in pa)
            {
                var s = x?.GetValue<string>();
                if (s != null)
                {
                    sniper.Add(s);
                }
            }

            lists.Add(sniper);
        }
        else if (new RpcArgs(args).Str("wordlistFile") is string wf && File.Exists(wf))
        {
            var lines = await File.ReadAllLinesAsync(wf, ct);
            lists.Add(lines.Where(l => l.Length > 0).ToList());
        }

        if (lists.Count == 0 && args?["payloadGen"] is JsonObject gen)
        {
            lists.Add(GeneratePayloads(gen));
        }

        if (lists.Count == 0)
        {
            throw new ArgumentException("缺少 payloads / lists / wordlistFile / payloadGen");
        }

        return ProcessPayloads(lists, args);
    }

    /// <summary>内置生成器：numbers / range / null，不依赖外部字典文件。</summary>
    internal static List<string> GeneratePayloads(JsonObject gen)
    {
        string type = (gen["type"]?.GetValue<string>() ?? "numbers").ToLowerInvariant();
        int count = gen["count"]?.GetValue<int>() ?? 10;
        if (count < 1 || count > 10000)
        {
            throw new ArgumentException("payloadGen.count 必须在 1..10000");
        }

        int step = gen["step"]?.GetValue<int>() ?? 1;
        if (step == 0)
        {
            throw new ArgumentException("payloadGen.step 不能为 0");
        }

        switch (type)
        {
            case "null":
                return Enumerable.Repeat("", count).ToList();
            case "range":
                int from = gen["from"]?.GetValue<int>() ?? 0;
                int to = gen["to"]?.GetValue<int>() ?? from + count - 1;
                if ((long)(to - from) / step >= 10000)
                {
                    throw new ArgumentException("payloadGen range 过大");
                }

                var values = new List<string>();
                for (int i = from; step > 0 ? i <= to : i >= to; i += step)
                {
                    values.Add(i.ToString());
                }

                return values;
            default:
                int start = gen["start"]?.GetValue<int>() ?? 1;
                return Enumerable.Range(0, count).Select(i => (start + i * step).ToString()).ToList();
        }
    }

    /// <summary>按 payloadProcess 数组依次加工每个载荷；不传时原样返回。</summary>
    internal static List<List<string>> ProcessPayloads(List<List<string>> lists, JsonNode? args)
    {
        var steps = new RpcArgs(args).Arr("payloadProcess");
        if (steps == null || steps.Count == 0)
        {
            return lists;
        }

        var ops = new List<(string Op, string Value)>();
        foreach (var step in steps)
        {
            string op = (step?["op"]?.GetValue<string>() ?? "").ToLowerInvariant();
            string value = step?["value"]?.GetValue<string>() ?? "";
            if (op.Length > 0)
            {
                ops.Add((op, value));
            }
        }

        if (ops.Count == 0)
        {
            return lists;
        }

        return lists.Select(list => list.Select(p => ops.Aggregate(p, ApplyPayloadOp)).ToList()).ToList();
    }

    private static string ApplyPayloadOp(string payload, (string Op, string Value) step)
    {
        switch (step.Op)
        {
            case "prefix": return step.Value + payload;
            case "suffix": return payload + step.Value;
            case "base64": return Convert.ToBase64String(Encoding.UTF8.GetBytes(payload));
            case "base64url": return Codec.Base64UrlEncode(Encoding.UTF8.GetBytes(payload));
            case "url": return Uri.EscapeDataString(payload);
            case "hex": return Codec.HexEncode(Encoding.UTF8.GetBytes(payload));
            case "upper": return payload.ToUpperInvariant();
            case "lower": return payload.ToLowerInvariant();
            case "reverse": return new string(payload.Reverse().ToArray());
            case "trim": return payload.Trim();
            default: return payload;
        }
    }

    private async Task<(int? ProbedWindow, int AppliedDelay)> ProbeIntruderDelayAsync(
        string url, string method, NameValueCollection headers, string? body,
        JsonNode? args, double throttleMargin, int appliedDelay, CancellationToken ct)
    {
        int? probedWindow = null;
        if (new RpcArgs(args).NullableBool("autoThrottle") == true)
        {
            var probeReq = new ReplayRequest(url, method, headers, body == null ? null : Encoding.UTF8.GetBytes(body));
            var probe = await Owner.ExtractSvc.RatelimitProbe(BuildProbeArgs(probeReq), ct);
            var pj = JsonSerializer.SerializeToNode(probe); // O24: 对象直转节点，免 Serialize→Parse
            int? w = pj?["windowGuessSec"]?.GetValue<int>();
            if (w != null && w > 0)
            {
                probedWindow = w;
                appliedDelay = Math.Max(appliedDelay, (int)(w.Value * 1000 * throttleMargin));
            }
        }

        return (probedWindow, appliedDelay);
    }


    /// <summary>headers 数组式 [{name,value}] -> NameValueCollection；name 为 null 的项跳过。</summary>
    private static NameValueCollection ParseIntruderHeaders(JsonNode? args)
    {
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

        return headers;
    }

    /// <summary>
    /// 按 mode 展开待发送组合：clusterbomb 笛卡尔积、pitchfork 按位配对、
    /// batteringram 同一个载荷灌进所有位置、否则 sniper（取首列表单值）。
    /// internal 仅供单元测试直接验证组合形态，生产路径仍由 BuildIntruderCombos 调用。
    /// </summary>
    private static IEnumerable<List<string>> BuildIntruderCombos(string mode, List<List<string>> lists)
        => BuildIntruderComboPlan(mode, lists);

    internal static IEnumerable<List<string>> BuildIntruderComboPlan(string mode, List<List<string>> lists)
    {
        if (mode == "clusterbomb" && lists.Count > 1)
        {
            return Cartesian(lists);
        }

        if (mode == "pitchfork" && lists.Count > 1)
        {
            int n = lists.Min(l => l.Count);
            return Enumerable.Range(0, n).Select(i => lists.Select(l => l[i]).ToList());
        }

        if (mode == "batteringram" && lists.Count > 1)
        {
            // 同一载荷重复到每个位置，位置标记 §0§/§1§ 都拿到同一个值。
            return lists[0].Select(p => Enumerable.Repeat(p, lists.Count).ToList());
        }

        return lists[0].Select(p => new List<string> { p });
    }

    /// <summary>
    /// F7 动态限速状态：遇 429/Retry-After 提高后续 delay。
    /// 原先是 IntruderAsync 里的 currentDelay 局部变量加 delayLock 对象，
    /// 闭包捕获后随方法拆分收拢成显式参数传递。
    /// </summary>
    private sealed class IntruderThrottleState
    {
        public int CurrentDelay;
        public readonly object Lock = new();
    }

    /// <summary>Resolve the request template: when no url is given but a raw request
    /// with markers is, parse it into url/method/headers/body first, then read the
    /// marker used to split payloads.</summary>
    private static (JsonNode? Args, string Url, string Method, string? Body, string Marker) ResolveIntruderRequest(
        JsonNode? args)
    {
        // 支持原始报文模板：request 里含 §标记§ 时解析成 url/method/headers/body 再跑。
        if (string.IsNullOrEmpty(new RpcArgs(args).Str("url")) &&
            new RpcArgs(args).Str("request") is string rawTemplate)
        {
            args = RawRequestParser.ToArgs(rawTemplate, args);
        }

        string url = new RpcArgs(args).RequireString("url");
        string method = (new RpcArgs(args).Str("method") ?? ("GET"));
        string? body = new RpcArgs(args).Str("body");
        string marker = (new RpcArgs(args).Str("marker") ?? ("§"));

        return (args, url, method, body, marker);
    }

    /// <summary>Build the run plan: the payload lists and their combinations, the
    /// probe-derived delay window, and the concurrency facilities (semaphore plus the
    /// pre-allocated result slots, written directly by index so no per-result lock and
    /// no final sort are needed).</summary>
    private async Task<(string Mode, IEnumerable<List<string>> Combos, int AppliedDelay, int? ProbedWindow,
        int Concurrency, int MaxResults, IntruderThrottleState Throttle, SemaphoreSlim Sem)> BuildIntruderPlanAsync(
        JsonNode? args, string url, string method,
        System.Collections.Specialized.NameValueCollection headers, string? body,
        CancellationToken ct)
    {
        var lists = await ParseIntruderPayloadsAsync(args, ct);
        string mode = (new RpcArgs(args).Str("mode") ?? ("sniper"));
        var combos = BuildIntruderCombos(mode, lists);
        double throttleMargin = (new RpcArgs(args).NullableDouble("throttleMargin") ?? (1.2));
        int appliedDelay = (new RpcArgs(args).NullableInt("delayMs") ?? (0));
        int? probedWindow = null;
        (probedWindow, appliedDelay) = await ProbeIntruderDelayAsync(
            url, method, headers, body, args, throttleMargin, appliedDelay, ct);
        int concurrency = Math.Clamp((new RpcArgs(args).NullableInt("concurrency") ?? (1)), 1, 32);
        int maxResults = (new RpcArgs(args).NullableInt("maxResults") ?? (2000));
        var throttle = new IntruderThrottleState { CurrentDelay = appliedDelay };
        var sem = new SemaphoreSlim(concurrency);

        return (mode, combos, appliedDelay, probedWindow, concurrency, maxResults, throttle, sem);
    }

    /// <summary>Run every combo, capped at maxResults. Each request writes its dto into
    /// a pre-allocated slot by index, so the results come back ordered without a
    /// per-result lock or a final sort.</summary>
    private async Task<int> RunIntruderBatchAsync(
        IEnumerable<List<string>> combos, string url, string method, string marker, string? body,
        System.Collections.Specialized.NameValueCollection headers, bool autoThrottle,
        IntruderThrottleState throttle, JsonNode? args, string? match, int previewMaxLen,
        bool intruderEffective, (int idx, object dto, int status, int length)[] dtos,
        SemaphoreSlim sem, int maxResults, CancellationToken ct)
    {
        // 预分配数组按 myIdx 直接写入，去掉每结果 lock 与结束后 OrderBy（高并发下显著降竞争）
        var slots = dtos;
        int counter = 0;
        var tasks = new List<Task>();
        foreach (var combo in combos)
        {
            if (counter >= maxResults)
            {
                break;
            }

            int myIdx = counter++;
            var payloadsForRequest = combo;
            tasks.Add(Task.Run(
                () => RunIntruderRequestAsync(
                    myIdx, payloadsForRequest, url, method, marker, body, headers,
                    autoThrottle, throttle, args, match, previewMaxLen, intruderEffective,
                    slots, sem, ct),
                ct));
        }
        await Task.WhenAll(tasks);

        return counter;
    }

    /// <summary>Post-run shaping: optionally keep only the results that differ from the
    /// baseline status/length, and summarise the status counts plus the length stats.
    /// allBaseline marks the "every response looked the same" outcome.</summary>
    private static (List<object> Results, Dictionary<int, int> StatusCounts,
        List<int> Lengths, double AvgLen, bool AllBaseline) SummarizeIntruderResults(
        (int idx, object dto, int status, int length)[] dtos, int counter,
        bool onlyAnomalies, int? baselineStatus, int? baselineLength)
    {
        // dtos 已按下标 0..counter-1 有序写入，直接截取有效区间，省去排序
        var ordered = dtos.Take(counter).ToList();
        var resultsAll = ordered.Select(x => x.dto).ToList();
        List<object> finalResults = resultsAll;
        if (onlyAnomalies)
        {
            finalResults = ordered
                .Where(x => (baselineStatus.HasValue && x.status != baselineStatus.Value)
                         || (baselineLength.HasValue && x.length != baselineLength.Value))
                .Select(x => x.dto)
                .ToList();
        }

        var statusCounts = ordered.GroupBy(x => x.status).ToDictionary(g => g.Key, g => g.Count());
        var lengths = ordered.Select(x => x.length).ToList();
        double avgLen = lengths.Count > 0 ? lengths.Average() : 0;
        bool allBaseline = onlyAnomalies && finalResults.Count == 0;

        return (finalResults, statusCounts, lengths, avgLen, allBaseline);
    }

    public async Task<object> IntruderAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var (resolvedArgs, url, method, body, marker) = ResolveIntruderRequest(args);
        args = resolvedArgs;

        var headers = ParseIntruderHeaders(args);
        string? match = new RpcArgs(args).Str("match");
        bool autoThrottle = new RpcArgs(args).NullableBool("autoThrottle") == true;
        bool onlyAnomalies = new RpcArgs(args).NullableBool("onlyAnomalies") == true;
        int? baselineStatus = new RpcArgs(args).NullableInt("baselineStatus");
        int? baselineLength = new RpcArgs(args).NullableInt("baselineLength");
        int previewMaxLen = Math.Clamp((new RpcArgs(args).NullableInt("previewMaxLen") ?? (120)), 0, 2000);
        bool intruderInclude = new RpcArgs(args).Bool("includeBody");
        bool intruderEffective = Economy.WantsBody(intruderInclude);

        var (mode, combos, appliedDelay, probedWindow, concurrency, maxResults, throttle, sem) =
            await BuildIntruderPlanAsync(args, url, method, headers, body, ct).ConfigureAwait(false);

        // 预分配数组按 myIdx 直接写入，去掉每结果 lock 与结束后 OrderBy（高并发下显著降竞争）
        var dtos = new (int idx, object dto, int status, int length)[maxResults];

        int counter = await RunIntruderBatchAsync(
            combos, url, method, marker, body, headers, autoThrottle, throttle, args, match,
            previewMaxLen, intruderEffective, dtos, sem, maxResults, ct).ConfigureAwait(false);

        var (finalResults, statusCounts, lengths, avgLen, allBaseline) =
            SummarizeIntruderResults(dtos, counter, onlyAnomalies, baselineStatus, baselineLength);

        return new
        {
            ok = true,
            sent = counter,
            mode,
            appliedDelayMs = throttle.CurrentDelay,
            probedWindowSec = probedWindow,
            results = finalResults,
            summary = new
            {
                allBaseline,
                statusCounts,
                lengthStats = new
                {
                    min = lengths.Count > 0 ? lengths.Min() : 0,
                    max = lengths.Count > 0 ? lengths.Max() : 0,
                    avg = avgLen,
                },
            },
        };
    }

    /// <summary>
    /// 执行单个 payload 组合：等待信号量 -> 限速延迟 -> 套标记 -> 发送 -> F7 动态回退 -> 写入结果槽位。
    /// 结果按 myIdx 直接写入预分配数组，去掉每结果加锁与结束后排序。
    /// </summary>
    private async Task RunIntruderRequestAsync(
        int myIdx, List<string> payloadsForRequest,
        string url, string method, string marker, string? body, NameValueCollection headers,
        bool autoThrottle, IntruderThrottleState throttle,
        JsonNode? args, string? match, int previewMaxLen, bool intruderEffective,
        (int idx, object dto, int status, int length)[] dtos,
        SemaphoreSlim sem, CancellationToken ct)
    {
        await sem.WaitAsync(ct);
        try
        {
                    int d;
                    lock (throttle.Lock) d = throttle.CurrentDelay;
                    if (d > 0)
                    {
                        await Task.Delay(d, ct);
                    }
                    string u = SubstituteMarkers(url, marker, payloadsForRequest);
                    string? b = body == null ? null : SubstituteMarkers(body, marker, payloadsForRequest);
                    var h = new NameValueCollection();
                    foreach (string? k in headers.AllKeys)
                    {
                        if (k != null)
                        {
                            h[k] = SubstituteMarkers(headers[k] ?? "", marker, payloadsForRequest);
                        }
                    }

                    var req = new ReplayRequest(u, method, h, b == null ? null : Encoding.UTF8.GetBytes(b));
                    var r = await Owner._replay.SendAsync(req, ct);
        // F7 动态回退：遇 429/Retry-After 提高后续限流
                    if (autoThrottle && r.StatusCode == 429)
                    {
                        var ra = r.ResponseHeaders?["Retry-After"];
                        if (!string.IsNullOrEmpty(ra) && int.TryParse(ra, out int raSec) && raSec > 0)
                        {
                            lock (throttle.Lock)
                            {
                                throttle.CurrentDelay = Math.Max(throttle.CurrentDelay, raSec * 1000);
                            }
                        }
                    }
                    // F6 响应 grep 前置过滤
                    List<string> hits;
                    bool matched = false;
                    string preview;
                    List<object> grepContext;
                    if (!string.IsNullOrEmpty(match))
                    {
                        int ctxScope = ParseScopeInt(args, "matchContext", MatchContextMap, 0);
                        bool regex = ParseScopeInt(args, "matchScope", MatchScopeMap, 0) == 1;
                        int ctxLines = Math.Clamp((new RpcArgs(args).NullableInt("contextLines") ?? (2)), 0, 50);
                        var scopeText = ScopeText(r, req, ctxScope);
                        var g = GrepLines(scopeText, match, regex, ctxLines);
                        matched = g.matched;
                        hits = g.hits;
                        grepContext = g.grepContext;
                        preview = matched ? string.Join("\n", hits.Take(5)) : "(无命中)";
                    }
                    else
                    {
                        hits = new List<string>();
                        grepContext = new List<object>();
                        preview = (r.ResponseBodyText ?? "").Length > 300
                            ? (r.ResponseBodyText ?? "").Substring(0, 300)
                            : (r.ResponseBodyText ?? "");
                    }

                    string? finalPreview = preview;
                    if (previewMaxLen > 0 && finalPreview.Length > previewMaxLen)
                    {
                        finalPreview = finalPreview.Substring(0, previewMaxLen) + "…";
                    }

                    List<string> finalHits = hits;
                    List<object> finalGc = grepContext;
                    if (!intruderEffective)
                    {
                        finalPreview = "";
                        finalHits = new List<string>();
                        finalGc = new List<object>();
                    }
                    lock (throttle.Lock) d = throttle.CurrentDelay;
                    dtos[myIdx] = BuildIntruderDto(myIdx, payloadsForRequest, r, req,
                        args, match, previewMaxLen, intruderEffective);
                }
                catch (Exception ex)
                {
                    dtos[myIdx] = BuildIntruderErrorDto(myIdx, payloadsForRequest, ex);
                }
        finally
        {
            sem.Release();
        }
    }

    /// <summary>
    /// 组装单条 intruder 结果 DTO：F6 grep 命中 / preview 截断 / economy 省略 body 三段逻辑。
    /// 返回 dto 及其 status/length 供调用方写入预分配数组。
    /// </summary>
    private static (int idx, object dto, int status, int length) BuildIntruderDto(
        int myIdx, List<string> payloadsForRequest, ReplayResult r, ReplayRequest req,
        JsonNode? args, string? match, int previewMaxLen, bool intruderEffective)
    {
                    List<string> hits;
                    bool matched = false;
                    string preview;
                    List<object> grepContext;
                    // T5：preview 是否被切过。300 字符硬截与 previewMaxLen 两处都要计入，
                    // 否则调用方看到 preview 只有 120 字时分不清「体就这么短」与「被截了」。
                    bool previewTruncated = false;
                    if (!string.IsNullOrEmpty(match))
                    {
                        int ctxScope = ParseScopeInt(args, "matchContext", MatchContextMap, 0);
                        bool regex = ParseScopeInt(args, "matchScope", MatchScopeMap, 0) == 1;
                        int ctxLines = Math.Clamp((new RpcArgs(args).NullableInt("contextLines") ?? (2)), 0, 50);
                        var scopeText = ScopeText(r, req, ctxScope);
                        var g = GrepLines(scopeText, match, regex, ctxLines);
                        matched = g.matched;
                        hits = g.hits;
                        grepContext = g.grepContext;
                        preview = matched ? string.Join("\n", hits.Take(5)) : "(无命中)";
                    }
                    else
                    {
                        hits = new List<string>();
                        grepContext = new List<object>();
                        string fullBody = r.ResponseBodyText ?? "";
                        previewTruncated = fullBody.Length > 300;
                        preview = previewTruncated ? fullBody.Substring(0, 300) : fullBody;
                    }

                    string? finalPreview = preview;
                    if (previewMaxLen > 0 && finalPreview.Length > previewMaxLen)
                    {
                        finalPreview = finalPreview.Substring(0, previewMaxLen) + "…";
                        previewTruncated = true;
                    }

                    List<string> finalHits = hits;
                    List<object> finalGc = grepContext;
                    if (!intruderEffective)
                    {
                        finalPreview = "";
                        finalHits = new List<string>();
                        finalGc = new List<object>();
                    }

                    // T5：bodyOmitted 与 repeater.send 同源（Economy.WantsBody），不另造判断。
                    // bodyFullLen 取 DecodedBody.fullLen（解码后完整长度），不用
                    // r.ResponseBodyText.Length——后者在解压/解码后与真实体长不一致。
                    // 求 fullLen 时传 max=0 走「不截断」分支，只取长度、不产生截断副作用。
                    var previewBody = Economy.TruncateBody(r.ResponseBodyText, 0);
                    bool previewOmitted = !intruderEffective;

        return (myIdx, new
                {
                    index = myIdx,
                    payload = string.Join("|", payloadsForRequest),
                    status = r.StatusCode,
                    length = r.ResponseBody?.Length ?? 0,
                    timeMs = r.TotalTimeMs,
                    error = r.Error,
                    matched,
                    hits = finalHits,
                    grepContext = finalGc,
                    preview = finalPreview,
                    bodyOmitted = previewOmitted,
                    bodyFullLen = previewBody.fullLen,
                    // 没取体就没有「preview 被切」这回事，与 bodyOmitted 保持一致。
                    previewTruncated = !previewOmitted && previewTruncated,
                    bodyDecodeError = previewBody.decodeError,
        }, r.StatusCode, r.ResponseBody?.Length ?? 0);
    }

    /// <summary>单条请求抛异常时的兜底 DTO（status=0, length=0, error=消息）。</summary>
    private static (int idx, object dto, int status, int length) BuildIntruderErrorDto(
        int myIdx, List<string> payloadsForRequest, Exception ex)
    {
        return (myIdx, new
                {
                    index = myIdx,
                    payload = string.Join("|", payloadsForRequest),
                    status = 0,
                    length = 0,
                    timeMs = 0,
                    error = ex.Message,
                    preview = "",
                    // T5：字段集合必须与成功行一致——否则调用方按 channel 取字段时，
                    // 失败组合会静默缺键（JSON 里没有 key 与 key=null 是两种语义）。
                    bodyOmitted = false,
                    bodyFullLen = 0,
                    previewTruncated = false,
                    bodyDecodeError = (string?)null,
                }, 0, 0);
    }

    internal static string SubstituteMarkers(string s, string marker, List<string> payloads)
    {
        if (string.IsNullOrEmpty(s) || !s.Contains(marker))
        {
            return s;
        }

        // Positional markers: §0§, §1§, ... reference the N-th payload list.
        s = _positionalMarkerRegex.Replace(s, m =>
        {
            int i = int.Parse(m.Groups[1].Value);
            return i < payloads.Count ? payloads[i] : m.Value;
        });

        // Plain markers: replaced by the first payload (sniper mode).
        if (payloads.Count > 0 && s.Contains(marker))
        {
            s = s.Replace(marker, payloads[0]);
        }

        return s;
    }

    private static IEnumerable<List<string>> Cartesian(List<List<string>> lists)
    {
        IEnumerable<List<string>> acc = new List<List<string>> { new() };
        foreach (var l in lists)
        {
            acc = acc.SelectMany(p =>
                l.Select(x =>
                {
                    var n = new List<string>(p);
                    n.Add(x);
                    return n;
                }));
        }

        return acc;
    }

    // ===== Packet search / export / import / diff =====
}
