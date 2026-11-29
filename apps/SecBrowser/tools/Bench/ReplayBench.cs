using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;

// 录制回放基准：HAR 导出/导入与 Replay 请求构建（纯逻辑，headless 可跑）；
// 真机回放 SendAsync 需桌面/可达目标，由环境变量 BENCH_REPLAY_TARGET 触发，否则跳过。
internal static class ReplayBench
{
    const string Log = "bench.log";
    static void L(string s) => File.AppendAllText(Log, s + "\n");

    static List<PacketModel> Gen(int n)
    {
        var list = new List<PacketModel>(n);
        var rnd = new Random(7);
        for (int i = 0; i < n; i++)
        {
            var body = Encoding.UTF8.GetBytes("field" + i + "=value" + rnd.Next());
            list.Add(new PacketModel
            {
                Id = i + 1,
                StartedAt = DateTimeOffset.UtcNow,
                Url = "https://example.com/api/" + i,
                Method = "POST",
                RequestHeaders = new NameValueCollection { ["Content-Type"] = "application/x-www-form-urlencoded" },
                ResponseHeaders = new NameValueCollection { ["Content-Type"] = "text/plain" },
                RequestBody = body,
                ResponseBody = Encoding.UTF8.GetBytes("ok" + i),
                BodySize = ("ok" + i).Length,
            });
        }
        return list;
    }

    public static void Run()
    {
        L("=== Recorded-replay: HAR 导出/导入 + Replay 构建 ===");
        int n = 2000;
        var packets = Gen(n);
        string har = HarConverter.ToHar(packets);
        L($"  HAR size: {har.Length / 1024} KB ({n} 条记录)");

        int iters = 50;
        double fromT = Measure(() => HarConverter.FromHar(har), iters);
        var parsed = HarConverter.FromHar(har);
        L($"  FromHar x{iters}: {fromT:F1}ms (~{har.Length / 1024 / (fromT / iters / 1000.0):F0} KB/s)");

        double oldFromT = Measure(() => OldFromHar(har), iters);
        L($"  FromHar old(JsonNode) x{iters}: {oldFromT:F1}ms speedup(new JsonDocument)={oldFromT / Math.Max(fromT, 1e-9):F1}x");

        bool same = parsed.Count == packets.Count;
        string? firstDiff = null;
        for (int i = 0; i < packets.Count; i++)
        {
            var a = packets[i];
            var b = parsed[i];
            if (a.Url != b.Url) { firstDiff = $"[{i}] Url a='{a.Url}' b='{b.Url}'"; break; }
            if (a.Method != b.Method) { firstDiff = $"[{i}] Method a='{a.Method}' b='{b.Method}'"; break; }
            if (a.StatusCode != b.StatusCode) { firstDiff = $"[{i}] StatusCode a={a.StatusCode} b={b.StatusCode}"; break; }
            if (a.StatusText != b.StatusText) { firstDiff = $"[{i}] StatusText a='{a.StatusText}' b='{b.StatusText}'"; break; }
            if (a.MimeType != b.MimeType) { firstDiff = $"[{i}] MimeType a='{a.MimeType}' b='{b.MimeType}'"; break; }
            if (a.BodySize != b.BodySize) { firstDiff = $"[{i}] BodySize a={a.BodySize} b={b.BodySize}"; break; }
            if (!Seq(a.RequestBody, b.RequestBody)) { firstDiff = $"[{i}] RequestBody"; break; }
            if (!Seq(a.ResponseBody, b.ResponseBody)) { firstDiff = $"[{i}] ResponseBody"; break; }
            if (!HeadersEq(a.RequestHeaders, b.RequestHeaders)) { firstDiff = $"[{i}] ReqHeaders a={a.RequestHeaders.Count} b={b.RequestHeaders.Count}"; break; }
            if (!HeadersEq(a.ResponseHeaders, b.ResponseHeaders)) { firstDiff = $"[{i}] ResHeaders a={a.ResponseHeaders.Count} b={b.ResponseHeaders.Count}"; break; }
        }
        if (firstDiff != null) same = false;
        L($"  correctness: roundtrip identical={same} (count={parsed.Count}) firstDiff={firstDiff ?? "none"}");

        double importT = Measure(() =>
        {
            var store = new PacketStore();
            store.ImportHarText(har);
        }, iters);
        var store2 = new PacketStore();
        int imported = store2.ImportHarText(har);
        L($"  ImportHarText x{iters}: {importT:F1}ms (imported={imported})");

        double buildT = Measure(() =>
        {
            foreach (var p in parsed) _ = ReplayEngine.BuildFromPacket(p);
        }, iters);
        L($"  BuildFromPacket x{iters} x{n}: {buildT:F1}ms (pure, 无网络)");

        string? target = Environment.GetEnvironmentVariable("BENCH_REPLAY_TARGET");
        if (!string.IsNullOrEmpty(target) && Uri.TryCreate(target, UriKind.Absolute, out var uri))
        {
            L($"  [live] SendAsync -> {target}");
            try
            {
                var engine = new ReplayEngine();
                var req = ReplayEngine.BuildFromPacket(parsed[0]);
                var res = engine.SendAsync(req, CancellationToken.None).GetAwaiter().GetResult();
                L($"  [live] status={res.StatusCode}");
            }
            catch (Exception ex) { L($"  [live] error={ex.GetType().Name}: {ex.Message}"); }
        }
        else
        {
            L("  [live] SKIP (headless；桌面环境设 BENCH_REPLAY_TARGET=http://... 运行真实回放)");
        }
    }

    static double Measure<T>(Func<T> f, int iters)
    {
        f(); f();
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < iters; i++) f();
        return sw.Elapsed.TotalMilliseconds;
    }
    static double Measure(Action a, int iters)
    {
        a(); a();
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < iters; i++) a();
        return sw.Elapsed.TotalMilliseconds;
    }

    static bool Seq(byte[]? a, byte[]? b)
    {
        if (a == null || b == null) return a == null && b == null;
        return a.AsSpan().SequenceEqual(b.AsSpan());
    }

    // 复刻旧实现（JsonNode 可变 DOM），用于同进程内对比 JsonDocument 版本的真实加速比。
    static List<PacketModel> OldFromHar(string harJson, long startId = 1)
    {
        var result = new List<PacketModel>();
        JsonNode? node = JsonNode.Parse(harJson);
        var entries = node?["log"]?["entries"]?.AsArray();
        if (entries == null) return result;
        long id = startId;
        foreach (var entryNode in entries)
        {
            var entry = entryNode?.AsObject();
            if (entry == null) continue;
            var request = entry["request"]?.AsObject();
            var response = entry["response"]?.AsObject();
            if (request == null || response == null) continue;
            string url = request["url"]?.GetValue<string>() ?? "";
            string method = request["method"]?.GetValue<string>() ?? "";
            int statusCode = (int?)response["status"]?.GetValue<int>() ?? 0;
            string statusText = response["statusText"]?.GetValue<string>() ?? "";
            var reqHeaders = new NameValueCollection();
            if (request["headers"] is JsonArray reqHdrs)
                foreach (var h in reqHdrs) { var nm = h?["name"]?.GetValue<string>(); var vl = h?["value"]?.GetValue<string>(); if (nm != null) reqHeaders[nm] = vl ?? ""; }
            var resHeaders = new NameValueCollection();
            if (response["headers"] is JsonArray resHdrs)
                foreach (var h in resHdrs) { var nm = h?["name"]?.GetValue<string>(); var vl = h?["value"]?.GetValue<string>(); if (nm != null) resHeaders[nm] = vl ?? ""; }
            byte[]? reqBody = DecodeBody(request["postData"]?["text"]?.GetValue<string>());
            byte[]? resBody = DecodeBody(response["content"]?["text"]?.GetValue<string>());
            var uri = TryParseUri(url);
            result.Add(new PacketModel
            {
                Id = id++,
                TabId = 0,
                StartedAt = ParseDate(entry["startedDateTime"]?.GetValue<string>()) ?? DateTimeOffset.Now.AddSeconds(-1),
                CompletedAt = DateTimeOffset.Now,
                Url = url,
                Method = method,
                Host = uri?.Host ?? "",
                Path = uri?.AbsolutePath ?? "",
                Query = uri?.Query.TrimStart('?') ?? "",
                Scheme = uri?.Scheme ?? "",
                MimeType = response["content"]?["mimeType"]?.GetValue<string>() ?? "",
                ResourceType = "har",
                StatusCode = statusCode,
                StatusText = statusText,
                RequestHeaders = reqHeaders,
                ResponseHeaders = resHeaders,
                RequestBody = reqBody,
                ResponseBody = resBody,
                BodySize = resBody?.Length ?? 0,
                IsRequestComplete = true,
            });
        }
        return result;
    }

    static byte[]? DecodeBody(string? text) => string.IsNullOrEmpty(text) ? null : Encoding.UTF8.GetBytes(text);
    static Uri? TryParseUri(string url) { try { return new Uri(url); } catch { return null; } }
    static DateTimeOffset? ParseDate(string? s) => DateTimeOffset.TryParse(s, out var dt) ? dt : null;

    static bool HeadersEq(NameValueCollection a, NameValueCollection b)
    {
        if (a.Count != b.Count) return false;
        foreach (string? k in a.AllKeys)
        {
            if (k == null || a[k] != b[k]) return false;
        }
        return true;
    }
}
