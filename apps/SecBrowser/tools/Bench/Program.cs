using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using SecBrowser.Core;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Sources;
using SecBrowser.Core.WsProxy;

static class Bench
{
    static readonly string Log = "bench.log";
    static void L(string s) { File.AppendAllText(Log, s + "\n"); }

    static FingerRules.Input BuildInput()
    {
        var input = new FingerRules.Input();
        input.ResponseHeaders["Server"] = new List<string> { "Apache/2.4.39 (Win64) OpenSSL/1.1.1b mod_fcgid/2.3.9a" };
        input.ResponseHeaders["X-Powered-By"] = new List<string> { "PHP/7.3.4" };
        input.ResponseHeaders["Set-Cookie"] = new List<string> { "PHPSESSID=abc; path=/" };
        input.CookieNames.Add("PHPSESSID");
        input.RequestUrls.Add("http://127.0.0.1/pikachu/vul/burteforce/");
        input.JsFileNames.Add("jquery-2.1.4.min.js");
        input.JsFileNames.Add("bootstrap.min.js");
        input.JsFileNames.Add("bootstrap.css");
        input.JsFileNames.Add("font-awesome.min.css");
        input.JsFileNames.Add("jquery-ui-1.11.4.min.js");
        input.JsFileNames.Add("jquery.sparkline.min.js");
        input.SourceText = "<!doctype html><html><head><link href='https://fonts.googleapis.com/css?family=Open+Sans'><script>/*! Bootstrap v3.3.6 */</script></head><body></body></html>";
        return input;
    }

    static double Measure(Action act, int iters)
    {
        act(); act();
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < iters; i++) act();
        return sw.Elapsed.TotalMilliseconds;
    }

    static void BenchModule(string label, IReadOnlyList<string> patterns, string sample, RegexOptions opts, Func<Regex, string, string> apply, int iters)
    {
        double naive = Measure(() => { foreach (var p in patterns) { var re = new Regex(p, opts); apply(re, sample); } }, iters);
        double cached = Measure(() => { foreach (var p in patterns) { var re = RegexCache.Get(p, opts); apply(re, sample); } }, iters);
        double speedup = naive / Math.Max(cached, 1e-9);
        L($"  [{label}] iters={iters} patterns={patterns.Count}  naive={naive:F1}ms cached={cached:F1}ms speedup={speedup:F2}x");
    }

    static void Main()
    {
        File.Delete(Log);
        L("START");
        L("=== regex cache per-module ===");
        var srcPatterns = new[] { @"(?i)<input[^>]+name=""([^""]+)""", @"(?i)<form[^>]+action=""([^""]+)""", @"(?i)id=""([a-z0-9_]+)""", @"(?i)type=""password""", @"(?i)<a[^>]+href=""([^""]+)""" };
        BenchModule("AgentActions.SourceExtract", srcPatterns, "<form action='/login'><input name='user'><input type='password'><a href='/x'>y</a></form>", RegexOptions.Singleline | RegexOptions.IgnoreCase, (re, s) => { re.Matches(s); return ""; }, 1500);
        var ignorePatterns = new[] { @"(?i)\.css$", @"(?i)\.png$", @"(?i)static/", @"(?i)/assets/" };
        BenchModule("AgentActions.diff.ignorePatterns", ignorePatterns, "/app/static/main.css", RegexOptions.IgnoreCase | RegexOptions.Compiled, (re, s) => { re.IsMatch(s); return ""; }, 1500);
        var mrFind = new[] { @"(?i)token=\w+", @"(?i)sessionid=[a-z0-9]+", @"(?i)Bearer\s+\S+" };
        BenchModule("MatchReplaceController.ReplaceIn", mrFind, "GET /x?token=abc&sessionid=zzz HTTP/1.1", RegexOptions.IgnoreCase | RegexOptions.Compiled, (re, s) => re.Replace(s, "[x]"), 1500);
        var macroPat = new[] { @"__([a-zA-Z0-9_]+)__", @"\{\{([^}]+)\}\}", @"\[\[([^\]]+)\]\]" };
        BenchModule("MacroEngine.Extractor", macroPat, "hi __u__ and {{tok}} and [[x]] end", RegexOptions.Singleline | RegexOptions.Compiled, (re, s) => { re.Matches(s); return ""; }, 1500);
        var tcPat = new[] { @"\d+", @"[a-z]+", @"\s+" };
        BenchModule("ToolHandoff.RegexCount", tcPat, "abc 123 def 456 ghi 789", RegexOptions.Compiled, (re, s) => { var m = re.Match(s); while (m.Success) m = m.NextMatch(); return ""; }, 1500);

        L("=== FingerRules.Run throughput ===");
        var fi = BuildInput();
        int fpIters = 4000;
        double fpMs = Measure(() => FingerRules.Run(fi), fpIters);
        L($"  FingerRules.Run x{fpIters} = {fpMs:F1}ms -> {fpIters / (fpMs / 1000.0):F0} ops/sec");
        var r = FingerRules.Run(fi);
        int total = r.Server.Count + r.Component.Count + r.Technology.Count + r.Framework.Count + r.Security.Count + r.Cdn.Count;
        L("  sanity entries=..." );
        L("  jsLibs: " + string.Join(", ", r.JsLibs.Select(e => e.Name + (e.Version == null ? "" : "/" + e.Version))));
        L("DONE");
        L("");
        BenchSiteSource();
        L("ALLDONE");
        L("");
        BenchCodec();
        L("CODECDONE");
        L("");
        BenchB64();
        L("B64DONE");
        L("");
        BenchPacketStore();
        L("PKTDONE");
        L("");
        BenchWs();
        L("WSDONE");
        L("");
        InterceptBench.Run();
        L("ICEPDONE");
        L("");
        ReplayBench.Run();
        L("REPLAYDONE");
    }

    // ---- SiteSourceStore 搜索：旧算法(每次命中 O(文件长度) 数行号) vs 新算法(增量 O(文件长度)) ----
    static void BenchSiteSource()
    {
        L("=== SiteSourceStore.Search / SearchInFile ===");
        // 构造 1 个 ~1.5MB 的内容，needle 均匀出现约每 300 字符一次 -> 约 5000 次命中
        var needle = "SEARCHME";
        var sb = new StringBuilder();
        int matches = 0;
        var rnd = new Random(42);
        while (sb.Length < 1_500_000)
        {
            sb.Append("Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor. ");
            if (rnd.Next(3) == 0) { sb.Append(needle).Append(' '); matches++; }
        }
        string content = sb.ToString();
        L($"  built content length={content.Length} approxMatches={matches}");

        var store = new SiteSourceStore();
        store.AddResponse("http://example.com/big.js", "text/javascript", System.Text.Encoding.UTF8.GetBytes(content));

        // 抽出现实文件集合给旧算法复刻用
        var files = new List<(string Path, string Content)>();
        foreach (var n in store.GetRoots()) Collect(n, files);

        int iters = 300;
        // --- Search(needle, maxResults=100) ---
        double newSearch = Measure(() => store.Search(needle, 100), iters);
        double oldSearch = Measure(() => OldSearch(files, needle, 100), iters);
        L($"  Search(needle,100) x{iters}: old={oldSearch:F1}ms new={newSearch:F1}ms speedup={oldSearch / Math.Max(newSearch, 1e-9):F1}x");

        // --- SearchInFile(needle) 无上限：旧算法随命中数线性变慢，限定老算法 maxResults=500 作对照 ---
        var fileNode = store.GetNodeByPath("example.com/big.js");
        string fpath = fileNode!.Path;
        int sifIters = 100;
        double newSif = Measure(() => store.SearchInFile(fpath, needle), sifIters);
        double oldSif = Measure(() => OldSearchInFile(files, needle, 500), sifIters);
        L($"  SearchInFile(needle) x{sifIters}: old(cap500)={oldSif:F1}ms new(all {files[0].Content.Length} chars)={newSif:F1}ms");

        // 正确性校验：新旧结果必须一致（index/line/snippet），取前 500 条对比
        var nr = store.Search(needle, 100);
        var or = OldSearch(files, needle, 100);
        bool same = nr.Count == or.Count;
        for (int i = 0; same && i < nr.Count; i++)
        {
            if (nr[i].Index != or[i].Index || nr[i].Line != or[i].Line || nr[i].Snippet != or[i].Snippet) same = false;
        }
        var nrAll = store.SearchInFile(fpath, needle);
        var orAll = OldSearchInFile(files, needle, 500);
        bool sameSif = nrAll.Count >= 500 && orAll.Count == 500;
        for (int i = 0; sameSif && i < 500; i++)
        {
            if (nrAll[i].Index != orAll[i].Index || nrAll[i].Line != orAll[i].Line || nrAll[i].Snippet != orAll[i].Snippet) sameSif = false;
        }
        L($"  correctness: Search new={nr.Count}/old={or.Count} identical={same}; SearchInFile new={nrAll.Count}/old(cap500)={orAll.Count} identical={sameSif}");
    }

    static void Collect(SourceNode n, List<(string, string)> acc)
    {
        if (!n.IsFolder)
        {
            if (n.Content != null) acc.Add((n.Path, n.Content));
        }
        foreach (var c in n.Children) Collect(c, acc);
    }

    // 复刻旧算法（每命中调用 CountLines，O(文件长度) 每次）
    static List<SourceMatch> OldSearch(List<(string Path, string Content)> files, string needle, int maxResults)
    {
        var results = new List<SourceMatch>();
        if (string.IsNullOrWhiteSpace(needle)) return results;
        foreach (var file in files)
        {
            string content = file.Content;
            int searchFrom = 0;
            while (results.Count < maxResults)
            {
                int idx = content.IndexOf(needle, searchFrom, StringComparison.OrdinalIgnoreCase);
                if (idx < 0) break;
                int line = OldCountLines(content, idx);
                int start = Math.Max(0, idx - 60);
                int len = Math.Min(180, content.Length - start);
                string snippet = (start > 0 ? "…" : "") + content.Substring(start, len).Replace("\n", " ") + "…";
                results.Add(new SourceMatch(file.Path, idx, line, snippet));
                searchFrom = idx + Math.Max(1, needle.Length);
            }
        }
        return results;
    }

    static List<SourceMatch> OldSearchInFile(List<(string Path, string Content)> files, string needle, int maxResults)
    {
        var results = new List<SourceMatch>();
        if (string.IsNullOrWhiteSpace(needle) || files.Count == 0) return results;
        string content = files[0].Content;
        int searchFrom = 0;
        while (results.Count < maxResults)
        {
            int idx = content.IndexOf(needle, searchFrom, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) break;
            int line = OldCountLines(content, idx);
            int start = Math.Max(0, idx - 50);
            int len = Math.Min(160, content.Length - start);
            string snippet = (start > 0 ? "…" : "") + content.Substring(start, len).Replace("\n", " ") + "…";
            results.Add(new SourceMatch(files[0].Path, idx, line, snippet));
            searchFrom = idx + Math.Max(1, needle.Length);
        }
        return results;
    }

    static int OldCountLines(string content, int index)
    {
        int line = 1;
        for (int i = 0; i < index && i < content.Length; i++) if (content[i] == '\n') line++;
        return line;
    }

    // ---- Codec.HexEncode / HexDecode：查表直写 vs 每字节 ToString/Substring ----
    static void BenchCodec()
    {
        L("=== Codec.HexEncode / HexDecode ===");
        var rnd = new Random(7);
        var data = new byte[200_000];
        rnd.NextBytes(data);
        int iters = 1000;

        double newEnc = Measure(() => Codec.HexEncode(data), iters);
        double oldEnc = Measure(() => OldHexEncode(data), iters);
        L($"  HexEncode x{iters} (200KB): old={oldEnc:F1}ms new={newEnc:F1}ms speedup={oldEnc / Math.Max(newEnc, 1e-9):F1}x");

        string hex = Codec.HexEncode(data);
        double newDec = Measure(() => Codec.HexDecode(hex), iters);
        double oldDec = Measure(() => OldHexDecode(hex), iters);
        L($"  HexDecode x{iters}: old={oldDec:F1}ms new={newDec:F1}ms speedup={oldDec / Math.Max(newDec, 1e-9):F1}x");

        bool sameEnc = OldHexEncode(data) == hex;
        bool sameDec = OldHexDecode(hex).AsSpan().SequenceEqual(data.AsSpan());
        L($"  correctness: encodeIdentical={sameEnc} decodeIdentical={sameDec}");
    }

    // ---- Codec.Base64Url：单次遍历直写 vs 旧 TrimEnd+Replace 多次分配 ----
    static void BenchB64()
    {
        L("=== Codec.Base64Url ===");
        var rnd = new Random(11);
        var samples = new List<byte[]>();
        for (int k = 0; k < 50; k++)
        {
            var b = new byte[rnd.Next(0, 4096)];
            rnd.NextBytes(b);
            samples.Add(b);
        }
        int iters = 5000;

        double newEnc = Measure(() => { foreach (var s in samples) _ = Codec.Base64UrlEncode(s); }, iters);
        double oldEnc = Measure(() => { foreach (var s in samples) _ = OldB64Encode(s); }, iters);
        L($"  Base64UrlEncode x{iters} x50: old={oldEnc:F1}ms new={newEnc:F1}ms speedup={oldEnc / Math.Max(newEnc, 1e-9):F1}x");

        var encoded = samples.Select(Codec.Base64UrlEncode).ToList();
        double newDec = Measure(() => { foreach (var e in encoded) _ = Codec.Base64UrlDecode(e); }, iters);
        double oldDec = Measure(() => { foreach (var e in encoded) _ = OldB64Decode(e); }, iters);
        L($"  Base64UrlDecode x{iters} x50: old={oldDec:F1}ms new={newDec:F1}ms speedup={oldDec / Math.Max(newDec, 1e-9):F1}x");

        bool same = true;
        for (int i = 0; i < samples.Count; i++)
        {
            if (OldB64Encode(samples[i]) != Codec.Base64UrlEncode(samples[i])) { same = false; break; }
            if (!OldB64Decode(encoded[i]).AsSpan().SequenceEqual(Codec.Base64UrlDecode(encoded[i]).AsSpan())) { same = false; break; }
        }
        L($"  correctness: identical={same}");
    }

    static string OldB64Encode(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    static byte[] OldB64Decode(string s)
    {
        s = s.Replace('-', '+').Replace('_', '/');
        try { return Convert.FromBase64String(PadBase64(s)); }
        catch (FormatException) { return Array.Empty<byte>(); }
    }

    static string PadBase64(string s)
    {
        int pad = s.Length % 4;
        return pad == 0 ? s : s + new string('=', 4 - pad);
    }

    static string OldHexEncode(byte[] data)
    {
        var sb = new StringBuilder(data.Length * 2);
        foreach (var b in data) sb.Append(b.ToString("x2"));
        return sb.ToString();
    }

    static byte[] OldHexDecode(string hex)
    {
        hex = hex.Trim().Replace(" ", "").Replace("-", "");
        var bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        return bytes;
    }

    // ---- PacketStore.GetById：新增 _byId 字典索引 O(1) vs 旧线性扫描 O(n) ----
    static void BenchPacketStore()
    {
        L("=== PacketStore.GetById ===");
        var store = new PacketStore();
        int n = 1500;
        for (int i = 0; i < n; i++)
        {
            var p = new PacketModel { Id = store.ReserveId(), Url = "http://x.com/p" + i, Host = "x.com", Method = "GET", StatusCode = 200 };
            store.Add(p);
        }

        var rnd = new Random(123);
        var sampleIds = new List<long>();
        for (int i = 0; i < 100; i++) sampleIds.Add(rnd.Next(1, n + 1));
        var all = store.Snapshot().ToArray();

        int iters = 3000;
        double newGet = Measure(() => { foreach (var id in sampleIds) store.GetById(id); }, iters);
        double oldGet = Measure(() =>
        {
            foreach (var id in sampleIds)
            {
                foreach (var p in all)
                {
                    if (p.Id == id) break;
                }
            }
        }, iters);
        L($"  GetById x{iters} (100 random/iter, {n} packets): old={oldGet:F1}ms new={newGet:F1}ms speedup={oldGet / Math.Max(newGet, 1e-9):F1}x");

        bool same = true;
        foreach (var id in sampleIds)
        {
            var a = store.GetById(id);
            PacketModel? b = null;
            foreach (var p in all) if (p.Id == id) { b = p; break; }
            if ((a == null) != (b == null) || (a != null && b != null && a.Id != b.Id)) { same = false; break; }
        }
        L($"  correctness: identical={same}");
    }

    // ---- MiniWsServer 帧编解码：去掩码滚动索引 vs i%4；WriteFrame 定长缓冲 vs List<byte>+ToArray ----
    static void BenchWs()
    {
        L("=== MiniWsServer frame codec ===");
        var rnd = new Random(99);
        int len = 1_000_000;
        var payload = new byte[len];
        rnd.NextBytes(payload);
        var mask = new byte[] { 0x12, 0x34, 0x56, 0x78 };

        int iters = 200;
        double newUn = Measure(() =>
        {
            var buf = (byte[])payload.Clone();
            int m = 0;
            for (long i = 0; i < buf.Length; i++) { buf[i] ^= mask[m]; if (++m == 4) m = 0; }
        }, iters);
        double oldUn = Measure(() =>
        {
            var buf = (byte[])payload.Clone();
            for (long i = 0; i < buf.Length; i++) buf[i] ^= mask[i % 4];
        }, iters);
        L($"  Unmask x{iters} (1MB): old(i%4)={oldUn:F1}ms new(rolling)={newUn:F1}ms speedup={oldUn / Math.Max(newUn, 1e-9):F2}x");

        // WriteFrame：真实用定长缓冲，旧版用 List<byte>+ToArray。
        // 大帧(1MB)：差异被 1MB 拷贝淹没，属噪声；小帧(128B 高频控制帧)：每帧省一次 List+ToArray 分配才显效。
        var data = payload;
        int wIters = 5000;
        double newW = Measure(() => { using var ms = new MemoryStream(); MiniWsServer.WriteFrameAsync(ms, 0x1, data, default).GetAwaiter().GetResult(); }, wIters);
        double oldW = Measure(() => { using var ms = new MemoryStream(); OldWriteFrame(ms, 0x1, data); }, wIters);
        L($"  WriteFrame x{wIters} (1MB): old(List+ToArray)={oldW:F1}ms new(fixedbuf)={newW:F1}ms speedup={oldW / Math.Max(newW, 1e-9):F2}x (大帧噪声)");

        var small = new byte[128];
        int sIters = 200_000;
        double newS = Measure(() => { using var ms = new MemoryStream(); MiniWsServer.WriteFrameAsync(ms, 0x1, small, default).GetAwaiter().GetResult(); }, sIters);
        double oldS = Measure(() => { using var ms = new MemoryStream(); OldWriteFrame(ms, 0x1, small); }, sIters);
        L($"  WriteFrame x{sIters} (128B): old(List+ToArray)={oldS:F1}ms new(fixedbuf)={newS:F1}ms speedup={oldS / Math.Max(newS, 1e-9):F2}x");

        // 一致性：真实 ReadFrame 往返
        using (var ms2 = new MemoryStream())
        {
            MiniWsServer.WriteFrameAsync(ms2, 0x1, payload, default).GetAwaiter().GetResult();
            ms2.Position = 0;
            var (op, dec) = MiniWsServer.ReadFrameAsync(ms2, default).GetAwaiter().GetResult();
            bool same = op == 0x1 && dec.AsSpan().SequenceEqual(payload.AsSpan());
            L($"  roundtrip correctness: identical={same}");
        }
    }

    static void OldWriteFrame(Stream stream, int opcode, byte[] data)
    {
        var header = new List<byte> { (byte)(0x80 | (opcode & 0x0F)) };
        if (data.Length < 126) header.Add((byte)data.Length);
        else if (data.Length <= ushort.MaxValue) { header.Add(126); header.Add((byte)(data.Length >> 8)); header.Add((byte)(data.Length & 0xFF)); }
        else { header.Add(127); for (int i = 7; i >= 0; i--) header.Add((byte)((long)data.Length >> (8 * i) & 0xFF)); }
        stream.Write(header.ToArray(), 0, header.Count);
        stream.Write(data, 0, data.Length);
        stream.Flush();
    }
}
