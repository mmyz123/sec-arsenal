using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Diagnostics;
using System.Text;
using CefSharp;
using SecBrowser.Core.Intercept;

// 基准 InterceptController.TryHold 的 BodyContains 命中判定：新增 _bodyText 懒解码缓存后，
// 同一请求在多个 BodyContains 断点间只解码一次（旧实现每个断点都重新解码）。
internal static class InterceptBench
{
    const string Log = "bench.log";
    static void L(string s) => File.AppendAllText(Log, s + "\n");

    sealed class StubReq : IRequest
    {
        public string? Method { get; set; } = "POST";
        public string? Url { get; set; } = "http://x.com/login";
        public NameValueCollection? Headers => new NameValueCollection();
        private IPostData? _pd;
        public StubReq(byte[] body) => _pd = new StubPostData(body);
        public IPostData? PostData { get => _pd; set => _pd = value; }
        public void SetHeaderByName(string n, string v, bool o) { }
        public void InitializePostData() { }
    }

    sealed class StubPostData : IPostData
    {
        public IList<IPostDataElement> Elements { get; }
        public StubPostData(byte[] body) => Elements = new List<IPostDataElement> { new StubElem(body) };
        public void RemoveElements() { }
        public IPostDataElement CreatePostDataElement() => new StubElem();
        public void AddElement(IPostDataElement e) => Elements.Add(e);
    }

    sealed class StubElem : IPostDataElement
    {
        public byte[]? Bytes { get; set; }
        public PostDataElementType Type { get; set; } = PostDataElementType.Bytes;
        public StubElem() { }
        public StubElem(byte[] b) { Bytes = b; Type = PostDataElementType.Bytes; }
    }

    sealed class StubCb : IRequestCallback
    {
        public bool IsDisposed => false;
        public void Continue(bool allow) { }
    }

    public static void Run()
    {
        L("=== InterceptController.TryHold (BodyContains 缓存) ===");
        int n = 50;
        // 200KB 请求体，不含 "zzz"：旧实现会在 50 个 BodyContains 断点上各解码一次，新实现缓存后仅一次。
        var sb = new StringBuilder();
        var rnd = new Random(5);
        while (sb.Length < 200_000) sb.Append("data_field=").Append(rnd.Next(100000)).Append('&');
        var bodyBytes = Encoding.UTF8.GetBytes(sb.ToString());

        var bps = new List<BreakpointRule>();
        for (int i = 0; i < n; i++) bps.Add(new BreakpointRule { BodyContains = "zzz" });

        var ctrl = new InterceptController();
        ctrl.Enabled = true;
        ctrl.SetBreakpoints(bps);

        var req = new StubReq(bodyBytes);
        int iters = 5000;
        double newT = Measure(() => ctrl.TryHold(1, req, new StubCb()), iters);

        double oldT = Measure(() =>
        {
            foreach (var bp in bps)
            {
                if (!string.IsNullOrEmpty(bp.BodyContains))
                {
                    var body = bodyBytes == null ? "" : Encoding.UTF8.GetString(bodyBytes);
                    if (!body.Contains(bp.BodyContains, StringComparison.OrdinalIgnoreCase)) continue;
                }
            }
        }, iters);

        L($"  TryHold x{iters} ({n} 非命中 BodyContains 断点, 200KB 体): old(decode/断点)={oldT:F1}ms new(cached)={newT:F1}ms speedup={oldT / Math.Max(newT, 1e-9):F1}x");

        var item = ctrl.TryHold(2, req, new StubCb());
        L($"  correctness: newReturnsNull={item == null} (一致：均不应命中)");
    }

    static double Measure(Action act, int iters)
    {
        act(); act();
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < iters; i++) act();
        return sw.Elapsed.TotalMilliseconds;
    }
}
