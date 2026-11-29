using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SecBrowser.Core.Packets;

namespace SecBrowser.Core.Agent;

/// <summary>
/// scan.sitemap：从已抓包构建站点地图（Burp Target 的轻量对应）。
/// 只读 packet store，不发请求；路径模板化用于把同类端点聚在一起。
/// </summary>
internal sealed class SitemapService
{
    private readonly AgentContext Owner;
    internal SitemapService(AgentActions owner) => Owner = new AgentContext(owner);

    public object Build(JsonNode? args)
    {
        var a = new RpcArgs(args);
        long afterId = a.NullableLong("afterId") ?? 0;
        string? sessionId = a.Str("sessionId");
        string? hostFilter = a.Str("host");
        int limit = a.Int("limit", 1000);
        if (limit < 1 || limit > 10000)
        {
            throw RpcException.Invalid("limit 必须在 1..10000", "limit");
        }

        var packets = Owner._packetStore.Snapshot()
            .Where(p => p.Id > afterId && (sessionId == null || p.Session == sessionId))
            .Where(p => hostFilter == null
                || p.Host.Contains(hostFilter, StringComparison.OrdinalIgnoreCase))
            .OrderBy(p => p.Id)
            .Take(limit)
            .ToList();

        var groups = new Dictionary<string, EndpointAgg>(StringComparer.Ordinal);
        foreach (var p in packets)
        {
            string template = NormalizePath(p.Path);
            string key = p.Host + "\n" + p.Method + "\n" + template;
            if (!groups.TryGetValue(key, out var agg))
            {
                agg = new EndpointAgg(p.Host, p.Method, template);
                groups[key] = agg;
            }

            agg.Add(p);
        }

        var hosts = groups.Values
            .GroupBy(g => g.Host, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Select(g => new
            {
                host = g.Key,
                endpoints = g.OrderBy(e => e.Path).Select(e => e.ToNode()).ToArray(),
            }).ToArray();

        return new
        {
            ok = true,
            scanned = packets.Count,
            summary = new
            {
                hosts = hosts.Length,
                endpoints = groups.Count,
                requests = packets.Count,
            },
            hosts,
            hint = "路径已做数字/UUID 模板化；interesting 为启发式标记，需人工确认",
        };
    }

    internal static string NormalizePath(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return "/";
        }

        string s = Regex.Replace(path, @"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "{uuid}");
        s = Regex.Replace(s, @"/\d+(?=/|$)", "/{id}");
        s = Regex.Replace(s, @"[?&](token|sid|nonce|session)=[^&]+", "?$1={value}");
        return s.Length == 0 ? "/" : s;
    }

    private sealed class EndpointAgg
    {
        private readonly HashSet<int> _statuses = new();
        private readonly HashSet<string> _mimes = new(StringComparer.OrdinalIgnoreCase);
        private static readonly string[] InterestingWords =
            { "admin", "api", "internal", "test", "config", "backup", "upload", "debug", "actuator" };

        public EndpointAgg(string host, string method, string path)
        {
            Host = host;
            Method = method;
            Path = path;
        }

        public string Host { get; }
        public string Method { get; }
        public string Path { get; }
        public int Count { get; private set; }
        public long FirstReqId { get; private set; }
        public long LastReqId { get; private set; }

        public void Add(PacketModel p)
        {
            Count++;
            if (FirstReqId == 0 || p.Id < FirstReqId) FirstReqId = p.Id;
            if (p.Id > LastReqId) LastReqId = p.Id;
            if (p.StatusCode > 0) _statuses.Add(p.StatusCode);
            if (!string.IsNullOrEmpty(p.MimeType)) _mimes.Add(p.MimeType);
        }

        public object ToNode()
        {
            bool interesting = InterestingWords.Any(w => Path.Contains(w, StringComparison.OrdinalIgnoreCase))
                || _statuses.Any(s => s is 401 or 403 or 500)
                || !string.Equals(Method, "GET", StringComparison.OrdinalIgnoreCase);
            return new
            {
                method = Method,
                path = Path,
                count = Count,
                statuses = _statuses.OrderBy(x => x).ToArray(),
                mimes = _mimes.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray(),
                firstReqId = FirstReqId,
                lastReqId = LastReqId,
                interesting,
            };
        }
    }
}
