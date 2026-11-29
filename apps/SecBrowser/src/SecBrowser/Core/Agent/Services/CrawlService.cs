using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace SecBrowser.Core.Agent;

/// <summary>
/// scan.crawl：受 scope 约束的轻量爬虫。用 repeater.send 发请求（自动入册 packet store），
/// 从 HTML 里抽链接/表单/脚本地址，BFS 展开到深度与页数上限。
/// 不解析 JS 渲染后的动态链接（那部分用 browser.extractEndpoints）。
/// </summary>
internal sealed class CrawlService
{
    private readonly AgentContext Owner;
    internal CrawlService(AgentActions owner) => Owner = new AgentContext(owner);

    public async Task<object> CrawlAsync(JsonNode? args, CancellationToken ct)
    {
        var a = new RpcArgs(args);
        string startUrl = a.RequireString("startUrl");
        if (!Uri.TryCreate(startUrl, UriKind.Absolute, out var start) ||
            (start.Scheme != Uri.UriSchemeHttp && start.Scheme != Uri.UriSchemeHttps))
        {
            throw RpcException.Invalid("startUrl 必须是 http(s) 绝对地址", "startUrl");
        }

        int maxPages = a.Int("maxPages", 30);
        int maxDepth = a.Int("maxDepth", 3);
        int delayMs = a.Int("delayMs", 0);
        if (maxPages < 1 || maxPages > 200 || maxDepth < 1 || maxDepth > 10 || delayMs < 0 || delayMs > 60000)
        {
            throw RpcException.Invalid("maxPages 1..200, maxDepth 1..10, delayMs 0..60000", "maxPages");
        }

        var allowed = a.Strings("allowedHosts");
        if (allowed.Count == 0)
        {
            allowed = new[] { start.Host };
        }

        bool includeExternal = a.NullableBool("includeExternal") ?? false;
        bool includeSitemap = a.NullableBool("includeSitemap") ?? true;
        var queue = new Queue<(Uri Url, int Depth)>();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pages = new List<object>();
        var discovered = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        int skipped = 0;

        queue.Enqueue((start, 0));
        visited.Add(Normalize(start));
        while (queue.Count > 0 && pages.Count < maxPages)
        {
            var (url, depth) = queue.Dequeue();
            if (delayMs > 0)
            {
                await Task.Delay(delayMs, ct).ConfigureAwait(false);
            }

            var requestArgs = new JsonObject
            {
                ["url"] = url.AbsoluteUri,
                ["method"] = "GET",
                ["useBrowserSession"] = true,
                ["includeBody"] = true,
                ["bodyMaxLen"] = 200000,
            };
            var respNode = JsonNode.Parse(JsonSerializer.Serialize(
                await Owner.Owner.RepeaterSvc.RepeaterSend(requestArgs, ct).ConfigureAwait(false)))!.AsObject();
            string body = respNode["responseBody"]?.GetValue<string>() ?? "";
            var links = ExtractLinks(body, url);
            if (includeSitemap && depth == 0)
            {
                foreach (string discoveryPath in DiscoveryPaths)
                {
                    var discoveryUri = new Uri(start, discoveryPath);
                    var discoveryArgs = new JsonObject
                    {
                        ["url"] = discoveryUri.AbsoluteUri,
                        ["method"] = "GET",
                        ["useBrowserSession"] = false,
                        ["includeBody"] = true,
                        ["bodyMaxLen"] = 200000,
                    };
                    var discoveryResp = JsonNode.Parse(JsonSerializer.Serialize(
                        await Owner.Owner.RepeaterSvc.RepeaterSend(discoveryArgs, ct).ConfigureAwait(false)))!.AsObject();
                    string discoveryBody = discoveryResp["responseBody"]?.GetValue<string>() ?? "";
                    foreach (string found in ParseDiscovery(discoveryBody, discoveryUri))
                    {
                        discovered.Add(found);
                        if (Uri.TryCreate(found, UriKind.Absolute, out var foundUri)
                            && (includeExternal || IsAllowed(foundUri.Host, allowed))
                            && visited.Add(Normalize(foundUri))
                            && depth + 1 <= maxDepth)
                        {
                            queue.Enqueue((foundUri, depth + 1));
                        }
                    }
                }
            }
            foreach (string link in links)
            {
                discovered.Add(link);
                if (!Uri.TryCreate(link, UriKind.Absolute, out var next) ||
                    (next.Scheme != Uri.UriSchemeHttp && next.Scheme != Uri.UriSchemeHttps))
                {
                    skipped++;
                    continue;
                }

                if (!includeExternal && !IsAllowed(next.Host, allowed))
                {
                    skipped++;
                    continue;
                }

                string key = Normalize(next);
                if (!visited.Add(key) || depth + 1 > maxDepth)
                {
                    skipped++;
                    continue;
                }

                queue.Enqueue((next, depth + 1));
            }

            pages.Add(new
            {
                url = url.AbsoluteUri,
                depth,
                status = respNode["status"]?.GetValue<int>() ?? 0,
                links = links.Count,
                reqId = respNode["reqId"]?.GetValue<long>() ?? 0,
            });
        }

        return new
        {
            ok = true,
            startUrl = start.AbsoluteUri,
            pages = pages.Count,
            skipped,
            visited = pages.ToArray(),
            discovered = discovered.Take(1000).ToArray(),
            hint = "所有请求经 repeater.send 入册，可用 scan.sitemap / evidence.export 继续分析",
        };
    }

    private static readonly string[] DiscoveryPaths = { "/robots.txt", "/sitemap.xml" };

    /// <summary>从 robots.txt 的 Sitemap: 行和 sitemap.xml 的 &lt;loc&gt; 中抽 URL。</summary>
    internal static List<string> ParseDiscovery(string text, Uri baseUri)
    {
        var result = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(text))
        {
            return new List<string>();
        }

        foreach (Match m in Regex.Matches(text, @"(?im)^\s*Sitemap\s*:\s*(\S+)"))
        {
            if (Uri.TryCreate(baseUri, m.Groups[1].Value.Trim(), out var u)) result.Add(u.AbsoluteUri);
        }

        foreach (Match m in Regex.Matches(text, @"<loc>\s*([^<\s]+)\s*</loc>", RegexOptions.IgnoreCase))
        {
            if (Uri.TryCreate(baseUri, m.Groups[1].Value.Trim(), out var u)) result.Add(u.AbsoluteUri);
        }

        return result.ToList();
    }

    internal static List<string> ExtractLinks(string html, Uri baseUri)
    {
        var result = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(html))
        {
            return new List<string>();
        }

        foreach (string pattern in LinkPatterns)
        {
            foreach (Match m in Regex.Matches(html, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
            {
                string raw = m.Groups[1].Value.Trim();
                if (raw.Length == 0 || raw.StartsWith('#') || raw.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase)
                    || raw.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase)
                    || raw.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (Uri.TryCreate(baseUri, raw, out var resolved)
                    && (resolved.Scheme == Uri.UriSchemeHttp || resolved.Scheme == Uri.UriSchemeHttps))
                {
                    result.Add(resolved.AbsoluteUri);
                }
            }
        }

        return result.ToList();
    }

    private static readonly string[] LinkPatterns =
    {
        @"<a\b[^>]*?href\s*=\s*[""']([^""']+)[""']",
        @"<form\b[^>]*?action\s*=\s*[""']([^""']+)[""']",
        @"<script\b[^>]*?src\s*=\s*[""']([^""']+)[""']",
        @"<(?:img|iframe|source)\b[^>]*?src\s*=\s*[""']([^""']+)[""']",
        @"<link\b[^>]*?href\s*=\s*[""']([^""']+)[""']",
        @"https?://[^\s""'<>]+",
    };

    private static bool IsAllowed(string host, IReadOnlyList<string> allowed)
        => allowed.Any(h => string.Equals(h, host, StringComparison.OrdinalIgnoreCase)
            || (h.StartsWith('.') && host.EndsWith(h, StringComparison.OrdinalIgnoreCase)));

    private static string Normalize(Uri uri)
    {
        var b = new UriBuilder(uri) { Fragment = "" };
        return b.Uri.AbsoluteUri;
    }
}
