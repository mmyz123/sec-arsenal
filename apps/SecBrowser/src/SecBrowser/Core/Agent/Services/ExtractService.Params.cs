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
    private static bool LooksLikeIdValue(string v)
    {
        if (v.Length < 4)
        {
            return false;
        }

        if (Regex.IsMatch(v, @"^\d{4,}$"))
        {
            return true;
        }

        return Regex.IsMatch(v,
            @"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    }

    /// <summary>参数名按 camel/下划线/数字切词后命中 ID 语义词表。</summary>
    private static bool NameHasIdVocab(string name)
    {
        foreach (Match m in Regex.Matches(name, @"[A-Z]+(?=[A-Z][a-z]|\d|\b)|[A-Z]?[a-z]+|\d+"))
        {
            if (IdVocab.Contains(m.Value.ToLowerInvariant()))
            {
                return true;
            }
        }

        return false;
    }

    private static JsonObject? MakeParamEntry(string? name, string value, string type, Regex? idRe)
    {
        if (string.IsNullOrEmpty(name))
        {
            return null;
        }

        bool vocab = idRe != null ? idRe.IsMatch(name) : NameHasIdVocab(name);
        bool suspicious = vocab || LooksLikeIdValue(value);
        var o = new JsonObject
        {
            ["name"] = name,
            ["value"] = value,
            ["type"] = type,
            ["suspiciousId"] = suspicious,
        };
        if (suspicious)
        {
            o["idKind"] = name;
        }

        return o;
    }

    private static void AddQueryEntries(JsonArray list, string query, Regex? idRe, string type)
    {
        if (string.IsNullOrEmpty(query))
        {
            return;
        }

        string q = query.StartsWith("?") || query.StartsWith("#") ? query[1..] : query;
        int hashQ = q.IndexOf('?');
        if (hashQ >= 0)
        {
            q = q[(hashQ + 1)..];
        }

        if (q.Length == 0)
        {
            return;
        }

        foreach (string pair in q.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            string name = eq >= 0 ? pair[..eq] : pair;
            string value = eq >= 0 ? pair[(eq + 1)..] : "";
            try
            {
                name = Uri.UnescapeDataString(name.Replace('+', ' '));
                value = Uri.UnescapeDataString(value.Replace('+', ' '));
            }
            catch
            {
                // 保留原样
            }

            var entry = MakeParamEntry(name, value, type, idRe);
            if (entry != null)
            {
                list.Add(entry);
            }
        }
    }

    /// <summary>Validate the scope argument: one of forms|dom|url|all, defaulting to all.</summary>
    private static string ResolveParamsScope(JsonNode? args)
    {
        string scope = (new RpcArgs(args).Str("scope") ?? ("all"));
        if (scope is not ("forms" or "dom" or "url" or "all"))
        {
            throw new ArgumentException("scope 必须为 forms|dom|url|all");
        }

        return scope;
    }

    /// <summary>Compile the optional idPattern into a case-insensitive regex, rethrowing a
    /// bad pattern as an ArgumentException with the offending pattern's message.</summary>
    private static Regex? CompileIdPattern(string? idPattern)
    {
        Regex? idRe = null;
        if (!string.IsNullOrEmpty(idPattern))
        {
            try
            {
                idRe = RegexCache.Get(idPattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            }
            catch (ArgumentException ex)
            {
                throw RpcException.Invalid("idPattern 非法正则: " + ex.Message, "idPattern");
            }
        }

        return idRe;
    }

    /// <summary>Run the page-side extraction script and parse its JSON payload.</summary>
    private async Task<JsonObject?> RunExtractScriptAsync(
        BrowserTab tab, string script, CancellationToken ct)
    {
        var outcome = await Owner.CdpEvaluateAsync(tab, ExtractParamsScript, awaitPromise: false, ct).ConfigureAwait(false);
        if (!outcome.Ok || outcome.Value == null)
        {
            throw new InvalidOperationException("页面参数提取失败: " + (outcome.Error ?? "no value"));
        }

        var data = JsonNode.Parse(outcome.Value.ToString()) as JsonObject;
        return data;
    }

    /// <summary>Collect the parameter entries for the requested scope: form inputs, DOM
    /// links (remembering which link each came from) and URL query/hash/path segments.</summary>
    private static JsonArray CollectParamEntries(
        JsonObject? data, string scope, Regex? idRe, out Dictionary<JsonObject, string> linkFromMap)
    {
        var collected = new JsonArray();
        var fromMap = new Dictionary<JsonObject, string>();
        linkFromMap = fromMap;

        if ((scope is "forms" or "dom" or "all") && data?["forms"] is JsonArray forms)
        {
            foreach (var f in forms)
            {
                string name = f?["name"]?.GetValue<string>() ?? "";
                string value = f?["value"]?.GetValue<string>() ?? "";
                string type = f?["type"]?.GetValue<string>() ?? "input";
                string entryType = type == "hidden" ? "hidden" : "input";
                var entry = MakeParamEntry(name, value, entryType, idRe);
                if (entry != null)
                {
                    collected.Add(entry);
                }
            }
        }

        if ((scope is "dom" or "all") && data?["links"] is JsonArray links)
        {
            foreach (var l in links)
            {
                var entry = MakeParamEntry(
                    l?["name"]?.GetValue<string>() ?? "",
                    l?["value"]?.GetValue<string>() ?? "",
                    "query", idRe);
                if (entry != null)
                {
                    collected.Add(entry);
                    string from = l?["from"]?.GetValue<string>() ?? "";
                    if (from.Length > 0)
                    {
                        linkFromMap[entry] = from;
                    }
                }
            }
        }

        if ((scope is "url" or "all") && data?["loc"] is JsonObject loc)
        {
            AddQueryEntries(collected, loc["search"]?.GetValue<string>() ?? "", idRe, "query");
            AddQueryEntries(collected, loc["hash"]?.GetValue<string>() ?? "", idRe, "query");
            string path = loc["pathname"]?.GetValue<string>() ?? "";
            int lastSlash = path.LastIndexOf('/');
            string seg = lastSlash >= 0 ? path[(lastSlash + 1)..] : path;
            if (seg.Length > 0 && LooksLikeIdValue(seg))
            {
                var entry = MakeParamEntry("path", seg, "path", idRe);
                if (entry != null)
                {
                    collected.Add(entry);
                }
            }
        }

        return collected;
    }

    /// <summary>Attach the P8 suggestedCompare hint to every suspiciousId entry. The hint
    /// prefers the link the entry came from, falling back to the page url. It is a pure
    /// heuristic and needs human review, so non-suspicious entries never carry the key.</summary>
    private static void AttachSuggestedCompare(
        JsonArray list, Dictionary<JsonObject, string> linkFromMap, JsonObject? data)
    {
        // P8：suspiciousId 项附带 suggestedCompare 启发建议（纯启发需人工复核；非 suspicious 项不出现该键）
        string pageOrigin = data?["loc"]?["origin"]?.GetValue<string>() ?? "";
        string pageHref = data?["loc"]?["href"]?.GetValue<string>() ?? "";
        string pagePath = data?["loc"]?["pathname"]?.GetValue<string>() ?? "";
        foreach (var node in list)
        {
            if (node is JsonObject o && o["suspiciousId"]?.GetValue<bool>() == true)
            {
                string href = linkFromMap.TryGetValue(o, out var from) ? from : pageHref;
                o["suggestedCompare"] = BuildSuggestedCompare(o, pageOrigin, href, pagePath);
            }
        }
    }
    /// <summary>S11：结构化提取可测 ID 入口。scope=forms 表单字段 / dom=表单+链接查询参数 /
    /// url=当前地址栏 query+路径 ID / all=全部。idPattern 覆盖默认词表（数值/UUID 启发保留）。</summary>
    public async Task<object> ExtractParamsAsync(JsonNode? args, CancellationToken ct)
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

        string scope = ResolveParamsScope(args);
        Regex? idRe = CompileIdPattern(new RpcArgs(args).Str("idPattern"));
        var data = await RunExtractScriptAsync(tab, ExtractParamsScript, ct).ConfigureAwait(false);

        var list = CollectParamEntries(data, scope, idRe, out var linkFromMap);
        AttachSuggestedCompare(list, linkFromMap, data);

        return new
        {
            ok = true,
            scope,
            count = list.Count,
            @params = list,
        };
    }

    private static JsonArray BuildSuggestedCompare(JsonObject entry, string origin, string pageHref, string pagePath)
    {
        var arr = new JsonArray();
        string type = entry["type"]?.GetValue<string>() ?? "query";
        string name = entry["name"]?.GetValue<string>() ?? "";

        string parentPath = pagePath.Length > 0 && pagePath.LastIndexOf('/') > 0
            ? pagePath[..pagePath.LastIndexOf('/')]
            : "";
        bool pathResource = ResourcePathRe.IsMatch(parentPath + "/");

        if (type == "path")
        {
            // 路径段 ID：父资源 + /me（本人基线）+ 复数资源 /list（同类列表对照）
            string conf = pathResource ? "high" : "low";
            string plural = parentPath.Length > 0 && parentPath.EndsWith('s') ? parentPath : parentPath + "s";
            arr.Add(new JsonObject
            {
                ["type"] = "self",
                ["endpoint"] = origin + parentPath + "/me",
                ["confidence"] = conf,
            });
            arr.Add(new JsonObject
            {
                ["type"] = "list",
                ["endpoint"] = origin + plural + "/list",
                ["confidence"] = conf,
            });
        }
        else
        {
            // query/表单 id 参数：本人 vs 相邻 vs 远端 A/B（同端点不同 id）模板
            string conf = pathResource ? "high" : "low";
            string selfEp = string.IsNullOrEmpty(pageHref) ? origin + pagePath : pageHref;
            string abEp = ReplaceQueryValue(selfEp, name, "<otherId>");
            arr.Add(new JsonObject
            {
                ["type"] = "self",
                ["endpoint"] = selfEp,
                ["confidence"] = conf,
            });
            arr.Add(new JsonObject
            {
                ["type"] = "ab",
                ["endpoint"] = abEp,
                ["confidence"] = conf,
            });
        }

        return arr;
    }

    /// <summary>P8：替换 URL query 中指定参数值为占位符（生成 A/B 模板）。</summary>
    private static string ReplaceQueryValue(string url, string name, string newValue)
    {
        try
        {
            int q = url.IndexOf('?');
            if (q < 0)
            {
                return url;
            }

            string prefix = url[..(q + 1)];
            string query = url[(q + 1)..];
            string hash = "";
            int h = query.IndexOf('#');
            if (h >= 0)
            {
                hash = query[h..];
                query = query[..h];
            }

            var pairs = new List<string>();
            foreach (string pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int eq = pair.IndexOf('=');
                string k = eq >= 0 ? pair[..eq] : pair;
                pairs.Add(k.Equals(name, StringComparison.OrdinalIgnoreCase)
                    ? k + "=" + newValue
                    : pair);
            }

            return prefix + string.Join("&", pairs) + hash;
        }
        catch
        {
            return url;
        }
    }

    // ===== P9：SPA 端点提炼（extractEndpoints）=====

    /// <summary>路径段 ID 化模板：≥4 位纯数字段/UUID 段 → {id}（版本号如 v3 保留原样）。</summary>
    private static string TemplateizePath(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return "/";
        }

        var segs = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < segs.Length; i++)
        {
            if (LooksLikeIdValue(segs[i]) || Guid.TryParse(segs[i], out _))
            {
                segs[i] = "{id}";
            }
        }

        return "/" + string.Join("/", segs);
    }

    /// <summary>P9：聚合 packetList 的 XHR/fetch 流量，去重 + 路径模板化 + 参数抽取，直接喂假设通道 A。
    /// 每条端点带 sampleReqId/sampleReqHash——提炼结果可回 packetDetail 取证、可重放，不脱离证据链。</summary>
    public object ExtractEndpoints(JsonNode? args)
    {
        string? filter = new RpcArgs(args).Str("filter");
        bool includeStatic = (new RpcArgs(args).NullableBool("includeStatic") ?? (false));
        int minReq = Math.Max(1, (new RpcArgs(args).NullableInt("minReq") ?? (1)));

        var packets = Owner._packetStore.Snapshot(filter, 5000, out string filterMode, out string? filterHint);
        var groups = new Dictionary<string, (string method, string templateUrl, List<PacketModel> pkts)>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in packets)
        {
            if (p.IsRedirectHop || string.IsNullOrEmpty(p.Url))
            {
                continue;
            }

            string rt = p.ResourceType ?? "";
            bool isXhr = rt.Equals("Xhr", StringComparison.OrdinalIgnoreCase)
                || rt.Equals("xhr", StringComparison.OrdinalIgnoreCase)
                || rt.Equals("Fetch", StringComparison.OrdinalIgnoreCase);
            if (!includeStatic && !isXhr)
            {
                continue;
            }

            string rawPath = Uri.TryCreate(p.Url, UriKind.Absolute, out var pu) ? pu.AbsolutePath : p.Path;
            if (!includeStatic && StaticExtRe.IsMatch(rawPath))
            {
                continue;
            }

            string templateUrl = TemplateizePath(rawPath);
            string key = (string.IsNullOrEmpty(p.Method) ? "GET" : p.Method) + " " + templateUrl;
            if (!groups.TryGetValue(key, out var g))
            {
                g = (p.Method, templateUrl, new List<PacketModel>());
                groups[key] = g;
            }

            g.pkts.Add(p);
        }

        var endpoints = new JsonArray();
        foreach (var g in groups.Values
                     .Where(x => x.pkts.Count >= minReq)
                     .OrderByDescending(x => x.pkts.Count)
                     .ThenBy(x => x.templateUrl, StringComparer.OrdinalIgnoreCase))
        {
            var sample = g.pkts[0];
            string origin = Uri.TryCreate(sample.Url, UriKind.Absolute, out var su)
                ? su.Scheme + "://" + su.Authority
                : "";
            endpoints.Add(new JsonObject
            {
                ["method"] = g.method,
                ["templateUrl"] = g.templateUrl,
                ["params"] = BuildEndpointParams(g.templateUrl, sample, origin),
                ["sampleReqId"] = sample.Id,
                ["sampleReqHash"] = sample.ReqHash,
                ["occurrences"] = g.pkts.Count,
            });
        }

        if (!string.IsNullOrWhiteSpace(filter))
        {
            return new
            {
                ok = true,
                count = endpoints.Count,
                filterMode,
                hint = filterHint,
                endpoints,
            };
        }

        return new
        {
            ok = true,
            count = endpoints.Count,
            endpoints,
        };
    }

    /// <summary>P9a：模板路径里的 {id} 段 → path 参数（suspiciousId 命中时附 high 置信的 self/ab 建议）。</summary>
    private static void AppendPathParams(JsonArray arr, string templateUrl, string samplePath, string origin)
    {
        var tSegs = templateUrl.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var sSegs = samplePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        int idIdx = 0;
        for (int i = 0; i < tSegs.Length; i++)
        {
            if (!tSegs[i].Equals("{id}", StringComparison.Ordinal) || i >= sSegs.Length)
            {
                continue;
            }

            idIdx++;
            string sampleVal = Uri.UnescapeDataString(sSegs[i]);
            var entry = new JsonObject
            {
                ["name"] = "path" + idIdx,
                ["in"] = "path",
                ["sample"] = sampleVal,
                ["suspiciousId"] = LooksLikeIdValue(sampleVal),
            };
            if (entry["suspiciousId"]!.GetValue<bool>())
            {
                string selfEp = origin + "/" + string.Join("/", tSegs.Select((s, j) => j == i ? sampleVal : s));
                string abEp = origin + "/" + string.Join("/", tSegs.Select((s, j) => j == i ? "<otherId>" : s));
                entry["suggestedCompare"] = new JsonArray(
                    new JsonObject { ["type"] = "self", ["endpoint"] = selfEp, ["confidence"] = "high" },
                    new JsonObject { ["type"] = "ab", ["endpoint"] = abEp, ["confidence"] = "high" });
            }

            arr.Add(entry);
        }
    }

    /// <summary>P9b：query 参数（suspiciousId 命中时附 low 置信的 self/ab 建议）。</summary>
    private static void AppendQueryParams(JsonArray arr, string query, PacketModel sample)
    {
        foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            string name = eq >= 0 ? pair[..eq] : pair;
            string value = eq >= 0 ? pair[(eq + 1)..] : "";
            try
            {
                name = Uri.UnescapeDataString(name.Replace('+', ' '));
                value = Uri.UnescapeDataString(value.Replace('+', ' '));
            }
            catch
            {
                // 保留原样
            }

            if (name.Length == 0)
            {
                continue;
            }

            bool susp = NameHasIdVocab(name) || LooksLikeIdValue(value);
            var entry = new JsonObject
            {
                ["name"] = name,
                ["in"] = "query",
                ["sample"] = value,
                ["suspiciousId"] = susp,
            };
            if (susp)
            {
                entry["suggestedCompare"] = new JsonArray(
                    new JsonObject { ["type"] = "self", ["endpoint"] = sample.Url, ["confidence"] = "low" },
                    new JsonObject { ["type"] = "ab", ["endpoint"] = ReplaceQueryValue(sample.Url, name, "<otherId>"), ["confidence"] = "low" });
            }

            arr.Add(entry);
        }
    }

    /// <summary>P9c：x-www-form-urlencoded 请求体参数（只建议 self 对比——无替换过的 URL）。</summary>
    private static void AppendFormBodyParams(JsonArray arr, string bodyText, PacketModel sample)
    {
        foreach (var pair in bodyText.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            string name = eq >= 0 ? pair[..eq] : pair;
            string value = eq >= 0 ? pair[(eq + 1)..] : "";
            if (name.Length == 0)
            {
                continue;
            }

            bool susp = NameHasIdVocab(name) || LooksLikeIdValue(value);
            var entry = new JsonObject
            {
                ["name"] = name,
                ["in"] = "body",
                ["sample"] = value,
                ["suspiciousId"] = susp,
            };
            if (susp)
            {
                entry["suggestedCompare"] = new JsonArray(
                    new JsonObject { ["type"] = "self", ["endpoint"] = sample.Url, ["confidence"] = "low" });
            }

            arr.Add(entry);
        }
    }

    /// <summary>P9d：JSON 请求体字段（值截断 60 字符），解析失败不阻断。</summary>
    private static void AppendJsonBodyParams(JsonArray arr, string bodyText, PacketModel sample)
    {
        try
        {
            if (JsonNode.Parse(bodyText) is not JsonObject jo)
            {
                return;
            }

            foreach (var kv in jo)
            {
                string value = kv.Value?.ToJsonString() ?? "";
                if (value.Length > 60)
                {
                    value = value[..60];
                }

                bool susp = NameHasIdVocab(kv.Key) || LooksLikeIdValue(value.Trim('"'));
                var entry = new JsonObject
                {
                    ["name"] = kv.Key,
                    ["in"] = "body",
                    ["sample"] = value,
                    ["suspiciousId"] = susp,
                };
                if (susp)
                {
                    entry["suggestedCompare"] = new JsonArray(
                        new JsonObject { ["type"] = "self", ["endpoint"] = sample.Url, ["confidence"] = "low" });
                }

                arr.Add(entry);
            }
        }
        catch
        {
            // JSON 解析失败不阻断
        }
    }

    /// <summary>P9：从模板 + 样本包抽参数（path 段 / query / body 表单或 JSON 键），suspiciousId 复用 P8 词表+数值启发，
    /// 命中项附 suggestedCompare（self=样本实 URL、ab=换 id 模板；路径 {id} 高置信、query/body 低置信）。</summary>
    private static JsonArray BuildEndpointParams(string templateUrl, PacketModel sample, string origin)
    {
        var arr = new JsonArray();
        string samplePath = Uri.TryCreate(sample.Url, UriKind.Absolute, out var su2) ? su2.AbsolutePath : sample.Path;

        AppendPathParams(arr, templateUrl, samplePath, origin);

        string query = Uri.TryCreate(sample.Url, UriKind.Absolute, out var su3) ? su3.Query.TrimStart('?') : sample.Query;
        AppendQueryParams(arr, query, sample);

        string bodyText = sample.RequestBodyText;
        if (string.IsNullOrWhiteSpace(bodyText))
        {
            return arr;
        }

        string ctHdr = sample.RequestHeaders?["Content-Type"] ?? "";
        if (ctHdr.Contains("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
        {
            AppendFormBodyParams(arr, bodyText, sample);
        }
        else if (ctHdr.Contains("json", StringComparison.OrdinalIgnoreCase) || bodyText.TrimStart().StartsWith('{'))
        {
            AppendJsonBodyParams(arr, bodyText, sample);
        }

        return arr;
    }
}
