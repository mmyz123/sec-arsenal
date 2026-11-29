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

internal sealed partial class PacketService
{
    /// <summary>C 阶层：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal PacketService(AgentActions owner) => Owner = new AgentContext(owner);

    /// <summary>Apply dedup (method+url, case-insensitive) then paging. Snapshot order is
    /// oldest-to-newest; paging is newest-first, so reverse first, then skip/take.</summary>
    private static (List<PacketModel> Packets, int RemovedByDedup) ApplyPagingAndDedup(
        List<PacketModel> packets, bool dedup, bool paged, int offset, int limit)
    {
        int originalCount = packets.Count;
        if (dedup)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var unique = new List<PacketModel>();
            foreach (var p in packets)
            {
                if (seen.Add(p.Method + " " + p.Url))
                {
                    unique.Add(p);
                }
            }

            packets = unique;
        }

        int removedByDedup = dedup ? originalCount - packets.Count : 0;
        if (paged)
        {
        // Snapshot 为旧→新顺序；分页语义为从最新往回翻（offset=0 为最新 limit 条），先倒序
            var page = new List<PacketModel>(packets);
            page.Reverse();
            packets = page.Skip(offset).Take(limit).ToList();
        }

        return (packets, removedByDedup);
    }

    /// <summary>Compose the hint string: deprecation notice, plus (when a filter matched
    /// nothing) a "how to retry" note appended after the store's own filter hint.</summary>
    private static string? BuildFilterHints(
        string? filterHint, bool hasFilter, string filterMode, int packetCount, string? depHint, string? filter)
    {
        string? filterHintFinal = filterHint;
        if (hasFilter)
        {
            if (packetCount == 0)
            {
                string miss = $"filter 未命中任何数据包（count=0，mode={filterMode}）：先用单关键词确认各自可命中，交替检索写 a|b";
                filterHintFinal = filterHintFinal == null ? miss : filterHintFinal + "；" + miss;
            }
        }

        if (depHint != null)
        {
            filterHintFinal = filterHintFinal == null ? depHint : filterHintFinal + "；" + depHint;
        }

        return filterHintFinal;
    }

    /// <summary>Project packets to the response rows. Without a filter the shape is kept
    /// byte-for-byte (no matchedIn); with a filter, matchedIn is appended.</summary>
    private static object BuildRows(
        List<PacketModel> packets, int removedByDedup, bool dedup, string? filter,
        bool hasFilter, string filterMode, string? filterHintFinal, Regex? filterRx, string? depHint)
    {
        if (hasFilter)
        {
            return new
            {
                count = packets.Count,
                deduped = dedup,
                removed = removedByDedup,
                filterMode,
                hint = filterHintFinal,
                packets = packets.Select(p => new
                {
                    id = p.Id,
                    reqId = p.Id,
                    method = p.Method,
                    url = p.Url,
                    status = p.StatusCode,
                    mime = p.MimeType,
                    size = p.BodySize,
                    time = p.TotalTimeMs,
                    reqSha256 = p.ReqSha256,
                    reqHash = p.ReqHash,
                    respSha256 = p.RespSha256,
                    fpLine = BuildFpLine(p),
                    isRedirectHop = p.IsRedirectHop,
                    origin = p.Origin,
                    matchedIn = MatchedInField(p, filter!, filterRx),
                }),
            };
        }

        var rows = packets.Select(p => new
        {
            id = p.Id,
            reqId = p.Id,
            method = p.Method,
            url = p.Url,
            status = p.StatusCode,
            mime = p.MimeType,
            size = p.BodySize,
            time = p.TotalTimeMs,
            reqSha256 = p.ReqSha256,
            reqHash = p.ReqHash,
            respSha256 = p.RespSha256,
            fpLine = BuildFpLine(p),
            isRedirectHop = p.IsRedirectHop,
            origin = p.Origin,
        });
        if (depHint != null)
        {
            return new
            {
                count = packets.Count,
                deduped = dedup,
                removed = removedByDedup,
                hint = depHint,
                packets = rows,
            };
        }

        return new
        {
            count = packets.Count,
            deduped = dedup,
            removed = removedByDedup,
            packets = rows,
        };
    }

    public object PacketList(JsonNode? args)
    {
        string? filter = new RpcArgs(args).Str("filter");
        bool dedup = (new RpcArgs(args).NullableBool("dedup") ?? (false));
        // afterId：增量过滤——只返回 Id > afterId 的包（会话恢复隔离/基线后增量取包）。
        long afterId = (new RpcArgs(args).NullableLong("afterId") ?? (0));
        // F：limit/offset 分页。不传 = 旧行为（TakeLast 200，最新优先）；显式传入才分页
        // 从最新往回翻页（offset=0 为最新 limit 条，limit clamp 1..500，offset clamp 0..100000）。
        bool limitSpecified = args?["limit"] != null;
        bool offsetSpecified = args?["offset"] != null;
        bool paged = limitSpecified || offsetSpecified;
        int limit = limitSpecified ? Math.Clamp(new RpcArgs(args).Int("limit"), 1, 500) : 200;
        int offset = offsetSpecified ? Math.Clamp(new RpcArgs(args).Int("offset"), 0, 100_000) : 0;
        var snap = Owner._packetStore.Snapshot(filter, paged ? offset + limit : 200, out string filterMode, out string? filterHint);
        var packets = new List<PacketModel>(snap);
        if (afterId > 0)
        {
            packets = packets.Where(p => p.Id > afterId).ToList();
        }

        packets = CaptureFilterState.Apply(packets);
        var (finalPackets, removedByDedup) = ApplyPagingAndDedup(packets, dedup, paged, offset, limit);
        packets = finalPackets;

        // F：filter 命中时附 matchedIn（url|domain|method|status|origin），未传 filter 保持原返回形态（逐字节兼容）。
        bool hasFilter = !string.IsNullOrWhiteSpace(filter);
        string? depHint = TakeReqShaDeprecHint();
        Regex? filterRx = null;
        if (hasFilter)
        {
            filterRx = PacketStore.CompileFilter(filter!.Trim(), out _);
        }

        string? filterHintFinal = BuildFilterHints(filterHint, hasFilter, filterMode, packets.Count, depHint, filter);
        return BuildRows(finalPackets, removedByDedup, dedup, filter, hasFilter, filterMode, filterHintFinal, filterRx, depHint);
    }

    /// <summary>P4：reqSha256 deprecated 提示——仅首次 packetList 响应附带一次，后续调用不再重复。</summary>
    private string? TakeReqShaDeprecHint()
    {
        if (Owner._reqShaDeprecHintShown)
        {
            return null;
        }

        Owner._reqShaDeprecHintShown = true;
        return "reqSha256 已 deprecated：实为响应体哈希（同形响应/空体会撞指纹），区分请求请用 reqHash（METHOD+URL+body 原文哈希），响应哈希看 respSha256；fpLine 已改用 reqhash:";
    }

    // F：判定 filter 命中字段（按 domain/method/status/origin/url 特异度归因，与 PacketStore 过滤口径一致）。
    private static string MatchedInField(PacketModel p, string filter, Regex? rx)
    {
        var f = filter.Trim();
        if (rx != null)
        {
            if (!string.IsNullOrEmpty(p.Host) && PacketStore.SafeRegexMatch(rx, p.Host))
            {
                return "domain";
            }

            if (PacketStore.SafeRegexMatch(rx, p.Method))
            {
                return "method";
            }

            if (PacketStore.SafeRegexMatch(rx, p.StatusCode.ToString()))
            {
                return "status";
            }

            if (PacketStore.SafeRegexMatch(rx, p.Origin))
            {
                return "origin";
            }

            return "url";
        }

        if (!string.IsNullOrEmpty(p.Host) && p.Host.Contains(f, StringComparison.OrdinalIgnoreCase))
        {
            return "domain";
        }

        if (p.Method.Equals(f, StringComparison.OrdinalIgnoreCase))
        {
            return "method";
        }

        if (p.StatusCode.ToString().Equals(f, StringComparison.OrdinalIgnoreCase))
        {
            return "status";
        }

        if (p.Origin.Contains(f, StringComparison.OrdinalIgnoreCase))
        {
            return "origin";
        }

        return "url";
    }

    public object PacketDetail(JsonNode? args)
    {
        long id = new RpcArgs(args).RequireLong("id");
        var p = Owner._packetStore.GetById(id) ?? throw RpcException.NotFound($"未找到数据包 {id}", "id");
        int hMax = (new RpcArgs(args).NullableInt("headersMaxLen") ?? (0));
        // A：economy 开启时头块兜底截断（默认512），与显式 headersMaxLen 取较小值；economy 关闭保持原状
        if (Economy.Enabled && Economy.MaxHeadersLen > 0)
        {
            hMax = hMax > 0 ? Math.Min(hMax, Economy.MaxHeadersLen) : Economy.MaxHeadersLen;
        }

        bool skipReq = (new RpcArgs(args).NullableBool("skipRequestBody") ?? (false));

        // 任务3：gzip/deflate/br 响应体先解压再截断（不截断压缩流）；
        // 解压失败 则 body 置空 + bodyDecodeError，绝不抛异常打断；bodyTruncated/bodyFullLen 让调用方判断是否还有内容
        var rtResp = DecodeCapturedBody(p, new RpcArgs(args).NullableInt("bodyMaxLen"));
        var rtReq = Economy.TruncateBody(skipReq ? null : p.RequestBodyText, new RpcArgs(args).NullableInt("bodyMaxLen"));

        var reqH = hMax > 0 ? TruncateHeaders(p.RequestHeaders, hMax) : ToDict(p.RequestHeaders);
        var resH = hMax > 0 ? TruncateHeaders(p.ResponseHeaders, hMax) : ToDict(p.ResponseHeaders);

        return new
        {
            id = p.Id,
            reqId = p.Id,
            method = p.Method,
            url = p.Url,
            status = p.StatusCode,
            requestHeaders = reqH,
            responseHeaders = resH,
            requestBody = Owner.RedactPii(rtReq.body),
            responseBody = Owner.RedactPii(rtResp.body),
            truncated = rtReq.truncated || rtResp.truncated,
            bodyTruncated = rtResp.truncated,
            requestBodyTruncated = p.RequestBodyTruncated,
            bodyFullLen = rtResp.fullLen,
            bodyDecodeError = rtResp.decodeError,
            // S3（2026-10）：新增三字段，与 repeater.send/intruder.run/race 口径一致（增量，不改上述语义）
            bodyOmitted = false,
            bodyMaxLenEffective = Economy.BodyPlan(new RpcArgs(args).NullableInt("bodyMaxLen")).effectiveMax,
            bodyTruncatedBy = Economy.BodyPlan(new RpcArgs(args).NullableInt("bodyMaxLen")).truncatedBy,
            bodyEncoding = IsTextualMime(p.ResponseHeaders?["Content-Type"]) ? "text" : "base64", // P1-2：显式化
            reqSha256 = p.ReqSha256,
            reqHash = p.ReqHash,
            respSha256 = p.RespSha256,
            fpLine = BuildFpLine(p),
            origin = p.Origin,
            isRedirectHop = p.IsRedirectHop,
            redirectChain = ResolveRedirectChain(p),
        };
    }

    // ===== S5 证据指纹 / S6 重定向链 / evidence.export =====

    /// <summary>S5：verify_ledger E4 可解析的 FP 文本（req#N + reqhash:hex + curl 前缀）。P4：sha256 段改用请求原文哈希 reqHash，同形响应也能区分探针。
    /// P0-3（2026-10-14）：失败探针（HasError 或 StatusCode≤0）生成 FAILED 形态、省略 sha 段——失败响应无稳定哈希可引用，台账 E4 对 FAILED 行 FAIL 是预期（失败探针不该支撑 SAFE/VIOLATED 结论）。</summary>
    internal static string BuildFpLine(PacketModel p)
    {
        bool failed = p.HasError || p.StatusCode <= 0;
        if (p.Url.StartsWith("http", StringComparison.OrdinalIgnoreCase))
        {
            string curl = p.Method.Equals("GET", StringComparison.OrdinalIgnoreCase)
                ? $"curl \"{p.Url}\""
                : $"curl -X {p.Method} \"{p.Url}\"";
            if (failed)
            {
                string err = p.HasError && p.StatusCode <= 0 ? "timeout/dns/refused" : $"status={p.StatusCode}";
                return $"{curl} → FAILED({err}) req#{p.Id}";
            }

            string sha = "reqhash:" + p.ReqHash.Substring(0, 16);
            return $"{curl} → {p.StatusCode} req#{p.Id} {sha}";
        }

        if (failed)
        {
            return $"packetList FAILED req#{p.Id}";
        }

        string sha2 = "reqhash:" + p.ReqHash.Substring(0, 16);
        return $"packetList req#{p.Id} {sha2}";
    }

    /// <summary>S5：可复现 curl（POSIX shell 单引号转义；头含 Cookie；二进制体省略并注明；
    /// S13：UTF-8 体按 PII 规则打码，二进制 base64 不参与打码）。</summary>
    internal string BuildCurlCommand(PacketModel p, ref int piiCount)
    {
        static string Q(string s) => s.Replace("'", "'\\''");

        var sb = new StringBuilder();
        string method = string.IsNullOrEmpty(p.Method) ? "GET" : p.Method;
        sb.Append("curl -X ").Append(method).Append(" '").Append(Q(p.Url)).Append('\'');
        var reqHeaders = p.RequestHeaders;
        foreach (string? k in reqHeaders?.AllKeys ?? new string?[] { null })
        {
            if (k == null)
            {
                continue;
            }

            sb.Append(" -H '").Append(Q(string.Concat(k, ": ", reqHeaders![k] ?? ""))).Append('\'');
        }

        if (p.RequestBody is { Length: > 0 })
        {
            bool utf8;
            string body = "";
            try
            {
                body = new UTF8Encoding(false, true).GetString(p.RequestBody);
                utf8 = true;
            }
            catch (DecoderFallbackException)
            {
                utf8 = false;
            }

            if (utf8)
            {
                body = Owner.RedactPii(body, out int c) ?? "";
                piiCount += c;
                sb.Append(" --data-binary '").Append(Q(body)).Append('\'');
            }
            else
            {
                sb.Append(" # binary body omitted (base64: ").Append(Convert.ToBase64String(p.RequestBody)).Append(')');
            }
        }

        return sb.ToString();
    }

    /// <summary>S6：解析最终包的重定向链（前序跳 + 最终响应并入链尾）；无链回 null。
    /// 跳与最终响应分属不同 ResourceRequestHandler 实例（CEF 按请求分配），RedirectHopIds
    /// 无法跨实例传递 → 主路径按 RequestIdentifier 分组（链内共享），兜底按 Location→下一跳
    /// URL 逐跳回溯（标识不共享时仍可组链）。</summary>
    internal object? ResolveRedirectChain(PacketModel p)
    {
        // O64: 一次快照 + 预计算索引（原实现两次全量 Snapshot，兜底还是 O(k·N²) 嵌套 LINQ）
        var all = Owner._packetStore.Snapshot();

        if (p.RequestIdentifier != 0)
        {
            var byIdent = all
                .Where(h => h.IsRedirectHop && h.RequestIdentifier == p.RequestIdentifier && h.Id < p.Id)
                .OrderBy(h => h.Id)
                .ToList();
            if (byIdent.Count > 0)
            {
                return BuildChainEntries(byIdent, p);
            }
        }

        // 预处理：
        //  - nonHopIdsByType：同 ResourceType 的非跳包 id（升序），用于"跳与目标之间不得夹非跳包"的 O(log N) 判断
        //  - hopsByTarget：跳包按 (ResourceType, Location 解析后的绝对 URL) 分组（组内按 id 升序）
        var nonHopIdsByType = new Dictionary<string, List<long>>(StringComparer.Ordinal);
        var hopsByTarget = BuildRedirectHopsByTarget(all, nonHopIdsByType);

        var hops = WalkRedirectHops(p, hopsByTarget, nonHopIdsByType);
        if (hops.Count == 0)
        {
            return null;
        }

        return BuildChainEntries(hops, p);
    }

    /// <summary>O64: (ResourceType, URL) 复合键——类型精确、URL 忽略大小写（与原 OrdinalIgnoreCase 等价）。</summary>
    private sealed class TypeUrlKeyComparer : IEqualityComparer<(string Type, string Url)>
    {
        public bool Equals((string Type, string Url) a, (string Type, string Url) b) =>
            string.Equals(a.Type, b.Type, StringComparison.Ordinal) &&
            string.Equals(a.Url, b.Url, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string Type, string Url) x) =>
            HashCode.Combine(
                StringComparer.Ordinal.GetHashCode(x.Type ?? ""),
                StringComparer.OrdinalIgnoreCase.GetHashCode(x.Url ?? ""));
    }

    /// <summary>O64: 升序 id 列表内是否存在 (lo, hi) 区间的元素（二分，替代原 Any 全表扫描）。</summary>
    private static bool HasNonHopBetween(Dictionary<string, List<long>> map, string type, long lo, long hi)
    {
        if (!map.TryGetValue(type, out var ids) || ids.Count == 0)
        {
            return false;
        }

        int idx = ids.BinarySearch(lo + 1);
        if (idx < 0)
        {
            idx = ~idx;
        }

        return idx < ids.Count && ids[idx] < hi;
    }

    /// <summary>把跳包的 Location 头按其请求 URL 解析为绝对 URL（相对 Location 支持）。</summary>
    private static string ResolveLocationUrl(PacketModel hop)
    {
        string? loc = hop.ResponseHeaders?["Location"];
        if (string.IsNullOrEmpty(loc))
        {
            return "";
        }

        try
        {
            return new Uri(new Uri(hop.Url), loc).ToString();
        }
        catch
        {
            return loc;
        }
    }

    private static List<object> BuildChainEntries(List<PacketModel> hops, PacketModel final)
    {
        var entries = new List<object>(hops.Count + 1);
        for (int i = 0; i < hops.Count; i++)
        {
            var hop = hops[i];
            string nextUrl = i + 1 < hops.Count ? hops[i + 1].Url : final.Url;
            string hopHost = TryHost(hop.Url);
            string nextHost = TryHost(nextUrl);
            entries.Add(new
            {
                requestLine = $"{hop.Method} {hop.Url}",
                status = hop.StatusCode,
                location = hop.ResponseHeaders?["Location"],
                isCrossHost = hopHost.Length > 0 && nextHost.Length > 0 &&
                              !string.Equals(hopHost, nextHost, StringComparison.OrdinalIgnoreCase),
            });
        }

        entries.Add(new
        {
            requestLine = $"{final.Method} {final.Url}",
            status = final.StatusCode,
            location = (string?)null,
            isCrossHost = false,
        });
        return entries;
    }

    /// <summary>S5 evidence.export：批量输出 FP 行、可复现 curl 或 JSON 证据对象（2026-10-13 #20 实装 format:"json"，字段与 evidence_recheck.py 通用 JSON 消费者同名）。</summary>
    public object EvidenceExport(JsonNode? args)
    {
        string format = (new RpcArgs(args).Str("format") ?? ("fp"));
        if (format != "fp" && format != "curl" && format != "json")
        {
            throw new ArgumentException("format 必须是 fp、curl 或 json");
        }

        int? tabId = args?["tabId"] != null ? new RpcArgs(args).NullableInt("tabId") : null;
        long since = (new RpcArgs(args).NullableLong("since") ?? (0));
        string? sessionId = new RpcArgs(args).Str("sessionId");

        // E3: 单条按 id 取证 + 可选 strictSession 护栏（跨会话引用报 SESSION_MISMATCH，不再静默给错台账）
        long? singleId = new RpcArgs(args).NullableLong("id");
        bool strictSession = (new RpcArgs(args).NullableBool("strictSession") ?? (false));
        if (singleId.HasValue)
        {
            var one = Owner._packetStore.GetById(singleId.Value);
            if (one == null)
            {
                return new { ok = false, code = "EVIDENCE_NOT_FOUND", hint = $"数据包 {singleId.Value} 不存在（可能已被环形上限淘汰）" };
            }

            if (strictSession && !string.Equals(one.Session, Owner._packetStore.CurrentSession, StringComparison.Ordinal))
            {
                return new
                {
                    ok = false,
                    code = "SESSION_MISMATCH",
                    hint = $"证据 req#{one.Id} 属会话 '{one.Session}'，当前会话 '{Owner._packetStore.CurrentSession}'；strictSession=true 禁止跨会话引用",
                };
            }

            return EvidenceExportJson(new List<PacketModel> { one }, singleIdMode: true);
        }

        var pkts = Owner._packetStore.Snapshot()
            .Where(p => p.Id > since
                && (!tabId.HasValue || p.TabId == tabId.Value)
                && (sessionId == null || string.Equals(p.Session, sessionId, StringComparison.Ordinal)))
            .OrderBy(p => p.Id)
            .ToList();

        if (format == "json")
        {
            return EvidenceExportJson(pkts, singleIdMode: false, tabId: tabId, sessionId: sessionId, path: new RpcArgs(args).Str("path"));
        }

        var lines = new List<string>(pkts.Count);
        int piiCount = 0;
        foreach (var p in pkts)
        {
            lines.Add(format == "fp" ? BuildFpLine(p) : BuildCurlCommand(p, ref piiCount));
        }

        return new
        {
            ok = true,
            format,
            count = lines.Count,
            evidenceCount = Owner._packetStore.MaxIssuedId,
            piiRedacted = piiCount,
            hint = Owner._piiRedaction
                ? (string?)null
                : "已关闭 PII 脱敏（agent.setRedaction pii:false），注意证据合规风险",
            lines,
        };
    }

    /// <summary>E1/E2/E3: json 证据导出统一出口——条目带 method/session（可追溯），path 真落盘（UTF-8 BOM），
    /// 落盘失败显式回显 writtenTo:null+warn，禁止静默 ok。</summary>
    private object EvidenceExportJson(
        List<PacketModel> pkts,
        bool singleIdMode,
        int? tabId = null,
        string? sessionId = null,
        string? path = null)
    {
        // PII 口径与 curl 分支一致：条目仅含 id/哈希/fpLine（URL 不打码，同 curl 分支；体不入条目），piiRedacted 恒 0。
        var items = new List<object>(pkts.Count);
        foreach (var p in pkts)
        {
            bool failed = p.HasError || p.StatusCode <= 0;
            items.Add(new
            {
                reqId = p.Id,
                method = p.Method,          // E1: 明文方法（reqHash 绑定方法的台账硬核对原料）
                session = p.Session ?? "",  // E3: 会话追溯
                reqHash = p.ReqHash,
                respSha256 = p.RespSha256,
                status = p.StatusCode,      // 明文状态码：failed 只说是/否，代理错误页 502 与真页面 200 靠它区分
                fpLine = BuildFpLine(p),
                failed, // P0-3：失败探针显式标注，E4/D 形态校验之外的调用方判读依据
            });
        }

        object result = new
        {
            ok = true,
            format = "json",
            count = items.Count,
            evidenceCount = Owner._packetStore.MaxIssuedId,
            piiRedacted = 0,
            filterTabId = tabId,
            filterSessionId = sessionId,
            hint = Owner._piiRedaction
                ? (string?)null
                : "已关闭 PII 脱敏（agent.setRedaction pii:false），注意证据合规风险",
            items,
        };

        string? writtenTo = null;
        string? warn = null;
        if (!string.IsNullOrEmpty(path))
        {
            try
            {
                var node = System.Text.Json.JsonSerializer.SerializeToNode(result);
                // E2: UTF-8 BOM，匹配台账 ledgerlib 的 utf-8-sig 读取口径
                System.IO.File.WriteAllText(path!, node?.ToJsonString() ?? "{}", new System.Text.UTF8Encoding(true));
                writtenTo = path;
            }
            catch (Exception ex)
            {
                warn = $"落盘失败: {ex.Message}";
            }
        }

        return new
        {
            ok = writtenTo == null || warn == null,
            format = "json",
            count = items.Count,
            evidenceCount = Owner._packetStore.MaxIssuedId,
            piiRedacted = 0,
            writtenTo,
            warn,
            singleIdMode,
            items,
        };
    }

    // ===== S7 blockClass 拦截分类 / S13 PII 合规打码 =====

    /// <summary>
    /// 解压并文本化抓包响应体（任务3）。CEF 通常在进响应过滤器前已把 gzip 解开（头仍标 gzip），
    /// HAR 导入/原始捕获又可能存压缩字节——因此按【字节魔数】判定真实编码，而不是盲信 Content-Encoding。
    /// gzip 魔数→GZip、zlib 魔数→ZLib、CE:deflate 且非文本→Deflate、CE:br 且非文本→Brotli；
    /// 字节本就是明文则直接文本化（这是 D4"gzip body 为空"的主场景）。
    /// 解压失败走 bodyDecodeError（body 置空）不抛异常；截断发生在解压后，回 bodyTruncated/bodyFullLen。
    /// </summary>
    private static DecodedBody DecodeCapturedBody(PacketModel p, int? bodyMaxLen)
    {
        var raw = p.ResponseBody;
        string ce = p.ResponseHeaders?["Content-Encoding"] ?? "";
        if (raw == null || raw.Length == 0)
        {
            bool claimedCompression = ce.Contains("gzip", StringComparison.OrdinalIgnoreCase) ||
                                      ce.Contains("deflate", StringComparison.OrdinalIgnoreCase) ||
                                      ce.Contains("br", StringComparison.OrdinalIgnoreCase);
            string? missing = claimedCompression && p.ReceivedContentLength > 0
                ? "body_not_captured: Content-Encoding 存在但抓包字节为空（可能 MIME 非文本未缓冲"
                : null;
            return new DecodedBody("", false, 0, missing);
        }

        try
        {
            byte[] bytes = raw;
            bool decompTruncated = false;
            long decompFullLen = 0;

            byte[] Decode(byte[] src, Func<Stream, Stream> factory)
            {
                var r = DecompressLimited(src, factory);
                if (r.Truncated)
                {
                    decompTruncated = true;
                }

                if (r.FullLength > decompFullLen)
                {
                    decompFullLen = r.FullLength;
                }

                return r.Data;
            }

            bool gzipMagic = raw.Length >= 2 && raw[0] == 0x1f && raw[1] == 0x8b;
            bool zlibMagic = raw.Length >= 2 && raw[0] == 0x78 && (raw[1] & 0xe0) == 0x60;
            bool textBytes = raw.Length == 0 || IsStrictUtf8(raw);

            if (gzipMagic)
            {
                bytes = Decode(raw, s => new GZipStream(s, CompressionMode.Decompress));
            }
            else if (zlibMagic && !textBytes)
            {
                bytes = Decode(raw, s => new ZLibStream(s, CompressionMode.Decompress));
            }
            else if (!textBytes && ce.Contains("deflate", StringComparison.OrdinalIgnoreCase))
            {
                bytes = Decode(raw, s => new DeflateStream(s, CompressionMode.Decompress));
            }
            else if (!textBytes && ce.Contains("br", StringComparison.OrdinalIgnoreCase))
            {
                bytes = Decode(raw, s => new BrotliStream(s, CompressionMode.Decompress));
            }
            else if (!textBytes && (ce.Contains("gzip", StringComparison.OrdinalIgnoreCase) ||
                                    ce.Contains("deflate", StringComparison.OrdinalIgnoreCase)))
            {
        // CE 声称压缩但无魔数且非文本：按 gzip 兜底试一次，失败记错误
                try
                {
                    bytes = Decode(raw, s => new GZipStream(s, CompressionMode.Decompress));
                }
                catch (Exception ex)
                {
                    return new DecodedBody("", false, 0, ex.Message);
                }
            }

            string full = bytes.Length == 0 ? "" : PacketModel.BodyToString(bytes);
            var t = Economy.TruncateBody(full, bodyMaxLen);
            int fullLen = decompTruncated
                ? (int)Math.Min(int.MaxValue, Math.Max(decompFullLen, full.Length))
                : full.Length;
            return new DecodedBody(t.body, t.truncated || decompTruncated, fullLen, null);
        }
        catch (Exception ex)
        {
            return new DecodedBody("", false, 0, ex.Message);
        }
    }

    // P1-2：文本 MIME 判定（与 ReplayEngine.IsTextual 同口径：text/json/xml/javascript/ecmascript）
    private static bool IsTextualMime(string? contentType) =>
        contentType?.Contains("text") == true
        || contentType?.Contains("json") == true
        || contentType?.Contains("xml") == true
        || contentType?.Contains("javascript") == true
        || contentType?.Contains("ecmascript") == true;

    /// <summary>O66: 解压并限长——gzip/deflate/br bomb 最多产出 Constants.MaxDecompressedBytes，
    /// 超出即停止写入并标记 truncated（仍继续读到 4× 上限以统计 fullLength 后放弃，避免 CPU 炸弹）。</summary>
    private static (byte[] Data, bool Truncated, long FullLength) DecompressLimited(byte[] raw, Func<Stream, Stream> factory)
    {
        const int cap = SecBrowser.Core.Constants.MaxDecompressedBytes;
        using var input = new MemoryStream(raw);
        using var ds = factory(input);
        using var output = new MemoryStream();
        var buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(81920);
        try
        {
            long total = 0;
            bool truncated = false;
            int read;
            while ((read = ds.Read(buffer, 0, buffer.Length)) > 0)
            {
                total += read;
                if (!truncated)
                {
                    int room = cap - (int)output.Length;
                    if (room > 0)
                    {
                        output.Write(buffer, 0, Math.Min(room, read));
                    }

                    if (total > cap)
                    {
                        truncated = true;
                    }
                }

                // 绝对上限 4×：炸弹不必读到自然结束（否则 CPU 被单条包拖死）
                if (total > (long)cap * 4)
                {
                    truncated = true;
                    break;
                }
            }

            return (output.ToArray(), truncated, total);
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static bool IsStrictUtf8(byte[] bytes)
    {
        try
        {
            var utf8 = new UTF8Encoding(false, true);
            utf8.GetString(bytes);
            return true;
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
    }

    public object PacketSearch(JsonNode? args)
    {
        string keyword = (new RpcArgs(args).Str("keyword") ?? (new RpcArgs(args).Str("q")))
                         ?? throw new ArgumentException("缺少 keyword");
        string scope = (new RpcArgs(args).Str("scope") ?? ("both"));
        string? filter = new RpcArgs(args).Str("filter");
        int limit = (new RpcArgs(args).NullableInt("limit") ?? (200));

        var packets = Owner._packetStore.Snapshot(filter, int.MaxValue);
        var results = new List<object>();
        foreach (var p in packets)
        {
            if (results.Count >= limit)
            {
                break;
            }

            string snipReq = "";
            string snipRes = "";
            bool matchReq = (scope == "both" || scope == "request") &&
                            AgentContext.ContainsText(p.RequestBodyText, keyword, out snipReq);
            bool matchRes = (scope == "both" || scope == "response") &&
                            AgentContext.ContainsText(p.ResponseBodyText, keyword, out snipRes);

            if (matchReq)
            {
                results.Add(new { id = p.Id, method = p.Method, url = p.Url, status = p.StatusCode, where = "request", snippet = snipReq });
            }

            if (matchRes)
            {
                results.Add(new { id = p.Id, method = p.Method, url = p.Url, status = p.StatusCode, where = "response", snippet = snipRes });
            }
        }

        return new { count = results.Count, results };
    }

    public object PacketExport(JsonNode? args)
    {
        string path = new RpcArgs(args).RequireString("path");
        string? filter = new RpcArgs(args).Str("filter");
        var packets = string.IsNullOrWhiteSpace(filter)
            ? Owner._packetStore.Snapshot()
            : Owner._packetStore.Snapshot(filter, int.MaxValue);
        using (var fs = new System.IO.FileStream(path, System.IO.FileMode.Create, System.IO.FileAccess.Write, System.IO.FileShare.Read))
        {
            HarConverter.WriteHar(fs, packets); // O26: 流式直写，免大字符串
        }

        LogService.Info($"Agent 导出流量: {path} ({packets.Count} ?");
        return new { ok = true, path, count = packets.Count };
    }

    public object PacketImport(JsonNode? args)
    {
        string path = new RpcArgs(args).RequireString("path");
        if (!File.Exists(path))
        {
            throw RpcException.NotFound($"文件不存在 {path}", "path");
        }

        int n = Owner._packetStore.ImportHar(path);
        return new { ok = true, imported = n, stored = Owner._packetStore.Count, truncated = Owner._packetStore.LastImportTruncated };
    }

    /// <summary>O65: 异步读 HAR（大文件不阻塞线程池），导入后回显 stored/truncated。</summary>
    public async Task<object> PacketImportAsync(JsonNode? args, CancellationToken ct)
    {
        string path = new RpcArgs(args).RequireString("path");
        if (!File.Exists(path))
        {
            throw RpcException.NotFound($"文件不存在: {path}", "path");
        }

        string json = await File.ReadAllTextAsync(path, ct).ConfigureAwait(false);
        int parsed = Owner._packetStore.ImportHarText(json);
        return new
        {
            ok = true,
            imported = parsed,
            stored = Owner._packetStore.Count,
            truncated = Owner._packetStore.LastImportTruncated,
        };
    }

    public object PacketDiff(JsonNode? args)
    {
        string side = (new RpcArgs(args).Str("side") ?? ("response"));
        string? t1 = new RpcArgs(args).Str("text1");
        string? t2 = new RpcArgs(args).Str("text2");
        if (t1 == null || t2 == null)
        {
            long id1 = (new RpcArgs(args).NullableLong("id1") ?? ((new RpcArgs(args).NullableLong("a") ?? (0))));
            long id2 = (new RpcArgs(args).NullableLong("id2") ?? ((new RpcArgs(args).NullableLong("b") ?? (0))));
            var p1 = Owner._packetStore.GetById(id1) ?? throw RpcException.NotFound($"未找到数据包 {id1}", "id1");
            var p2 = Owner._packetStore.GetById(id2) ?? throw RpcException.NotFound($"未找到数据包 {id2}", "id2");
            t1 = side == "request" ? p1.RequestBodyText : p1.ResponseBodyText;
            t2 = side == "request" ? p2.RequestBodyText : p2.ResponseBodyText;
        }

        var (added, removed, unchanged) = DiffLines(t1 ?? "", t2 ?? "");
        return new
        {
            ok = true,
            side,
            addedCount = added.Count,
            removedCount = removed.Count,
            unchangedCount = unchanged,
            added,
            removed,
        };
    }

}
