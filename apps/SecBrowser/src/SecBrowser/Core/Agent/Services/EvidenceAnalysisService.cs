using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using SecBrowser.Core.Packets;

namespace SecBrowser.Core.Agent;

/// <summary>
/// 证据分析：会话时间线与两个会话的端点/状态对比。只读 packet store。
/// </summary>
internal sealed class EvidenceAnalysisService
{
    private readonly AgentContext Owner;
    internal EvidenceAnalysisService(AgentActions owner) => Owner = new AgentContext(owner);

    public object Timeline(JsonNode? args)
    {
        var a = new RpcArgs(args);
        long afterId = a.NullableLong("afterId") ?? 0;
        string? sessionId = a.Str("sessionId");
        int limit = a.Int("limit", 500);
        if (limit < 1 || limit > 10000)
        {
            throw RpcException.Invalid("limit 必须在 1..10000", "limit");
        }

        var events = Owner._packetStore.Snapshot()
            .Where(p => p.Id > afterId && (sessionId == null || p.Session == sessionId))
            .OrderBy(p => p.StartedAt)
            .Take(limit)
            .Select(p => new
            {
                reqId = p.Id,
                time = p.StartedAt.ToString("o"),
                method = p.Method,
                url = p.Url,
                status = p.StatusCode,
                ms = p.TotalTimeMs,
                origin = p.Origin,
                session = p.Session,
                failed = p.HasError || p.StatusCode <= 0,
            }).ToArray();
        return new { ok = true, count = events.Length, events, hint = "按 StartedAt 升序；只含台账字段" };
    }

    public object CompareSessions(JsonNode? args)
    {
        var a = new RpcArgs(args);
        string nameA = a.RequireString("sessionA");
        string nameB = a.RequireString("sessionB");
        if (nameA == nameB)
        {
            throw RpcException.Invalid("sessionA 与 sessionB 不能相同", "sessionA");
        }

        var all = Owner._packetStore.Snapshot();
        var aPkts = all.Where(p => p.Session == nameA).ToArray();
        var bPkts = all.Where(p => p.Session == nameB).ToArray();
        var endpointsA = aPkts.Select(EndpointKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var endpointsB = bPkts.Select(EndpointKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return new
        {
            ok = true,
            sessionA = nameA,
            sessionB = nameB,
            a = Summary(aPkts),
            b = Summary(bPkts),
            onlyA = endpointsA.Except(endpointsB, StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToArray(),
            onlyB = endpointsB.Except(endpointsA, StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToArray(),
            hint = "端点键为 METHOD host/path；差异需人工确认",
        };
    }

    private static string EndpointKey(PacketModel p)
        => p.Method + " " + p.Host + p.Path;

    private static object Summary(PacketModel[] packets) => new
    {
        requests = packets.Length,
        hosts = packets.Select(p => p.Host).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToArray(),
        statuses = packets.GroupBy(p => p.StatusCode).OrderBy(g => g.Key)
            .ToDictionary(g => g.Key.ToString(), g => g.Count()),
        avgMs = packets.Length == 0 ? 0 : (long)packets.Average(p => p.TotalTimeMs),
    };
}
