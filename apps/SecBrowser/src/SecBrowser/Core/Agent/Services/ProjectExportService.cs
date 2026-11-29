using System;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Packets;

namespace SecBrowser.Core.Agent;

/// <summary>
/// project.export：把当前会话的抓包台账导出为可归档 JSON 包。
/// 只含取证字段（id/哈希/状态/指纹），不含响应体，避免把敏感数据二次扩散。
/// </summary>
internal sealed class ProjectExportService
{
    private readonly AgentContext Owner;
    internal ProjectExportService(AgentActions owner) => Owner = new AgentContext(owner);

    public object Import(JsonNode? args)
    {
        var a = new RpcArgs(args);
        string? json = a.Str("json");
        string? path = a.Str("path");
        if (json == null && path != null)
        {
            json = System.IO.File.ReadAllText(path!);
        }

        if (string.IsNullOrWhiteSpace(json))
        {
            throw RpcException.Invalid("json 或 path 至少要给一个", "json");
        }

        var node = JsonNode.Parse(json)?.AsObject()
            ?? throw RpcException.Invalid("归档 JSON 根节点必须是对象", "json");
        var packets = node["packets"]?.AsArray()
            ?? throw RpcException.Invalid("归档 JSON 缺少 packets 数组", "json");

        if (a.NullableBool("clear") == true)
        {
            // PacketStore 无 Clear RPC；这里只导入新 reqId，不尝试清空现有台账。
        }

        int imported = 0;
        int skipped = 0;
        foreach (var item in packets)
        {
            long id = item?["reqId"]?.GetValue<long>() ?? 0;
            if (id == 0 || Owner._packetStore.GetById(id) != null)
            {
                skipped++;
                continue;
            }

            Owner._packetStore.Add(new PacketModel
            {
                Id = id,
                Method = item?["method"]?.GetValue<string>() ?? "GET",
                Url = item?["url"]?.GetValue<string>() ?? "",
                StatusCode = item?["status"]?.GetValue<int>() ?? 0,
                Host = item?["host"]?.GetValue<string>() ?? "",
                Path = new Uri(item?["url"]?.GetValue<string>() ?? "http://localhost/", UriKind.Absolute).AbsolutePath,
                MimeType = item?["mime"]?.GetValue<string>() ?? "",
                Origin = item?["origin"]?.GetValue<string>() ?? "browser",
                Session = item?["session"]?.GetValue<string>() ?? "",
                HasError = item?["failed"]?.GetValue<bool>() ?? false,
            });
            imported++;
        }

        return new { ok = true, imported, skipped, total = packets.Count, hint = "只回导台账字段，不含响应体；重复 reqId 会被跳过" };
    }

    public object Export(JsonNode? args)
    {
        var a = new RpcArgs(args);
        int limit = a.Int("limit", 2000);
        if (limit < 1 || limit > 50000)
        {
            throw RpcException.Invalid("limit 必须在 1..50000", "limit");
        }

        string? path = a.Str("path");
        var packets = Owner._packetStore.Snapshot().Take(limit).Select(p => new
        {
            reqId = p.Id,
            method = p.Method,
            url = p.Url,
            status = p.StatusCode,
            host = p.Host,
            mime = p.MimeType,
            origin = p.Origin,
            session = p.Session,
            reqHash = p.ReqHash,
            respSha256 = p.RespSha256,
            failed = p.HasError || p.StatusCode <= 0,
        }).ToArray();

        var bundle = new
        {
            version = 1,
            exportedAt = DateTimeOffset.Now.ToString("o"),
            session = Owner._packetStore.CurrentSession,
            count = packets.Length,
            packets,
            hint = "只含台账字段，不含响应体；完整证据请用 evidence.export",
        };
        string json = JsonSerializer.Serialize(bundle);
        string? writtenTo = null;
        string? warn = null;
        if (!string.IsNullOrEmpty(path))
        {
            try
            {
                System.IO.File.WriteAllText(path!, json, new UTF8Encoding(true));
                writtenTo = path;
            }
            catch (Exception ex)
            {
                warn = "落盘失败: " + ex.Message;
            }
        }

        return new { ok = writtenTo == null || warn == null, chars = json.Length, count = packets.Length, writtenTo, warn, bundle };
    }
}
