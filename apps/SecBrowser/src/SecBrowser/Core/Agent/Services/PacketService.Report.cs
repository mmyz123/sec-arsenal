using System;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Packets;

namespace SecBrowser.Core.Agent;

/// <summary>
/// evidence.report：把被动扫描线索与请求台账导出成 Markdown/HTML/JSON 报告。
/// 不改 evidence.export 的 fp/curl/json 行为；报告是独立出口，可按需落盘。
/// </summary>
internal sealed partial class PacketService
{
    public object EvidenceReport(JsonNode? args)
    {
        var a = new RpcArgs(args);
        string format = (a.Str("format") ?? "markdown").ToLowerInvariant();
        if (format != "markdown" && format != "html" && format != "json" && format != "sarif")
        {
            throw RpcException.Invalid("format 必须是 markdown、html、json 或 sarif", "format");
        }

        int limit = a.Int("limit", 500);
        if (limit < 1 || limit > 5000)
        {
            throw RpcException.Invalid("limit 必须在 1..5000", "limit");
        }

        long afterId = a.NullableLong("afterId") ?? 0;
        string? sessionId = a.Str("sessionId");
        string title = a.Str("title") ?? "SecBrowser 被动扫描报告";
        string? path = a.Str("path");

        var packets = Owner._packetStore.Snapshot()
            .Where(p => p.Id > afterId
                && (sessionId == null || string.Equals(p.Session, sessionId, StringComparison.Ordinal)))
            .OrderBy(p => p.Id)
            .Take(limit)
            .ToList();

        var scanNode = JsonSerializer.SerializeToNode(Owner.Owner.PassiveScanSvc.Scan(args))!.AsObject();
        var findings = scanNode["findings"]!.AsArray();
        int findingCount = findings.Count;

        string report = format switch
        {
            "html" => BuildHtml(title, sessionId, packets.Count, findingCount, findings, packets),
            "json" => scanNode.ToJsonString(),
            "sarif" => BuildSarif(title, findings),
            _ => BuildMarkdown(title, sessionId, packets.Count, findingCount, findings, packets),
        };

        string? writtenTo = null;
        string? warn = null;
        if (!string.IsNullOrEmpty(path))
        {
            try
            {
                System.IO.File.WriteAllText(path!, report, new UTF8Encoding(true));
                writtenTo = path;
            }
            catch (Exception ex)
            {
                warn = "落盘失败: " + ex.Message;
            }
        }

        return new
        {
            ok = writtenTo == null || warn == null,
            format,
            title,
            packetCount = packets.Count,
            findingCount,
            chars = report.Length,
            writtenTo,
            warn,
            report,
            hint = "findings 为线索，漏洞判定与复测仍需人工确认",
        };
    }

    private static string BuildSarif(string title, JsonArray findings)
    {
        var rules = new JsonArray();
        var results = new JsonArray();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in findings)
        {
            string ruleId = f?["category"]?.GetValue<string>() ?? "signal";
            if (seen.Add(ruleId))
            {
                rules.Add(new JsonObject
                {
                    ["id"] = ruleId,
                    ["name"] = ruleId,
                    ["shortDescription"] = new JsonObject { ["text"] = f?["name"]?.GetValue<string>() ?? ruleId },
                });
            }

            string level = (f?["severity"]?.GetValue<string>() ?? "info") switch
            {
                "high" => "error",
                "medium" => "warning",
                _ => "note",
            };
            results.Add(new JsonObject
            {
                ["ruleId"] = ruleId,
                ["level"] = level,
                ["message"] = new JsonObject
                {
                    ["text"] = (f?["name"]?.GetValue<string>() ?? "signal")
                        + " — " + (f?["evidence"]?.GetValue<string>() ?? ""),
                },
                ["locations"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["physicalLocation"] = new JsonObject
                        {
                            ["artifactLocation"] = new JsonObject { ["uri"] = f?["url"]?.GetValue<string>() ?? "" },
                            ["region"] = new JsonObject { ["startLine"] = 1 },
                        },
                    },
                },
            });
        }

        var sarif = new JsonObject
        {
            ["version"] = "2.1.0",
            ["$schema"] = "https://json.schemastore.org/sarif-2.1.0.json",
            ["runs"] = new JsonArray
            {
                new JsonObject
                {
                    ["tool"] = new JsonObject
                    {
                        ["driver"] = new JsonObject
                        {
                            ["name"] = "SecBrowser",
                            ["rules"] = rules,
                        },
                    },
                    ["results"] = results,
                },
            },
            ["properties"] = new JsonObject { ["title"] = title },
        };
        return sarif.ToJsonString();
    }

    private static string BuildMarkdown(
        string title, string? sessionId, int packetCount, int findingCount,
        JsonArray findings, System.Collections.Generic.List<PacketModel> packets)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# " + title);
        sb.AppendLine();
        sb.AppendLine("- 生成时间：" + DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss zzz"));
        sb.AppendLine("- 会话：" + (sessionId ?? "全部"));
        sb.AppendLine("- 扫描包数：" + packetCount + "；线索数：" + findingCount);
        sb.AppendLine();
        sb.AppendLine("## 发现");
        sb.AppendLine();
        sb.AppendLine("| 严重度 | 类别 | 名称 | 包 | 证据 |");
        sb.AppendLine("|---|---|---|---|---|");
        foreach (var f in findings)
        {
            string cell(string key) => (f?[key]?.ToString() ?? "").Replace("|", "\\|").Replace("\n", " ");
            sb.Append("| ").Append(cell("severity")).Append(" | ").Append(cell("category"))
              .Append(" | ").Append(cell("name")).Append(" | #").Append(cell("packetId"))
              .Append(" | ").Append(cell("evidence")).Append(" |").AppendLine();
        }

        sb.AppendLine();
        sb.AppendLine("## 请求台账");
        sb.AppendLine();
        foreach (var p in packets.Take(200))
        {
            sb.AppendLine("- " + BuildFpLine(p));
        }

        if (packets.Count > 200)
        {
            sb.AppendLine();
            sb.AppendLine("> 台账仅列前 200 条，完整证据请用 `evidence.export`。");
        }

        return sb.ToString();
    }

    private static string BuildHtml(
        string title, string? sessionId, int packetCount, int findingCount,
        JsonArray findings, System.Collections.Generic.List<PacketModel> packets)
    {
        string esc(string? s) => WebUtility.HtmlEncode(s ?? "");
        var sb = new StringBuilder();
        sb.Append("<!doctype html><html><head><meta charset=\"utf-8\"><title>").Append(esc(title))
          .Append("</title><style>body{font-family:system-ui,sans-serif;margin:2rem}table{border-collapse:collapse}td,th{border:1px solid #ddd;padding:6px}code{background:#f5f5f5}</style></head><body>");
        sb.Append("<h1>").Append(esc(title)).Append("</h1>");
        sb.Append("<p>生成时间：").Append(esc(DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss zzz")))
          .Append("　会话：").Append(esc(sessionId ?? "全部"))
          .Append("　扫描包数：").Append(packetCount)
          .Append("　线索数：").Append(findingCount).Append("</p>");
        sb.Append("<h2>发现</h2><table><tr><th>严重度</th><th>类别</th><th>名称</th><th>包</th><th>证据</th></tr>");
        foreach (var f in findings)
        {
            string cell(string key) => esc(f?[key]?.ToString() ?? "");
            sb.Append("<tr><td>").Append(cell("severity")).Append("</td><td>").Append(cell("category"))
              .Append("</td><td>").Append(cell("name")).Append("</td><td>#").Append(cell("packetId"))
              .Append("</td><td><code>").Append(cell("evidence")).Append("</code></td></tr>");
        }

        sb.Append("</table><h2>请求台账</h2><ul>");
        foreach (var p in packets.Take(200))
        {
            sb.Append("<li><code>").Append(esc(BuildFpLine(p))).Append("</code></li>");
        }

        sb.Append("</ul></body></html>");
        return sb.ToString();
    }
}
