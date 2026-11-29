using System;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace SecBrowser.Core.Agent;

/// <summary>
/// rpc.export：从 MethodCatalog 生成机器可读契约（供外部 AI / 脚本接入）。
/// 只导出元数据，不执行任何方法。
/// </summary>
internal sealed class RpcExportService
{
    public object Export(JsonNode? args)
    {
        string? category = new RpcArgs(args).Str("category");
        var methods = MethodCatalog.Methods
            .Where(m => category == null || m.Category == category)
            .OrderBy(m => m.Name, StringComparer.Ordinal)
            .Select(m => new
            {
                name = m.Name,
                category = m.Category,
                @params = m.Params.Select(p => new
                {
                    name = p.Name,
                    type = p.Type,
                    required = p.Required,
                    description = p.Desc,
                }).ToArray(),
                returns = m.Returns,
                preconditions = m.Preconditions,
                since = m.Since,
                aliases = m.Aliases,
            }).ToArray();

        var doc = new
        {
            schema = "secbrowser-rpc-catalog/1",
            exportedAt = DateTimeOffset.Now.ToString("o"),
            transport = new { httpPost = "http://127.0.0.1:8890/", jsonRpc = "2.0" },
            count = methods.Length,
            methods,
        };
        string json = JsonSerializer.Serialize(doc);
        string? path = new RpcArgs(args).Str("path");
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

        return new { ok = writtenTo == null || warn == null, count = methods.Length, chars = json.Length, writtenTo, warn, contract = doc };
    }
}
