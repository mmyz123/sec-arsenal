using System.Text;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Logging;
using SecBrowser.Core.Replay;

namespace SecBrowser.Core.Seed;

/// <summary>
/// 测试数据播种：通过目标自身管理接口造特定业务状态（账号/订单），支撑依赖前置
/// 数据的逻辑漏洞测试。可插拔 recipe 模型：每个目标一套 recipe 调其管理 API。
/// 默认不启用（seed.setEnabled{enabled:true} 后才执行），避免对未授权目标误操作。
/// </summary>
public sealed class SeedService
{
    private readonly ReplayEngine _replay = new();
    private volatile bool _enabled;

    public object SetEnabled(bool enabled)
    {
        _enabled = enabled;
        LogService.Warn($"seed 造数能力已{(enabled ? "启用" : "停用")}（仅在授权目标上使用）");
        return new { ok = true, enabled };
    }

    public async Task<object> RunAsync(JsonNode args, CancellationToken ct)
    {
        if (!_enabled)
        {
            throw RpcException.State("seed 未启用：请先调用 seed.setEnabled{\"enabled\":true}（仅授权目标）",
                "先调用 seed.setEnabled 开启播种（仅授权目标）");
        }

        string target = args["target"]?.GetValue<string>() ?? throw new ArgumentException("缺少 target");
        string recipe = args["recipe"]?.GetValue<string>() ?? "";
        var steps = args["steps"] as JsonArray;

        // 加载 recipe 文件（可选）：%LocalAppData%\SecBrowser\seed-recipes\<recipe>.json
        JsonObject? recipeSpec = null;
        if (!string.IsNullOrEmpty(recipe))
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SecBrowser", "seed-recipes");
            string path = Path.Combine(dir, recipe + ".json");
            if (!File.Exists(path))
            {
                throw RpcException.NotFound($"未找到 recipe: {recipe}（应在 {path}）", "recipe");
            }

            recipeSpec = JsonNode.Parse(await File.ReadAllTextAsync(path, ct)) as JsonObject;
            steps = recipeSpec?["steps"] as JsonArray ?? steps;
        }

        if (steps == null || steps.Count == 0)
        {
            throw new ArgumentException("缺少 steps（内联请求序列）或 recipe 文件");
        }

        var results = new List<object>();
        foreach (var step in steps)
        {
            var req = BuildRequest(step!, target);
            var r = await _replay.SendAsync(req, ct);
            results.Add(new
            {
                ok = r.Success,
                status = r.StatusCode,
                error = r.Error,
                body = (r.ResponseBodyText ?? "").Length > 1000
                    ? (r.ResponseBodyText ?? "").Substring(0, 1000)
                    : (r.ResponseBodyText ?? ""),
            });
        }

        return new
        {
            ok = true,
            target,
            recipe = recipe.Length > 0 ? recipe : (string?)null,
            created = results,
        };
    }

    private static ReplayRequest BuildRequest(JsonNode step, string target)
    {
        string url = step["url"]?.GetValue<string>() ?? target;
        if (!url.Contains("://"))
        {
            url = target.TrimEnd('/') + "/" + url.TrimStart('/');
        }

        string method = step["method"]?.GetValue<string>() ?? "POST";
        var headers = new System.Collections.Specialized.NameValueCollection();
        if (step["headers"] is JsonArray ha)
        {
            foreach (var h in ha)
            {
                var n = h?["name"]?.GetValue<string>();
                var v = h?["value"]?.GetValue<string>();
                if (n != null)
                {
                    headers[n] = v ?? "";
                }
            }
        }

        if (step["cookie"]?.GetValue<string>() is string c && !string.IsNullOrEmpty(c))
        {
            headers["Cookie"] = c;
        }

        string? body = step["body"]?.GetValue<string>();
        return new ReplayRequest(url, method, headers, body == null ? null : Encoding.UTF8.GetBytes(body));
    }
}
