using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Logging;

namespace SecBrowser.Core.Handoff;

/// <summary>
/// 与本地安全工具链（sqlmap / ffuf / hydra，位于 C:\Tools）的原生桥接。
/// 安全铁律：仅支持 mode="detect"（证明存在，禁 dump / 读数据 / 写数据 / 删数据）。
/// 命令由本类自行拼装，extra 仅允许白名单键，杜绝危险透传。
/// </summary>
public sealed class ToolHandoff
{
    private const string ToolsDir = @"C:\Tools";

    private static readonly HashSet<string> SqlmapSafeExtra = new(StringComparer.OrdinalIgnoreCase)
    {
        "level", "risk", "threads", "dbms", "technique", "prefix", "suffix",
        "tamper", "random-agent", "charset", "crawler", "os", "no-cast",
    };

    public async Task<object> RunAsync(JsonNode args, CancellationToken ct)
    {
        // 兼容 {cmd:{toolName,target,...}} 形态（methodSchema 早期公布的写法）
        if (args["cmd"] is JsonObject cmdWrapper)
        {
            var merged = (JsonObject)cmdWrapper.DeepClone();
            if (merged["tool"] == null && merged["toolName"]?.GetValue<string>() is string toolName)
            {
                merged["tool"] = toolName;
            }

            if (args is JsonObject argsObject)
            {
                foreach (var kv in argsObject)
                {
                    if (kv.Key != "cmd" && merged[kv.Key] == null)
                    {
                        merged[kv.Key] = kv.Value?.DeepClone();
                    }
                }
            }

            args = merged;
        }

        string tool = args["tool"]?.GetValue<string>() ?? throw new ArgumentException("缺少 tool");
        string mode = args["mode"]?.GetValue<string>() ?? "detect";
        if (!string.Equals(mode, "detect", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("handoff 仅支持 mode=\"detect\"（证明存在，禁 dump/读/写/删）");
        }

        var target = args["target"] ?? throw new ArgumentException("缺少 target");
        string url = target["url"]?.GetValue<string>() ?? throw new ArgumentException("缺少 target.url");
        if (string.IsNullOrEmpty(url))
        {
            throw new ArgumentException("target.url 不能为空");
        }

        int timeoutMs = args["timeoutMs"]?.GetValue<int>() ?? 300000;

        (string file, string arguments, string toolName) cmd = tool.ToLowerInvariant() switch
        {
            "sqlmap" => BuildSqlmap(target, args["extra"]),
            "ffuf" => BuildFfuf(target, args["extra"]),
            "hydra" => BuildHydra(target, args["extra"]),
            _ => throw RpcException.Unsupported($"不支持的 tool: {tool}（支持 sqlmap/ffuf/hydra）", "tool"),
        };

        LogService.Warn($"handoff.{cmd.toolName} 以 detect 模式启动（证明存在，不取数据）: {url}");
        var (output, exitCode, timedOut) = await RunProcessAsync(cmd.file, cmd.arguments, timeoutMs, ct);

        bool proved = cmd.toolName switch
        {
            "sqlmap" => output.Contains("is vulnerable", StringComparison.OrdinalIgnoreCase) ||
                        output.Contains("appears to be vulnerable", StringComparison.OrdinalIgnoreCase),
            "ffuf" => output.Contains("[#] FUZZ", StringComparison.OrdinalIgnoreCase) ||
                      RegexCount(output, @"StatusCode:\s*\d+") > 0,
            "hydra" => output.Contains("login:", StringComparison.OrdinalIgnoreCase) ||
                       output.Contains("password found", StringComparison.OrdinalIgnoreCase),
            _ => false,
        };

        return new
        {
            ok = true,
            tool = cmd.toolName,
            mode = "detect",
            proved,
            exitCode,
            timedOut,
            command = $"{Path.GetFileName(cmd.file)} {cmd.arguments}",
            output = Clip(output, 20000),
        };
    }

    private (string file, string arguments, string toolName) BuildSqlmap(JsonNode target, JsonNode? extra)
    {
        var sb = new StringBuilder();
        sb.Append(" -u ").Append(Quote(target["url"]!.GetValue<string>()));
        var method = target["method"]?.GetValue<string>();
        var body = target["body"]?.GetValue<string>();
        var parameter = target["parameter"]?.GetValue<string>();

        if (!string.IsNullOrEmpty(parameter))
        {
            sb.Append(" -p ").Append(Quote(parameter));
        }

        if (!string.IsNullOrEmpty(method) && !string.Equals(method, "GET", StringComparison.OrdinalIgnoreCase))
        {
            sb.Append(" --method ").Append(method);
            if (!string.IsNullOrEmpty(body))
            {
                sb.Append(" --data ").Append(Quote(body!));
            }
        }
        else if (!string.IsNullOrEmpty(body))
        {
            sb.Append(" --data ").Append(Quote(body!));
        }

        var headers = target["headers"] as JsonArray;
        if (headers != null)
        {
            var hs = new List<string>();
            foreach (var h in headers)
            {
                var n = h?["name"]?.GetValue<string>();
                var v = h?["value"]?.GetValue<string>();
                if (!string.IsNullOrEmpty(n))
                {
                    hs.Add($"{n}: {v ?? ""}");
                }
            }

            if (hs.Count > 0)
            {
                sb.Append(" --headers ").Append(Quote(string.Join("\n", hs)));
            }
        }

        // 强制检测模式护栏
        sb.Append(" --batch --level=1 --risk=1 --answers=\"follow=Y\"");

        if (extra is JsonObject jo)
        {
            foreach (var kv in jo)
            {
                if (!SqlmapSafeExtra.Contains(kv.Key))
                {
                    throw new ArgumentException($"sqlmap extra 含非白名单键: {kv.Key}（危险参数禁止透传）");
                }

                if (kv.Value is JsonValue jv && jv.GetValueKind() == System.Text.Json.JsonValueKind.True)
                {
                    sb.Append(" --").Append(kv.Key);
                }
                else
                {
                    sb.Append(" --").Append(kv.Key).Append(' ').Append(Quote(kv.Value?.ToString() ?? ""));
                }
            }
        }

        return (Path.Combine(ToolsDir, "sqlmap.bat"), sb.ToString(), "sqlmap");
    }

    private (string file, string arguments, string toolName) BuildFfuf(JsonNode target, JsonNode? extra)
    {
        var sb = new StringBuilder();
        sb.Append(" -u ").Append(Quote(target["url"]!.GetValue<string>()));
        var method = target["method"]?.GetValue<string>();
        if (!string.IsNullOrEmpty(method))
        {
            sb.Append(" -X ").Append(method);
        }

        string? wordlist = extra?["wordlist"]?.GetValue<string>();
        if (string.IsNullOrEmpty(wordlist))
        {
            wordlist = Path.Combine(ToolsDir, "bin", "common.txt");
        }

        sb.Append(" -w ").Append(Quote(wordlist!));
        sb.Append(" -mc all -t 20");
        var mc = extra?["matchCodes"]?.GetValue<string>();
        if (!string.IsNullOrEmpty(mc))
        {
            sb.Append(" -mc ").Append(mc);
        }

        return (Path.Combine(ToolsDir, "ffuf.exe"), sb.ToString(), "ffuf");
    }

    private (string file, string arguments, string toolName) BuildHydra(JsonNode target, JsonNode? extra)
    {
        if (extra == null)
        {
            throw new ArgumentException("hydra 需要 extra:{user,passlist,service}");
        }

        var uri = new Uri(target["url"]!.GetValue<string>());
        string host = uri.Host;
        string service = extra["service"]?.GetValue<string>() ?? (uri.Scheme == "https" ? "https" : "http");
        string? user = extra["user"]?.GetValue<string>();
        string? userlist = extra["userlist"]?.GetValue<string>();
        string? passlist = extra["passlist"]?.GetValue<string>();
        if (string.IsNullOrEmpty(passlist))
        {
            throw new ArgumentException("hydra 需要 extra.passlist 字典路径");
        }

        var sb = new StringBuilder();
        if (!string.IsNullOrEmpty(user))
        {
            sb.Append(" -l ").Append(Quote(user!));
        }
        else if (!string.IsNullOrEmpty(userlist))
        {
            sb.Append(" -L ").Append(Quote(userlist!));
        }
        else
        {
            sb.Append(" -l admin");
        }

        sb.Append(" -P ").Append(Quote(passlist!));
        sb.Append(" -t 4 -V");
        sb.Append(' ').Append(Quote(host)).Append(' ').Append(service);

        return (Path.Combine(ToolsDir, "hydra.bat"), sb.ToString(), "hydra");
    }

    private static string Quote(string? s)
    {
        if (string.IsNullOrEmpty(s))
        {
            return "\"\"";
        }

        if (s.Contains(' ') || s.Contains('"') || s.Contains('&') || s.Contains('|') || s.Contains('^') || s.Contains('<') || s.Contains('>'))
        {
            return "\"" + s.Replace("\"", "\\\"") + "\"";
        }

        return s;
    }

    // 复用编译后的正则，避免每次调用都 new Regex 分配（重构规则2：标准库 + 缓存，行为不变）。
    private static int RegexCount(string text, string pattern)
    {
        var re = RegexCache.Get(pattern, RegexOptions.Compiled);
        int n = 0;
        var m = re.Match(text);
        while (m.Success)
        {
            n++;
            m = m.NextMatch();
        }

        return n;
    }

    private static string Clip(string s, int max)
    {
        return s.Length <= max ? s : s.Substring(0, max) + "\n... (输出已截断)";
    }

    private async Task<(string output, int exitCode, bool timedOut)> RunProcessAsync(
        string fileName, string arguments, int timeoutMs, CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };

        using var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        var sb = new StringBuilder();
        var gate = new object();
        const int cap = 20000;

        void Append(string? line)
        {
            if (line == null)
            {
                return;
            }

            lock (gate)
            {
                if (sb.Length < cap)
                {
                    sb.AppendLine(line);
                }
            }
        }

        proc.OutputDataReceived += (_, e) => Append(e.Data);
        proc.ErrorDataReceived += (_, e) => Append(e.Data);

        if (!proc.Start())
        {
            throw new InvalidOperationException($"无法启动工具: {fileName}");
        }

        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var timeoutTask = Task.Delay(timeoutMs, cts.Token);
        var exitTask = proc.WaitForExitAsync(ct);

        var completed = await Task.WhenAny(exitTask, timeoutTask);
        bool timedOut = completed != exitTask;
        if (timedOut)
        {
            LogService.Warn($"handoff 工具超时（{timeoutMs}ms），终止进程");
            try
            {
                proc.Kill(true);
            }
            catch
            {
            }
        }

        try
        {
            await proc.WaitForExitAsync(CancellationToken.None);
        }
        catch
        {
        }

        cts.Cancel();
        return (sb.ToString(), proc.ExitCode, timedOut);
    }
}
