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
/// scan.active：受限的主动探测。只在请求模板的 § 载荷位注入无害探针字符串，
/// 复用 repeater.send 发包/入册通道，按基线响应做差异判定。
/// 不实现通用漏洞扫描器：产出的是信号，最终判定与复测仍由测试人员完成。
/// </summary>
internal sealed class ActiveScanService
{
    private readonly AgentContext Owner;
    internal ActiveScanService(AgentActions owner) => Owner = new AgentContext(owner);

    internal sealed record Signal(string Category, string Severity, string Evidence, string Hint);

    private static readonly string[] DefaultPayloads =
    {
        "SECBREFLECT9",
        "1'",
        "1\"",
        "' OR '1'='1",
        "; echo SECBCMD",
        "| echo SECBCMD",
        "<secbx>probe</secbx>",
        "<secb>x</secb>",
        "../../../../etc/passwd",
        "SECBSSRF9",
        "//evil.example",
        "https://evil.example",
        "%0d%0aX-Injected:%201",
    };

    public async Task<object> ScanAsync(JsonNode? args, CancellationToken ct)
    {
        var a = new RpcArgs(args);
        string url = a.RequireString("url");
        string method = a.Str("method") ?? "GET";
        string body = a.Str("body") ?? "";
        string? oobToken = a.Str("oobToken");
        if (!url.Contains('§') && !body.Contains('§'))
        {
            throw RpcException.Invalid("url 或 body 必须包含 § 载荷位", "url");
        }

        int maxRequests = a.Int("maxRequests", 12);
        if (maxRequests < 2 || maxRequests > 50)
        {
            throw RpcException.Invalid("maxRequests 必须在 2..50", "maxRequests");
        }

        int delayMs = a.Int("delayMs", 0);
        if (delayMs < 0 || delayMs > 60000)
        {
            throw RpcException.Invalid("delayMs 必须在 0..60000", "delayMs");
        }

        var checks = a.Strings("checks");
        var payloads = a.Strings("payloads");
        if (payloads.Count == 0)
        {
            payloads = DefaultPayloads.Take(maxRequests - 1).ToArray();
        }

        JsonNode? headers = a.Raw("headers")?.DeepClone();
        bool useBrowserSession = a.NullableBool("useBrowserSession") ?? false;

        var baselineResp = ToObject(await Owner.Owner.RepeaterSvc.RepeaterSend(
            BuildArgs(url, method, body, headers, "SECBBASELINE7", delayMs, useBrowserSession), ct));
        int baseStatus = GetInt(baselineResp, "status");
        int baseLen = GetString(baselineResp, "responseBody").Length;
        long baseTime = GetLong(baselineResp, "timeMs");
        string baseBody = GetString(baselineResp, "responseBody");

        var findings = new List<object>();
        int sent = 1;
        foreach (string payload in payloads.Take(maxRequests - 1))
        {
            if (delayMs > 0)
            {
                await Task.Delay(delayMs, ct);
            }

            var resp = ToObject(await Owner.Owner.RepeaterSvc.RepeaterSend(
                BuildArgs(url, method, body, headers, payload, delayMs, useBrowserSession), ct));
            sent++;

            var signal = Evaluate(payload, resp, baseStatus, baseLen, baseTime, baseBody, checks, oobToken);
            if (signal != null)
            {
                findings.Add(new
                {
                    id = "AS-" + findings.Count,
                    category = signal.Category,
                    severity = signal.Severity,
                    payload,
                    status = GetInt(resp, "status"),
                    length = GetString(resp, "responseBody").Length,
                    timeMs = GetLong(resp, "timeMs"),
                    reqId = GetLong(resp, "reqId"),
                    evidence = signal.Evidence,
                    hint = signal.Hint,
                });
            }
        }

        return new
        {
            ok = true,
            sent,
            @checked = payloads.Count,
            baseline = new { status = baseStatus, length = baseLen, timeMs = baseTime },
            findingCount = findings.Count,
            findings = findings.ToArray(),
            hint = "信号需人工确认；探针为无害标记字符串，勿用于未授权目标",
        };
    }

    private static JsonObject BuildArgs(string url, string method, string body,
        JsonNode? headers, string payload, int delayMs, bool useBrowserSession)
    {
        var obj = new JsonObject
        {
            ["url"] = url.Replace("§", payload),
            ["method"] = method,
            ["includeBody"] = true,
            ["bodyMaxLen"] = 8192,
            ["delayMs"] = delayMs,
            ["useBrowserSession"] = useBrowserSession,
        };
        if (!string.IsNullOrEmpty(body))
        {
            obj["body"] = body.Replace("§", payload);
        }

        if (headers != null)
        {
            obj["headers"] = headers.DeepClone();
        }

        return obj;
    }

    /// <summary>差异判定：按严重度从高到低挑第一个命中的信号，每条 payload 只报一条。</summary>
    internal static Signal? Evaluate(string payload, JsonObject resp,
        int baseStatus, int baseLen, long baseTime, string baseBody, IReadOnlyList<string> checks,
        string? oobToken = null)
    {
        bool Want(string name) => checks.Count == 0
            || checks.Any(c => string.Equals(c, name, StringComparison.OrdinalIgnoreCase));

        string body = GetString(resp, "responseBody");
        int status = GetInt(resp, "status");
        int length = body.Length;
        long time = GetLong(resp, "timeMs");

        if (Want("cmd") && body.Contains("SECBCMD", StringComparison.OrdinalIgnoreCase))
        {
            return new Signal("cmd", "high", "SECBCMD", "命令注入标记被回显，需手工确认是否真正执行");
        }

        if (Want("xss") && payload.Contains('<') && body.Contains(payload, StringComparison.OrdinalIgnoreCase))
        {
            return new Signal("xss", "high", Clip(payload), "HTML 标签探针原样回显，疑似反射型 XSS，需确认输出上下文");
        }

        if (Want("crlf") && body.Contains("X-Injected", StringComparison.OrdinalIgnoreCase))
        {
            return new Signal("crlf", "high", "X-Injected", "CRLF 注入标记出现在响应中，疑似响应头注入");
        }

        if (Want("oob") && oobToken != null && oobToken.Length > 0
            && body.Contains(oobToken, StringComparison.OrdinalIgnoreCase))
        {
            return new Signal("oob", "high", Clip(oobToken), "带外标记被回显；仍需到 OOB 平台确认真实回连");
        }

        if (Want("redirect") && status is >= 300 and < 400
            && body.Contains("evil.example", StringComparison.OrdinalIgnoreCase))
        {
            return new Signal("redirect", "high", Clip(payload), "3xx 响应中含外部域名，疑似开放重定向");
        }

        if (Want("host") && body.Contains("evil.example", StringComparison.OrdinalIgnoreCase))
        {
            return new Signal("host", "medium", Clip(payload), "响应体回显外部 Host，疑似 Host 头注入");
        }

        if (Want("ssrf") && body.Contains("SECBSSRF9", StringComparison.OrdinalIgnoreCase))
        {
            return new Signal("ssrf", "medium", "SECBSSRF9", "SSRF 标记被回显，疑似服务端发起了带外请求");
        }

        if (Want("reflection") && payload.Length >= 4
            && body.Contains(payload, StringComparison.OrdinalIgnoreCase))
        {
            return new Signal("reflection", "medium", Clip(payload), "探针回显在响应体中，需确认是否可注入脚本");
        }

        if (Want("traversal") && (body.Contains("root:", StringComparison.OrdinalIgnoreCase)
            || body.Contains("/etc/passwd", StringComparison.OrdinalIgnoreCase)))
        {
            return new Signal("traversal", "medium", Clip(body), "响应体出现系统文件内容特征，疑似路径穿越");
        }

        if (Want("sqli") && Regex.IsMatch(body,
                @"(?i)(sql syntax|mysql_fetch|sqlite3?|ora-\d{5}|unclosed quotation mark|syntax error near)"))
        {
            return new Signal("sqli", "medium", Clip(body), "响应体出现数据库错误特征，需手工确认注入点");
        }

        if (Want("status") && status > 0 && baseStatus > 0 && status != baseStatus)
        {
            return new Signal("status", "low", baseStatus + " → " + status, "状态码相对基线发生变化");
        }

        if (Want("length") && baseLen > 0
            && Math.Abs(length - baseLen) > Math.Max(32, baseLen * 0.1))
        {
            return new Signal("length", "low", baseLen + " → " + length, "响应长度相对基线显著变化");
        }

        if (Want("timing") && baseTime > 0 && time > baseTime * 3 + 200)
        {
            return new Signal("timing", "low", baseTime + " → " + time, "响应耗时相对基线显著增加");
        }

        return null;
    }

    private static JsonObject ToObject(object? value)
        => JsonSerializer.SerializeToNode(value) as JsonObject ?? new JsonObject();

    private static int GetInt(JsonObject obj, string key)
        => obj[key] is JsonValue v && v.TryGetValue<int>(out int i) ? i : 0;

    private static long GetLong(JsonObject obj, string key)
        => obj[key] is JsonValue v && v.TryGetValue<long>(out long l) ? l : 0;

    private static string GetString(JsonObject obj, string key)
    {
        string? s = obj[key]?.GetValue<string>();
        return s ?? "";
    }

    private static string Clip(string s) => s.Length <= 120 ? s : s[..120] + "…";
}
