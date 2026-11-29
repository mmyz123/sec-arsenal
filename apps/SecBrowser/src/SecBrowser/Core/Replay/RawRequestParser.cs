using System.Collections.Specialized;
using System.Text;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;

namespace SecBrowser.Core.Replay;

/// <summary>
/// 把 Burp 风格的原始 HTTP 请求文本（"GET /path HTTP/1.1 + Host 头 + 空行 + body"）解析成
/// method / url / headers / body，供 repeater.*、intruder.run 以原始报文方式调用。
/// 相对路径按 Host 头补全 scheme（默认 http）；绝对 URL 直接沿用。
/// </summary>
public static class RawRequestParser
{
    public sealed class Parsed
    {
        public string Method { get; init; } = "GET";
        public string Url { get; init; } = "";
        public NameValueCollection Headers { get; init; } = new();
        public string? Body { get; init; }
        public string? Error { get; init; }
    }

    public static Parsed Parse(string raw, string defaultScheme = "http")
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new Parsed { Error = "空请求文本" };
        }

        // 统一按 \n 切分，兼容 CRLF / LF / 混用
        var normalized = raw.Replace("\r\n", "\n");
        if (normalized.StartsWith('\n'))
        {
            normalized = normalized.TrimStart('\n');
        }

        int headEnd = normalized.IndexOf("\n\n", StringComparison.Ordinal);
        string head = headEnd >= 0 ? normalized[..headEnd] : normalized;
        string? body = headEnd >= 0 ? normalized[(headEnd + 2)..] : null;

        var lines = head.Split('\n');
        var requestLine = lines[0].Trim();
        var parts = requestLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
        {
            return new Parsed { Error = "请求行缺少 method/target" };
        }

        string method = parts[0].ToUpperInvariant();
        string target = parts[1];
        var headers = new NameValueCollection();
        for (int i = 1; i < lines.Length; i++)
        {
            var line = lines[i];
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            int idx = line.IndexOf(':');
            if (idx <= 0)
            {
                continue;
            }

            headers[line[..idx].Trim()] = line[(idx + 1)..].Trim();
        }

        string url;
        if (target.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            target.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            url = target;
        }
        else
        {
            string host = headers["Host"] ?? "";
            if (string.IsNullOrEmpty(host))
            {
                return new Parsed { Error = "相对路径且缺少 Host 头" };
            }

            url = defaultScheme + "://" + host + (target.StartsWith('/') ? target : "/" + target);
        }

        // 原始报文末尾常带一个换行（报文结束空行），去掉它再当 body
        if (body != null)
        {
            if (body.EndsWith('\n'))
            {
                body = body[..^1];
            }

            if (body.Length == 0)
            {
                body = null;
            }
        }

        return new Parsed { Method = method, Url = url, Headers = headers, Body = body };
    }

    /// <summary>
    /// 解析原始请求并合并进调用参数（显式参数优先，未给出的键才用解析结果填充），
    /// 便于直接复用 BuildReplayRequest 等既有构造逻辑。
    /// </summary>
    public static JsonObject ToArgs(string raw, JsonNode? original = null)
    {
        var parsed = Parse(raw);
        if (parsed.Error != null)
        {
            throw RpcException.Invalid($"request 解析失败: {parsed.Error}", "request");
        }

        var args = original is JsonObject obj ? (JsonObject)obj.DeepClone() : new JsonObject();
        if (string.IsNullOrEmpty(args["url"]?.GetValue<string>()))
        {
            args["url"] = parsed.Url;
        }

        if (string.IsNullOrEmpty(args["method"]?.GetValue<string>()))
        {
            args["method"] = parsed.Method;
        }

        if (args["headers"] == null && parsed.Headers.Count > 0)
        {
            var headers = new JsonObject();
            foreach (string key in parsed.Headers)
            {
                var value = parsed.Headers[key];
                if (value != null)
                {
                    headers[key] = value;
                }
            }

            args["headers"] = headers;
        }

        if (args["body"] == null && parsed.Body != null)
        {
            args["body"] = parsed.Body;
        }

        return args;
    }
}
