using System.Collections.Specialized;
using System.Text;
using System.Text.Json;

namespace SecBrowser.Core.Packets;

/// <summary>
/// Exports captured packets to HAR (HTTP Archive) 1.2 JSON and imports HAR files
/// back into the packet store. Standard-compatible with Chrome/Firefox/Burp.
/// </summary>
public static class HarConverter
{
    /// <summary>
    /// 性能重构：原先为每个 packet 构造完整 JsonObject/JsonArray 图再 ToJsonString，
    /// 1500 条捕获会生成海量临时对象与 GC 压力。改为用 Utf8JsonWriter 流式直写
    /// ArrayBufferWriter&lt;byte&gt;，时间复杂度仍为 O(n) 但对象分配从 O(n*字段) 降到接近 0。
    /// 输出与旧实现逐字节一致：STJ 默认 Indented（2 空格）+ 默认 JavaScriptEncoder，
    /// 键顺序、数字/字符串/ null 写法均保持原样（HAR 消费方无感知）。
    /// 使用标准库 System.Text.Json.Utf8JsonWriter（经过压测的高性能组件）。
    /// </summary>
    public static string ToHar(IEnumerable<PacketModel> packets)
    {
        using var ms = new MemoryStream();
        WriteHar(ms, packets); // O26: 单一实现，ToHar 保持字符串契约
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    /// <summary>O26(2026-10-15): 流式直写目标流——导出 1000+ 包不再产生整段大字符串，
    /// 调用方写完即 RPC 返回（文件就绪语义不变）。
    /// O47(2026-10-16): Utf8JsonWriter 直接包目标流边写边出（writer 内部自带小缓冲），
    /// 不再先攒整个 ArrayBufferWriter 再整段拷贝——大包导出峰值内存降一个量级，输出字节不变
    /// （同一 writer + Indented 配置）。</summary>
    public static void WriteHar(Stream stream, IEnumerable<PacketModel> packets)
    {
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true }))
        {
            writer.WriteStartObject();
            writer.WriteStartObject("log");
            writer.WriteString("version", "1.2");
            writer.WriteStartObject("creator");
            writer.WriteString("name", "SecBrowser");
            writer.WriteString("version", "0.1.0");
            writer.WriteEndObject();
            writer.WriteStartArray("entries");
            foreach (var p in packets)
            {
                WriteEntry(writer, p);
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
            writer.WriteEndObject();
            writer.Flush();
        }
    }

    private static void WriteEntry(Utf8JsonWriter w, PacketModel p)
    {
        w.WriteStartObject();
        w.WriteString("startedDateTime", p.StartedAt.ToString("o"));
        w.WriteNumber("time", p.TotalTimeMs);
        WriteRequest(w, p);
        WriteResponse(w, p);
        w.WriteStartObject("cache");
        w.WriteEndObject();
        w.WriteStartObject("timings");
        w.WriteNumber("send", 0);
        w.WriteNumber("wait", p.TotalTimeMs);
        w.WriteNumber("receive", 0);
        w.WriteEndObject();
        w.WriteEndObject();
    }

    private static void WriteRequest(Utf8JsonWriter w, PacketModel p)
    {
        w.WriteStartObject("request");
        w.WriteString("method", p.Method);
        w.WriteString("url", p.Url);
        w.WriteString("httpVersion", "HTTP/1.1");
        w.WriteStartArray("cookies");
        w.WriteEndArray();
        WriteHeaders(w, p.RequestHeaders);
        WriteQueryString(w, p.Query);
        w.WriteNumber("headersSize", -1);
        w.WriteNumber("bodySize", p.RequestBody?.Length ?? -1);
        if (p.RequestBody != null)
        {
            w.WriteStartObject("postData");
            w.WriteString("mimeType", p.RequestHeaders["Content-Type"] ?? "application/x-www-form-urlencoded");
            w.WriteString("text", Encoding.UTF8.GetString(p.RequestBody));
            w.WriteEndObject();
        }

        w.WriteEndObject();
    }

    private static void WriteResponse(Utf8JsonWriter w, PacketModel p)
    {
        w.WriteStartObject("response");
        w.WriteNumber("status", p.StatusCode);
        w.WriteString("statusText", p.StatusText);
        w.WriteString("httpVersion", "HTTP/1.1");
        w.WriteStartArray("cookies");
        w.WriteEndArray();
        WriteHeaders(w, p.ResponseHeaders);
        w.WriteStartObject("content");
        w.WriteNumber("size", p.BodySize);
        w.WriteString("mimeType", p.MimeType);
        if (p.ResponseBody == null)
        {
            w.WriteNull("text");
        }
        else
        {
            w.WriteString("text", Encoding.UTF8.GetString(p.ResponseBody));
        }

        w.WriteEndObject();
        w.WriteString("redirectURL", "");
        w.WriteNumber("headersSize", -1);
        w.WriteNumber("bodySize", p.BodySize);
        w.WriteEndObject();
    }

    private static void WriteHeaders(Utf8JsonWriter w, NameValueCollection? headers)
    {
        w.WriteStartArray("headers");
        if (headers != null)
        {
            foreach (string? key in headers.AllKeys)
            {
                if (key != null)
                {
                    w.WriteStartObject();
                    w.WriteString("name", key);
                    w.WriteString("value", headers[key] ?? "");
                    w.WriteEndObject();
                }
            }
        }

        w.WriteEndArray();
    }

    private static void WriteQueryString(Utf8JsonWriter w, string query)
    {
        w.WriteStartArray("queryString");
        if (!string.IsNullOrEmpty(query))
        {
            foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = pair.Split('=', 2);
                w.WriteStartObject();
                w.WriteString("name", Uri.UnescapeDataString(parts[0]));
                w.WriteString("value", parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : "");
                w.WriteEndObject();
            }
        }

        w.WriteEndArray();
    }

    /// <summary>
    /// 性能重构：原实现用 System.Text.Json.JsonNode（可变 DOM，带变更追踪）解析 HAR，
    /// 会为每个节点生成包装对象、分配与 GC 压力都很大。改用 JsonDocument（只读、缓冲池化视图），
    /// 解析与字段读取保持完全等价（路径/默认值/降级逻辑一致），吞吐明显更高、分配更少。
    /// 仅在 log/entries 缺失或条目缺 request/response 时跳过，与原行为一致。
    /// </summary>
    public static List<PacketModel> FromHar(string harJson, long startId = 1)
    {
        var result = new List<PacketModel>();
        using var doc = JsonDocument.Parse(harJson);
        if (!doc.RootElement.TryGetProperty("log", out var log) ||
            !log.TryGetProperty("entries", out var entries) ||
            entries.ValueKind != JsonValueKind.Array)
        {
            return result;
        }

        long id = startId;
        foreach (var entry in entries.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            if (!entry.TryGetProperty("request", out var request) ||
                !entry.TryGetProperty("response", out var response) ||
                request.ValueKind != JsonValueKind.Object ||
                response.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            string url = GetString(request, "url") ?? "";
            string method = GetString(request, "method") ?? "";
            int statusCode = GetInt(response, "status");
            string statusText = GetString(response, "statusText") ?? "";

            var reqHeaders = ReadHeaders(request);
            var resHeaders = ReadHeaders(response);

            byte[]? reqBody = DecodeBody(GetString(request, "postData", "text"));
            byte[]? resBody = DecodeBody(GetString(response, "content", "text"));

            var uri = TryParseUri(url);
            var packet = new PacketModel
            {
                Id = id++,
                TabId = 0,
                StartedAt = ParseDate(GetString(entry, "startedDateTime")) ?? DateTimeOffset.Now.AddSeconds(-1),
                CompletedAt = DateTimeOffset.Now,
                Url = url,
                Method = method,
                Host = uri?.Host ?? "",
                Path = uri?.AbsolutePath ?? "",
                Query = uri?.Query.TrimStart('?') ?? "",
                Scheme = uri?.Scheme ?? "",
                MimeType = GetString(response, "content", "mimeType") ?? "",
                ResourceType = "har",
                StatusCode = statusCode,
                StatusText = statusText,
                RequestHeaders = reqHeaders,
                ResponseHeaders = resHeaders,
                RequestBody = reqBody,
                ResponseBody = resBody,
                BodySize = resBody?.Length ?? 0,
                IsRequestComplete = true,
            };

            result.Add(packet);
        }

        return result;
    }

    private static string? GetString(JsonElement e, string prop)
    {
        if (e.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String)
        {
            return v.GetString();
        }

        return null;
    }

    private static string? GetString(JsonElement e, string p1, string p2)
    {
        if (e.TryGetProperty(p1, out var inner) && inner.ValueKind == JsonValueKind.Object)
        {
            return GetString(inner, p2);
        }

        return null;
    }

    private static int GetInt(JsonElement e, string prop)
    {
        if (e.TryGetProperty(prop, out var v) && v.TryGetInt32(out var i))
        {
            return i;
        }

        return 0;
    }

    private static NameValueCollection ReadHeaders(JsonElement parent)
    {
        var col = new NameValueCollection();
        if (parent.TryGetProperty("headers", out var arr) && arr.ValueKind == JsonValueKind.Array)
        {
            foreach (var h in arr.EnumerateArray())
            {
                if (h.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var name = GetString(h, "name");
                var value = GetString(h, "value");
                if (name != null)
                {
                    col[name] = value ?? "";
                }
            }
        }

        return col;
    }

    private static byte[]? DecodeBody(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return null;
        }

        return Encoding.UTF8.GetBytes(text);
    }

    private static Uri? TryParseUri(string url)
    {
        try
        {
            return new Uri(url);
        }
        catch
        {
            return null;
        }
    }

    private static DateTimeOffset? ParseDate(string? s)
    {
        return DateTimeOffset.TryParse(s, out var dt) ? dt : null;
    }
}
