using System.Collections.Specialized;
using System.Security.Cryptography;
using System.Text;

namespace SecBrowser.Core.Packets;

public sealed class PacketModel
{
    public long Id { get; init; }
    public int TabId { get; init; }
    public DateTimeOffset StartedAt { get; init; }
    public DateTimeOffset CompletedAt { get; init; }

    public string Url { get; init; } = "";
    public string Method { get; init; } = "";
    public string Host { get; init; } = "";
    public string Path { get; init; } = "";
    public string Query { get; init; } = "";
    public string Scheme { get; init; } = "";
    public string MimeType { get; init; } = "";
    public string ResourceType { get; init; } = "";
    public string? Initiator { get; init; }

    public int StatusCode { get; init; }
    public string StatusText { get; init; } = "";
    public ulong RequestIdentifier { get; init; }

    public NameValueCollection RequestHeaders { get; init; } = new();
    public NameValueCollection ResponseHeaders { get; init; } = new();

    public byte[]? RequestBody { get; init; }

    /// <summary>O67: 请求体超过捕获上限被截断（packet.detail 回显 requestBodyTruncated）。</summary>
    public bool RequestBodyTruncated { get; init; }
    public byte[]? ResponseBody { get; init; }

    public long ReceivedContentLength { get; init; }
    public long BodySize { get; init; }
    public long TotalTimeMs => (long)(CompletedAt - StartedAt).TotalMilliseconds;

    // 性能重构：body 文本化（UTF-8 解码或 base64）是高频访问（intruder grep、macro 提取、报文序列化），
    // 而 ResponseBody/RequestBody 均为 init（构造后不可变），故惰性记忆化，避免每次访问重复解码分配。
    private string? _requestBodyText;
    private string? _responseBodyText;

    public string RequestBodyText => _requestBodyText ??= BodyToString(RequestBody);
    public string ResponseBodyText => _responseBodyText ??= BodyToString(ResponseBody);

    public bool IsRequestComplete { get; init; }
    public bool HasError { get; init; }

    /// <summary>S5 证据链：该包是 3xx 重定向中间跳（OnResourceRedirect 捕获，非最终响应）。</summary>
    public bool IsRedirectHop { get; init; }

    /// <summary>S6 重定向链：最终包记录其链上前序跳的 packet Id（按发生顺序）；空=无重定向。</summary>
    public long[] RedirectHopIds { get; init; } = System.Array.Empty<long>();

    /// <summary>P2 来源标记：browser（CEF 抓包，默认）| repeater（repeater.send 主动探针入册）。</summary>
    public string Origin { get; init; } = "browser";

    /// <summary>P2-d 会话作用域：agent.setSession 设定后入册的包带该名；空=未分会话。
    /// evidence.export {sessionId} 按此过滤，防多台账会话共用 agent 时 req# 串轮。</summary>
    public string Session { get; set; } = "";

    // S5 证据指纹：响应体 SHA-256（惰性记忆化，同 body 文本化理由）。
    private string? _reqSha256;
    public string ReqSha256 => _reqSha256 ??= Convert.ToHexString(
        SHA256.HashData(ResponseBody ?? System.Array.Empty<byte>())).ToLowerInvariant();

    // P4：reqSha256 实为响应体哈希（字段名兼容保留）——respSha256 名实相符，respSha256 与 ReqSha256 同值。
    //
    // O1(2026-10-24)：失败包（HasError 或 status<=0，即压根没拿到响应体）必须回缺失值 null，
    // 不能退化成 sha256("") = e3b0c442…——那是"看起来完全正常"的合法 64 hex，
    // 会让 verify_ledger.py E13 / evidence_recheck.py D2 把两个不同目标的失败探针判成"响应一致"。
    // 判据放属性里，导出/packetList/persistence 各消费点自动拿到同一结论，不再各补一次"失败就置空"。
    // ReqSha256 保持现值不动（字段名已 deprecated，持久化 JSONL 里的 reqSha256 兼容历史快照）。
    // 禁止改回空串 ""：空串会被部分下游当"有值但不同"，语义比 null 更糟。
    public string? RespSha256 => (HasError || StatusCode <= 0) ? null : ReqSha256;

    // P4：请求原文哈希 = SHA-256(METHOD + "\n" + URL(含 query) + "\n" + requestBody 原始字节)。
    // 同 path 不同 query/body 必不同；响应同形（含空体）时也能区分探针。惰性记忆化。
    private string? _reqHash;
    public string ReqHash => _reqHash ??= ComputeReqHash();

    private string ComputeReqHash()
    {
        byte[] head = Encoding.UTF8.GetBytes(Method + "\n" + Url + "\n");
        byte[] body = RequestBody ?? System.Array.Empty<byte>();
        byte[] buf = new byte[head.Length + body.Length];
        System.Buffer.BlockCopy(head, 0, buf, 0, head.Length);
        System.Buffer.BlockCopy(body, 0, buf, head.Length, body.Length);
        return Convert.ToHexString(SHA256.HashData(buf)).ToLowerInvariant();
    }

    internal static string BodyToString(byte[]? body)
    {
        if (body == null || body.Length == 0)
        {
            return "";
        }

        if (body.Length <= 8)
        {
            return Encoding.UTF8.GetString(body);
        }

        // Try UTF-8 first, fall back to base64 for binary payloads.
        try
        {
            var utf8 = new UTF8Encoding(false, true);
            return utf8.GetString(body);
        }
        catch (DecoderFallbackException)
        {
            return Convert.ToBase64String(body);
        }
    }

    public override string ToString() =>
        $"{Method} {Path}{(string.IsNullOrEmpty(Query) ? "" : "?" + Query)}  [{StatusCode}]  {TotalTimeMs}ms";
}