using System;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SecBrowser.Core.Packets;

namespace SecBrowser.Core.Agent;

/// <summary>
/// codec.decodeCaptured：把已抓到的请求/响应体按 Content-Encoding 解压后再解码。
/// 与 codec.decode 的区别：后者只处理调用方给的纯文本；本方法的数据来源是抓包，
/// 因此能复用 DecodeCapturedBody 的魔数判定（gzip/zlib/deflate/br），避免重复实现解压。
/// </summary>
internal sealed partial class PacketService
{
    public object CodecDecodeCaptured(JsonNode? args)
    {
        var a = new RpcArgs(args);
        long id = a.RequireLong("id");
        string part = (a.Str("part") ?? "response").ToLowerInvariant();
        string op = (a.Str("op") ?? "auto").ToLowerInvariant();
        int maxBytes = a.Int("maxBytes", 200000);

        if (part != "request" && part != "response")
        {
            throw RpcException.Invalid("part 必须是 request 或 response", "part");
        }

        if (maxBytes < 1 || maxBytes > 2000000)
        {
            throw RpcException.Invalid("maxBytes 必须在 1..2000000", "maxBytes");
        }

        var packet = Owner._packetStore.GetById(id)
            ?? throw RpcException.NotFound($"数据包 {id} 不存在（可能已被环形上限淘汰）", "id");

        string raw;
        bool truncated;
        string? decodeError = null;
        if (part == "response")
        {
            var decoded = DecodeCapturedBody(packet, maxBytes);
            raw = decoded.body ?? "";
            truncated = decoded.truncated;
            decodeError = decoded.decodeError;
        }
        else
        {
            raw = packet.RequestBodyText ?? "";
            truncated = raw.Length > maxBytes;
            if (truncated)
            {
                raw = raw[..maxBytes];
            }
        }

        string detected = op == "auto" ? Detect(raw) : op;
        if (detected is not ("text" or "base64" or "url" or "hex" or "jwt"))
        {
            throw RpcException.Invalid("op 必须是 auto/text/base64/url/hex/jwt", "op");
        }

        object result = detected == "text" ? raw : Decode(raw, detected);
        return new
        {
            ok = true,
            packetId = id,
            part,
            op = detected,
            rawLength = raw.Length,
            truncated,
            decodeError,
            result,
            hint = decodeError != null
                ? "解压失败，raw 为空；检查该包是否真是压缩字节"
                : (string?)null,
        };
    }

    private static string Detect(string text)
    {
        string t = text.Trim();
        if (Regex.IsMatch(t, @"^eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\."))
        {
            return "jwt";
        }

        if (t.Length >= 16 && t.Length % 2 == 0 && Regex.IsMatch(t, @"^[0-9a-fA-F]+$"))
        {
            return "hex";
        }

        if (t.Length >= 16 && Regex.IsMatch(t, @"^[A-Za-z0-9+/]+={0,2}$") && t.Length % 4 == 0)
        {
            return "base64";
        }

        if (t.Contains('%') && Regex.IsMatch(t, @"%[0-9a-fA-F]{2}"))
        {
            return "url";
        }

        return "text";
    }

    private static object Decode(string text, string op)
    {
        switch (op)
        {
            case "base64":
                return Encoding.UTF8.GetString(Convert.FromBase64String(Codec.PadBase64(text)));
            case "url":
                return Uri.UnescapeDataString(text);
            case "hex":
                return Encoding.UTF8.GetString(Codec.HexDecode(text));
            case "jwt":
                string[] segments = text.Split('.');
                if (segments.Length < 2)
                {
                    throw RpcException.Invalid("JWT 至少需要两段", "op");
                }

                return new
                {
                    header = Encoding.UTF8.GetString(Codec.Base64UrlDecode(segments[0])),
                    payload = Encoding.UTF8.GetString(Codec.Base64UrlDecode(segments[1])),
                    signature = segments.Length > 2 ? segments[2] : "",
                };
            default:
                throw RpcException.Invalid("未知解码 op: " + op, "op");
        }
    }
}
