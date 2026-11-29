using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using CefSharp;
using CefSharp.WinForms;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Graphql;
using SecBrowser.Core.Handoff;
using SecBrowser.Core.Interop;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Logging;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Seed;
using SecBrowser.Core.Sources;
using SecBrowser.Core.Whitebox;
using SecBrowser.Core.WsProxy;

namespace SecBrowser.Core.Agent;

internal sealed class MiscService
{
    /// <summary>C 阶层：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal MiscService(AgentActions owner) => Owner = new AgentContext(owner);

    public object WebhookStart(JsonNode? args)
    {
        int port = (new RpcArgs(args).NullableInt("port") ?? (8891));
        return WebhookCapture.Instance.Start(port);
    }

    public object WebhookStop() => WebhookCapture.Instance.Stop();

    public object WebhookList() => WebhookCapture.Instance.List();

    public object WebhookClear() => WebhookCapture.Instance.Clear();

    // ===== Codec: Base64 / URL / Hex / JWT 编解码 =====

    public object CodecEncode(JsonNode? args)
    {
        string op = (new RpcArgs(args).Str("op") ?? ("base64"));
        string text = (new RpcArgs(args).Str("text") ?? (""));
        switch (op.ToLowerInvariant())
        {
            case "base64":
                return new { ok = true, op, result = Convert.ToBase64String(Encoding.UTF8.GetBytes(text)) };
            case "url":
                return new { ok = true, op, result = Uri.EscapeDataString(text) };
            case "hex":
                return new { ok = true, op, result = Codec.HexEncode(Encoding.UTF8.GetBytes(text)) };
            case "jwt":
                return EncodeJwt(args);
            default:
                throw new ArgumentException($"未知 codec op: {op}（base64/url/hex/jwt）");
        }
    }

    public object CodecDecode(JsonNode? args)
    {
        string op = (new RpcArgs(args).Str("op") ?? ("base64"));
        string text = (new RpcArgs(args).Str("text") ?? (""));
        // U5: 解码失败是调用方输入问题（非法 hex 字符 / base64 补位错 / JWT 缺段），
        // 统一转 RpcException.Invalid 走错误码家族，不再靠 ArgumentException 中文关键词兜底分类。
        try
        {
            switch (op.ToLowerInvariant())
            {
                case "base64":
                    return new { ok = true, op, result = Encoding.UTF8.GetString(Convert.FromBase64String(Codec.PadBase64(text))) };
                case "url":
                    return new { ok = true, op, result = Uri.UnescapeDataString(text) };
                case "hex":
                    return new { ok = true, op, result = Encoding.UTF8.GetString(Codec.HexDecode(text)) };
                case "jwt":
                    return DecodeJwt(text);
                default:
                    throw new ArgumentException($"未知 codec op: {op}（base64/url/hex/jwt）");
            }
        }
        catch (RpcException)
        {
            throw; // Invalid(未知 op) 原样出去
        }
        catch (FormatException ex)
        {
            throw RpcException.Invalid($"解码失败（op={op}）: {ex.Message}", "text");
        }
        catch (ArgumentException ex)
        {
            // Codec.HexDecode 的 "非法 hex 字符" / "hex 长度必须为偶数" / JWT 缺段
            throw RpcException.Invalid($"解码失败（op={op}）: {ex.Message}", "text");
        }
        catch (JsonException ex)
        {
            throw RpcException.Invalid($"解码失败（op={op}）: JWT header/payload 不是合法 JSON: {ex.Message}", "text");
        }
    }

    /// <summary>按顺序执行多步编解码，类似 Burp Decoder 的链式操作。</summary>
    public object CodecProcess(JsonNode? args)
    {
        var a = new RpcArgs(args);
        string text = a.RequireString("text");
        var steps = a.Arr("steps");
        if (steps == null || steps.Count == 0)
        {
            throw RpcException.Invalid("steps 必须是非空数组", "steps");
        }

        string current = text;
        var applied = new List<string>();
        foreach (var step in steps)
        {
            string op = (step?["op"]?.GetValue<string>() ?? "").ToLowerInvariant();
            if (op.Length == 0)
            {
                throw RpcException.Invalid("每个 step 必须有 op", "steps");
            }

            current = ApplyCodecStep(op, current);
            applied.Add(op);
        }

        return new { ok = true, steps = applied.ToArray(), result = current, length = current.Length };
    }

    private static string ApplyCodecStep(string op, string input) => op switch
    {
        "base64-encode" => Convert.ToBase64String(Encoding.UTF8.GetBytes(input)),
        "base64-decode" => Encoding.UTF8.GetString(Convert.FromBase64String(Codec.PadBase64(input))),
        "base64url-encode" => Codec.Base64UrlEncode(Encoding.UTF8.GetBytes(input)),
        "base64url-decode" => Encoding.UTF8.GetString(Codec.Base64UrlDecode(input)),
        "url-encode" => Uri.EscapeDataString(input),
        "url-decode" => Uri.UnescapeDataString(input),
        "hex-encode" => Codec.HexEncode(Encoding.UTF8.GetBytes(input)),
        "hex-decode" => Encoding.UTF8.GetString(Codec.HexDecode(input)),
        "html-encode" => WebUtility.HtmlEncode(input),
        "html-decode" => WebUtility.HtmlDecode(input),
        "rot13" => new string(input.Select(c => char.IsLower(c)
            ? (char)('a' + (c - 'a' + 13) % 26)
            : char.IsUpper(c) ? (char)('A' + (c - 'A' + 13) % 26) : c).ToArray()),
        _ => throw RpcException.Invalid("未知编解码 op: " + op, "steps"),
    };

    private object EncodeJwt(JsonNode? args)
    {
        string headerJson = (new RpcArgs(args).Str("header") ?? ("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"));
        string? payloadJson = new RpcArgs(args).Str("payload");
        if (string.IsNullOrEmpty(payloadJson))
        {
            throw new ArgumentException("jwt encode 需要 payload（JSON 字符串）");
        }

        string alg = (new RpcArgs(args).Str("alg") ?? ("HS256"));
        string? secret = new RpcArgs(args).Str("secret");

        var headerObj = JsonNode.Parse(headerJson)?.AsObject() ?? new JsonObject();
        headerObj["alg"] = alg;
        headerObj["typ"] = "JWT";

        string seg1 = Codec.Base64UrlEncode(Encoding.UTF8.GetBytes(headerObj.ToJsonString()));
        string seg2 = Codec.Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson!));
        string signingInput = seg1 + "." + seg2;

        string sig;
        if (!string.IsNullOrEmpty(secret))
        {
            using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
            sig = Codec.Base64UrlEncode(hmac.ComputeHash(Encoding.UTF8.GetBytes(signingInput)));
        }
        else
        {
            sig = "";
        }

        return new { ok = true, op = "jwt", alg, token = signingInput + "." + sig };
    }

    /// <summary>校验 JWT 的 HMAC 签名；alg=none 一律视为不安全。不做 claim 业务语义判断。</summary>
    public object JwtVerify(JsonNode? args)
    {
        var a = new RpcArgs(args);
        string token = a.RequireString("token");
        string? secret = a.Str("secret");
        string[] parts = token.Split('.');
        if (parts.Length < 2)
        {
            throw RpcException.Invalid("JWT 至少需要两段", "token");
        }

        JsonObject header;
        JsonObject payload;
        try
        {
            header = JsonNode.Parse(Encoding.UTF8.GetString(Codec.Base64UrlDecode(parts[0])))!.AsObject();
            payload = JsonNode.Parse(Encoding.UTF8.GetString(Codec.Base64UrlDecode(parts[1])))!.AsObject();
        }
        catch (Exception ex)
        {
            throw RpcException.Invalid($"JWT header/payload 不是合法 JSON: {ex.Message}", "token");
        }

        string alg = header["alg"]?.GetValue<string>() ?? "none";
        bool none = string.Equals(alg, "none", StringComparison.OrdinalIgnoreCase);
        bool signaturePresent = parts.Length > 2 && parts[2].Length > 0;
        bool valid = false;
        string? error = null;
        if (none)
        {
            error = "alg=none 不允许：签名被完全绕过";
        }
        else if (!signaturePresent || secret == null)
        {
            error = signaturePresent ? "缺少 secret，无法校验签名" : "JWT 没有签名段";
        }
        else
        {
            try
            {
                string expected = Codec.Base64UrlEncode(
                    HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret),
                        Encoding.UTF8.GetBytes(parts[0] + "." + parts[1])));
                valid = string.Equals(expected, parts[2], StringComparison.Ordinal);
                if (!valid)
                {
                    error = "HMAC 签名不匹配";
                }
            }
            catch (Exception ex)
            {
                error = "签名计算失败: " + ex.Message;
            }
        }

        return new
        {
            ok = true,
            valid,
            alg,
            header,
            payload,
            signaturePresent,
            error,
            hint = valid ? null : "签名结论仅覆盖 JWT 结构，不代表 claim 可信",
        };
    }

    private object DecodeJwt(string token)
    {
        var parts = token.Split('.');
        if (parts.Length < 2)
        {
            throw new ArgumentException("JWT 格式错误（缺 . 分隔");
        }

        var header = JsonNode.Parse(Encoding.UTF8.GetString(Codec.Base64UrlDecode(parts[0])));
        var payload = JsonNode.Parse(Encoding.UTF8.GetString(Codec.Base64UrlDecode(parts[1])));
        string signature = parts.Length > 2 ? parts[2] : "";
        return new { ok = true, op = "jwt", header, payload, signature, raw = token };
    }

    // ===== Site sources (Agent can read + search) =====

    public async Task<object> GraphqlIntrospect(JsonNode? args, CancellationToken ct)
    {
        string url = new RpcArgs(args).RequireString("url");
        var headers = args?["headers"] as JsonArray;
        return await Owner._graphql.IntrospectAsync(url, headers, ct);
    }

    public object GraphqlBuild(JsonNode? args)
    {
        string operation = (new RpcArgs(args).Str("operation") ?? ("query"));
        string type = new RpcArgs(args).RequireString("type");
        var fields = args?["fields"] as JsonArray;
        var argObj = args?["args"] as JsonObject;
        return Owner._graphql.Build(operation, type, fields, argObj);
    }

    // ===== F9 原生 handoff →CLI 工具 =====

    public async Task<object> HandoffTool(JsonNode? args, CancellationToken ct)
    {
        return await Owner._handoff.RunAsync(args ?? throw new ArgumentException("缺少参数"), ct);
    }

    // ===== F3 测试数据播种（可插拔 recipe）=====

    public object SeedSetEnabled(JsonNode? args)
    {
        bool enabled = (new RpcArgs(args).NullableBool("enabled") ?? (false));
        return Owner._seed.SetEnabled(enabled);
    }

    public async Task<object> SeedRun(JsonNode? args, CancellationToken ct)
    {
        return await Owner._seed.RunAsync(args ?? throw new ArgumentException("缺少参数"), ct);
    }

    // ===== F4 内建 WS MITM =====

}
