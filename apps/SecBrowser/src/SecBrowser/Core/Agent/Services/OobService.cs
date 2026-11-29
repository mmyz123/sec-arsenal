using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;

namespace SecBrowser.Core.Agent;

/// <summary>
/// oob.*：本地 OOB（带外）回调模拟器。复用 WebhookCapture 的 HttpListener，
/// 为每次探测生成唯一 token URL，并按 token 过滤命中。
///
/// 限制：只能接收能回连本机的 HTTP(S) 回调；DNS 回连与外部 Collaborator 仍需外部服务。
/// </summary>
internal sealed class OobService
{
    private readonly ConcurrentDictionary<string, long> _tokens = new();
    private readonly object _remoteGate = new();
    private string? _remoteBase;
    private string? _remoteKey;
    private readonly ConcurrentDictionary<string, byte> _remoteTokens = new();

    public object Endpoint(JsonNode? args)
    {
        var a = new RpcArgs(args);
        int port = a.Int("port", 8891);
        if (port < 1024 || port > 65535)
        {
            throw RpcException.Invalid("port 必须在 1024..65535", "port");
        }

        var started = JsonSerializer.SerializeToNode(WebhookCapture.Instance.Start(port))!.AsObject();
        if (started["ok"]?.GetValue<bool>() != true)
        {
            return new { ok = false, code = "LISTENER_FAILED", error = started["error"]?.ToString(), hint = started["hint"]?.ToString() };
        }

        string token = "oob-" + Guid.NewGuid().ToString("N")[..16];
        _tokens[token] = DateTimeOffset.Now.ToUnixTimeSeconds();
        string baseUrl = started["url"]?.GetValue<string>() ?? $"http://127.0.0.1:{port}/";
        string url = baseUrl.TrimEnd('/') + "/oob/" + token;
        return new { ok = true, token, url, port, hint = "把 url 塞进 SSRF/盲 XSS 等载荷；用 oob.check 按 token 查回连" };
    }

    public object Check(JsonNode? args)
    {
        string token = new RpcArgs(args).RequireString("token");
        if (!_tokens.ContainsKey(token))
        {
            throw RpcException.NotFound($"token {token} 不存在（请先用 oob.endpoint 生成）", "token");
        }

        var list = JsonNode.Parse(JsonSerializer.Serialize(WebhookCapture.Instance.List()))!.AsObject();
        var callbacks = list["callbacks"]!.AsArray();
        var hits = callbacks
            .Where(c => c?["path"]?.ToString()?.Contains(token, StringComparison.OrdinalIgnoreCase) == true)
            .ToArray();
        return new { ok = true, token, count = hits.Length, hits };
    }

    public object Payload(JsonNode? args)
    {
        var a = new RpcArgs(args);
        string token = a.RequireString("token");
        if (!_tokens.ContainsKey(token))
        {
            throw RpcException.NotFound($"token {token} 不存在", "token");
        }

        string kind = (a.Str("kind") ?? "http").ToLowerInvariant();
        int port = a.Int("port", 8891);
        string url = $"http://127.0.0.1:{port}/oob/" + token;
        string payload = kind switch
        {
            "img" => $"<img src=\"{url}\">",
            "script" => $"<script src=\"{url}\"></script>",
            "url" => url,
            _ => url,
        };
        return new { ok = true, token, kind, url, payload, hint = "仅授权测试使用；目标必须能回连本机" };
    }

    public object Clear(JsonNode? args)
    {
        string token = new RpcArgs(args).RequireString("token");
        _tokens.TryRemove(token, out _);
        var cleared = JsonSerializer.SerializeToNode(WebhookCapture.Instance.Clear())!.AsObject();
        return new { ok = true, token, cleared = cleared["ok"]?.GetValue<bool>() == true, hint = "WebhookCapture 是共享接收器，Clear 会清掉所有 token 的命中" };
    }

    public object RemoteSet(JsonNode? args)
    {
        string baseUrl = new RpcArgs(args).RequireString("baseUrl").TrimEnd('/');
        if (!baseUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            && !baseUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            throw RpcException.Invalid("baseUrl 必须以 http:// 或 https:// 开头", "baseUrl");
        }

        string? key = new RpcArgs(args).Str("apiKey");
        lock (_remoteGate)
        {
            _remoteBase = baseUrl;
            _remoteKey = key;
        }

        return new { ok = true, baseUrl, hasApiKey = !string.IsNullOrEmpty(key), hint = "外部服务需自行提供 /poll?token=... 接口；执行 poll 时才发请求" };
    }

    public object RemoteStatus(JsonNode? args)
    {
        lock (_remoteGate)
        {
            return new { ok = true, configured = _remoteBase != null, baseUrl = _remoteBase, hasApiKey = _remoteKey != null };
        }
    }

    public object RemoteEndpoint(JsonNode? args)
    {
        string? baseUrl;
        lock (_remoteGate)
        {
            baseUrl = _remoteBase;
        }

        if (baseUrl == null)
        {
            throw RpcException.State("未配置外部 Collaborator", "先 oob.remote.set {baseUrl}");
        }

        string token = "secb-" + Guid.NewGuid().ToString("N")[..16];
        _remoteTokens[token] = 1;
        string httpUrl = baseUrl + "/oob/" + token;
        string dnsName;
        try
        {
            dnsName = token + "." + new Uri(baseUrl).Host;
        }
        catch (UriFormatException)
        {
            dnsName = token + ".collaborator.invalid";
        }

        return new
        {
            ok = true,
            token,
            httpUrl,
            dnsName,
            payloads = new
            {
                url = httpUrl,
                img = "<img src=\"" + httpUrl + "\">",
                script = "<script src=\"" + httpUrl + "\"></script>",
                dnsResolver = "nslookup " + dnsName,
            },
            hint = "DNS 命中需外部服务配置泛域名；应用本身只负责生成与轮询",
        };
    }

    public object RemotePayload(JsonNode? args)
    {
        var a = new RpcArgs(args);
        string token = a.RequireString("token");
        if (!_remoteTokens.ContainsKey(token))
        {
            throw RpcException.NotFound($"远端 token {token} 不存在", "token");
        }

        string? baseUrl;
        lock (_remoteGate)
        {
            baseUrl = _remoteBase;
        }

        if (baseUrl == null)
        {
            throw RpcException.State("未配置外部 Collaborator", "先 oob.remote.set {baseUrl}");
        }

        string dnsName = token + "." + new Uri(baseUrl).Host;
        string httpUrl = baseUrl + "/oob/" + token;
        string protocol = (a.Str("protocol") ?? "http").ToLowerInvariant();
        string payload = protocol switch
        {
            "dns" => "nslookup " + dnsName + " && dig " + dnsName,
            "smtp" => "mailto:probe@" + dnsName,
            "header" => "X-SecBrowser-OOB: " + httpUrl,
            "xss" => "<img src=\"" + httpUrl + "\"><script src=\"" + httpUrl + "\"></script>",
            "ssrf" => httpUrl,
            _ => httpUrl,
        };
        return new { ok = true, token, protocol, payload, httpUrl, dnsName, hint = "仅生成 payload 文本，不代为发送；仅授权测试使用" };
    }

    public async Task<object> RemotePoll(JsonNode? args, System.Threading.CancellationToken ct)
    {
        string token = new RpcArgs(args).RequireString("token");
        string? baseUrl;
        string? key;
        lock (_remoteGate)
        {
            baseUrl = _remoteBase;
            key = _remoteKey;
        }

        if (baseUrl == null)
        {
            throw RpcException.State("未配置外部 Collaborator", "先 oob.remote.set {baseUrl}");
        }

        string url = baseUrl + "/poll?token=" + Uri.EscapeDataString(token)
            + (string.IsNullOrEmpty(key) ? "" : "&key=" + Uri.EscapeDataString(key!));
        try
        {
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
            string json = await client.GetStringAsync(url, ct).ConfigureAwait(false);
            var node = JsonNode.Parse(json);
            var hits = node is JsonArray arr
                ? arr.ToArray()
                : new[] { node?.DeepClone() ?? new JsonObject() };
            return new { ok = true, token, count = hits.Length, hits };
        }
        catch (Exception ex)
        {
            return new { ok = false, token, code = "POLL_FAILED", error = ex.Message, hint = "检查外部服务可达性与 /poll 接口格式" };
        }
    }
}
