using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SecBrowser.Core.Packets;

namespace SecBrowser.Core.Agent;

/// <summary>
/// scan.passive：对已捕获的流量做被动检查。只读 packet store，不发任何新请求，
/// 不改变任何既有证据字段；产出的是「信号/线索」，最终漏洞判定仍由调用方完成。
/// </summary>
internal sealed class PassiveScanService
{
    private readonly AgentContext Owner;
    internal PassiveScanService(AgentActions owner) => Owner = new AgentContext(owner);

    internal sealed record Finding(
        long PacketId, string Severity, string Category, string Name,
        string Evidence, string Hint, string Url, string Method);

    public object Scan(JsonNode? args)
    {
        var a = new RpcArgs(args);
        long afterId = a.NullableLong("afterId") ?? 0;
        int limit = a.NullableInt("limit") ?? 500;
        if (limit < 1 || limit > 5000)
        {
            throw RpcException.Invalid("limit 必须在 1..5000", "limit");
        }

        string minSeverity = (a.Str("minSeverity") ?? "info").ToLowerInvariant();
        if (Rank(minSeverity) < 0)
        {
            throw RpcException.Invalid("minSeverity 必须是 info/low/medium/high", "minSeverity");
        }

        string? sessionId = a.Str("sessionId");
        var packets = Owner._packetStore.Snapshot()
            .Where(p => p.Id > afterId
                && (sessionId == null || string.Equals(p.Session, sessionId, StringComparison.Ordinal)))
            .OrderBy(p => p.Id)
            .Take(limit)
            .ToList();

        var all = new List<Finding>();
        foreach (var packet in packets)
        {
            InspectHeaders(packet, all);
            InspectCookies(packet, all);
            InspectBody(packet, all);
        }

        int threshold = Rank(minSeverity);
        var findings = all.Where(f => Rank(f.Severity) >= threshold).ToList();
        return new
        {
            ok = true,
            scanned = packets.Count,
            findingCount = findings.Count,
            truncated = packets.Count == limit,
            minSeverity,
            findings = findings.Select(f => new
            {
                id = "PS-" + f.PacketId + "-" + f.Category,
                packetId = f.PacketId,
                severity = f.Severity,
                category = f.Category,
                name = f.Name,
                evidence = f.Evidence,
                hint = f.Hint,
                url = f.Url,
                method = f.Method,
            }).ToArray(),
            hint = packets.Count == 0
                ? "没有可扫描的数据包；先导航目标或发一次 repeater.send"
                : (string?)null,
        };
    }

    internal static void InspectHeaders(PacketModel p, List<Finding> all)
    {
        var h = p.ResponseHeaders;
        string ct = h?["Content-Type"] ?? p.MimeType ?? "";
        bool html = ct.IndexOf("html", StringComparison.OrdinalIgnoreCase) >= 0;
        if (html && p.StatusCode >= 200 && p.StatusCode < 400)
        {
            AddIfMissing(h, "Content-Security-Policy", "missing-csp", "缺少 Content-Security-Policy",
                " CSP 可显著收敛 XSS 与第三方注入面", p, all, "low");
            AddIfMissing(h, "X-Content-Type-Options", "missing-nosniff", "缺少 X-Content-Type-Options: nosniff",
                " 浏览器可能按内容嗅探把非脚本资源当脚本执行", p, all, "low");
            AddIfMissing(h, "X-Frame-Options", "missing-frame-options", "缺少 X-Frame-Options",
                " 页面可能被iframe嵌套用于点击劫持", p, all, "low");
            AddIfMissing(h, "Referrer-Policy", "missing-referrer-policy", "缺少 Referrer-Policy",
                " 完整 URL 可能经 Referer 泄露给第三方", p, all, "info");
        }

        if (string.Equals(p.Scheme, "https", StringComparison.OrdinalIgnoreCase)
            && p.StatusCode >= 200 && p.StatusCode < 400
            && string.IsNullOrEmpty(h?["Strict-Transport-Security"]))
        {
            Add(p, all, "info", "hsts", "HTTPS 响应缺少 Strict-Transport-Security", "缺少 HSTS，首次明文请求仍可能被降级", "");
        }

        string? acao = h?["Access-Control-Allow-Origin"];
        string? acac = h?["Access-Control-Allow-Credentials"];
        string origin = p.RequestHeaders?["Origin"] ?? "";
        if (!string.IsNullOrEmpty(acao))
        {
            bool cred = string.Equals(acac, "true", StringComparison.OrdinalIgnoreCase);
            if (acao == "*" && cred)
            {
                Add(p, all, "high", "cors", "CORS 允许任意源携带凭据", "任意站点可带用户凭据跨域读取响应", "Access-Control-Allow-Origin: * + Allow-Credentials: true");
            }
            else if (acao == "*")
            {
                Add(p, all, "info", "cors", "CORS 允许任意源", "确认该资源是否含敏感数据", "Access-Control-Allow-Origin: *");
            }
            else if (cred && origin.Length > 0 && acao == origin)
            {
                Add(p, all, "medium", "cors", "CORS 回显请求 Origin 且允许凭据", "任意可控 Origin 被信任时可跨域读取凭据数据", "ACAO=" + Clip(acao, 80));
            }
            else if (origin.Length > 0 && acao == origin)
            {
                Add(p, all, "low", "cors", "CORS 回显请求 Origin", "未携带凭据时风险较低，但配置可能随环境变化", "ACAO=" + Clip(acao, 80));
            }
        }

        string csp = h?["Content-Security-Policy"] ?? "";
        if (csp.Length > 0)
        {
            if (csp.IndexOf("unsafe-inline", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                Add(p, all, "medium", "csp-weak", "CSP 含 unsafe-inline", "内联脚本放行会削弱 CSP 的 XSS 防护", Clip(csp, 120));
            }

            if (csp.IndexOf("frame-ancestors", StringComparison.OrdinalIgnoreCase) < 0)
            {
                Add(p, all, "info", "csp-weak", "CSP 未设置 frame-ancestors", "缺少点击劫持的 CSP 侧防护", Clip(csp, 120));
            }
        }

        if (p.StatusCode == 200 && string.IsNullOrEmpty(h?["Cache-Control"])
            && !string.IsNullOrEmpty(h?["Set-Cookie"]))
        {
            Add(p, all, "low", "cache", "带 Cookie 的响应缺少 Cache-Control", "共享缓存可能保存会话内容", p.Url);
        }

        if (p.Method is "TRACE" or "OPTIONS" && p.StatusCode is >= 200 and < 400)
        {
            Add(p, all, "info", "method", "危险 HTTP 方法可用", p.Method + " 返回成功，确认是否应禁用", p.Method);
        }

        foreach (string header in DisclosureHeaders)
        {
            string? value = h?[header];
            if (!string.IsNullOrEmpty(value))
            {
                Add(p, all, "info", "disclosure", header + " 暴露技术栈", "版本信息便于攻击者匹配已知漏洞", header + ": " + Clip(value, 80));
            }
        }

        if (Regex.IsMatch(p.Url, @"(?i)(?:^|[?&])(?:token|jwt|access_token|id_token)=eyJ[A-Za-z0-9_-]{10,}\."))
        {
            Add(p, all, "medium", "jwt-url", "URL 参数中出现 JWT", "令牌会进入浏览器历史、日志与 Referer", Clip(p.Url, 120));
        }
    }

    private static readonly string[] DisclosureHeaders =
        { "Server", "X-Powered-By", "X-AspNet-Version", "X-Runtime" };

    private static void InspectCookies(PacketModel p, List<Finding> all)
    {
        var cookies = p.ResponseHeaders?.GetValues("Set-Cookie");
        if (cookies == null)
        {
            return;
        }

        foreach (string? raw in cookies)
        {
            if (string.IsNullOrEmpty(raw))
            {
                continue;
            }

            string name = raw.Split(';')[0].Trim();
            bool httpOnly = raw.IndexOf("HttpOnly", StringComparison.OrdinalIgnoreCase) >= 0;
            bool secure = raw.IndexOf("Secure", StringComparison.OrdinalIgnoreCase) >= 0;
            bool sameSite = raw.IndexOf("SameSite", StringComparison.OrdinalIgnoreCase) >= 0;
            if (!httpOnly)
            {
                Add(p, all, "medium", "cookie", "Cookie 缺少 HttpOnly", "脚本可读取该 Cookie，XSS 时会话易被窃取", name);
            }

            if (!secure && string.Equals(p.Scheme, "https", StringComparison.OrdinalIgnoreCase))
            {
                Add(p, all, "medium", "cookie", "Cookie 缺少 Secure", "明文通道下该 Cookie 可能被嗅探", name);
            }

            if (!sameSite)
            {
                Add(p, all, "low", "cookie", "Cookie 缺少 SameSite", "缺少 CSRF 的浏览器侧缓解", name);
            }
        }
    }

    internal static void InspectBody(PacketModel p, List<Finding> all)
    {
        string body = p.ResponseBodyText ?? "";
        if (body.Length == 0)
        {
            return;
        }

        if (Regex.IsMatch(body, @"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"))
        {
            Add(p, all, "high", "secret", "响应体含私钥", "私钥泄露等于身份泄露，立即轮换", Clip(body, 120));
        }
        else if (Regex.IsMatch(body, @"\bAKIA[0-9A-Z]{16}\b"))
        {
            Add(p, all, "high", "secret", "响应体疑似含 AWS Access Key", "确认是否为真实密钥，若是立即轮换", Clip(body, 120));
        }
        else if (Regex.IsMatch(body, @"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\b"))
        {
            Add(p, all, "info", "secret", "响应体含 JWT", "确认前端是否需要拿到完整令牌", Clip(body, 120));
        }

        string ct = p.ResponseHeaders?["Content-Type"] ?? p.MimeType ?? "";
        if (ct.IndexOf("html", StringComparison.OrdinalIgnoreCase) < 0 || body.Length > 200000)
        {
            return;
        }

        foreach (string pair in (p.Query ?? "").Split('&'))
        {
            int eq = pair.IndexOf('=');
            if (eq <= 0 || eq == pair.Length - 1)
            {
                continue;
            }

            string value;
            try
            {
                value = Uri.UnescapeDataString(pair[(eq + 1)..]);
            }
            catch (UriFormatException)
            {
                continue;
            }

            if (value.Length < 5 || value.All(char.IsDigit))
            {
                continue;
            }

            if (body.IndexOf(value, StringComparison.OrdinalIgnoreCase) >= 0)
            {
                Add(p, all, "medium", "reflection", "查询参数值出现在 HTML 响应中", "疑似反射点，需手工确认是否可注入脚本", Clip(value, 80));
                return;
            }
        }
    }

    private static void AddIfMissing(
        System.Collections.Specialized.NameValueCollection? headers, string header,
        string category, string name, string hint, PacketModel p, List<Finding> all, string severity)
    {
        if (string.IsNullOrEmpty(headers?[header]))
        {
            Add(p, all, severity, category, name, hint, header);
        }
    }

    private static void Add(PacketModel p, List<Finding> all, string severity,
        string category, string name, string hint, string evidence)
        => all.Add(new Finding(p.Id, severity, category, name, Clip(evidence), hint, p.Url, p.Method));

    private static string Clip(string? s, int max = 160)
    {
        if (string.IsNullOrEmpty(s))
        {
            return "";
        }

        return s.Length <= max ? s : s[..max] + "…";
    }

    private static int Rank(string severity) => severity switch
    {
        "info" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        _ => -1,
    };
}
