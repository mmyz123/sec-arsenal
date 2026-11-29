using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.IO;
using System.IO.Compression;
using System.Linq;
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

internal sealed partial class RepeaterService
{
    /// <summary>P6：失败态诊断结论（成功态不出现 diagnostics）。verdict 判定顺序：
    /// PARAM_FORMAT → AUTH_HEADER_OK → MISSING_COOKIE → EDGE_COOKIE_MISSING → UNKNOWN。
    /// P10：增 edgeCookieCount（注入中来自父域/边缘域的条数）/jarCookieCount（jar 全量）/jarDomains（匹配域列表）。</summary>
    private static object? BuildRepeaterDiagnostics(
        int status, bool success, string? headersWarn,
        bool useBrowserSession, int cookieCount, int? cookieTabId, bool domainMatched, bool uaFromSession,
        System.Collections.Specialized.NameValueCollection? sentHeaders,
        List<(string name, string domain)>? injected = null, List<string>? jarDomains = null,
        int jarTotal = 0, string? host = null)
    {
        bool failed = !success || status >= 400 || headersWarn == "headers_unparsed";
        if (!failed)
        {
            return null;
        }

        bool authPresent = HasAuthHeader(sentHeaders);
        string verdict;
        if (headersWarn == "headers_unparsed")
        {
            verdict = "PARAM_FORMAT";
        }
        else if (authPresent)
        {
            verdict = "AUTH_HEADER_OK";
        }
        else if (useBrowserSession && (!domainMatched || cookieCount == 0))
        {
            verdict = "MISSING_COOKIE";
        }
        else if (status == 401 && cookieCount > 0)
        {
            verdict = "EDGE_COOKIE_MISSING";
        }
        else
        {
            verdict = "UNKNOWN";
        }

        int edgeCookieCount = 0;
        if (injected != null && host != null)
        {
            foreach (var (_, dom) in injected)
            {
                if (!string.IsNullOrEmpty(dom) && CookieDomainMatchesHost(dom, host!)
                    && !host!.Equals(dom.TrimStart('.'), StringComparison.OrdinalIgnoreCase))
                {
                    edgeCookieCount++;
                }
            }
        }

        return new
        {
            cookieInjected = cookieCount,
            cookieSourceTabId = cookieTabId,
            domainMatched,
            uaFromSession,
            authHeaderPresent = authPresent,
            verdict,
            edgeCookieCount,
            jarCookieCount = jarTotal,
            jarDomains = jarDomains ?? new List<string>(),
        };
    }

    /// <summary>P10：发送前解析快照——最终会发出的每个头/cookie 及来源归因。
    /// cookie source：explicit=调用方显式传 / session=useBrowserSession 浏览器会话注入 / jar=replay 内置 jar 自动带；
    /// fromEdge=cookie 域为请求 host 的父域（如 .example.com.cn 对 www.example.com.cn）。</summary>
    private JsonObject BuildResolveSnapshot(
        ReplayRequest request, bool useBrowserSession, HashSet<string> explicitCookieNames,
        List<(string name, string domain)> injected, List<string> jarDomains, int jarTotal,
        string? host, bool refererExplicit, bool originExplicit, bool uaFromSession)
    {
        var injectedNames = new HashSet<string>(injected.Select(x => x.name), StringComparer.OrdinalIgnoreCase);
        var domainByName = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (n, d) in injected)
        {
            domainByName[n] = d;
        }

        var resolvedCookies = new JsonArray();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? cookieHeader = request.Headers?["Cookie"];
        if (!string.IsNullOrEmpty(cookieHeader))
        {
            foreach (var part in cookieHeader.Split(';'))
            {
                var piece = part.Trim();
                int eq = piece.IndexOf('=');
                string n = eq > 0 ? piece[..eq].Trim() : "";
                if (n.Length == 0 || !seen.Add(n))
                {
                    continue;
                }

                string source = injectedNames.Contains(n) ? "session" : "explicit";
                bool fromEdge = false;
                if (source == "session" && host != null && domainByName.TryGetValue(n, out var d)
                    && !string.IsNullOrEmpty(d) && CookieDomainMatchesHost(d, host!)
                    && !host!.Equals(d.TrimStart('.'), StringComparison.OrdinalIgnoreCase))
                {
                    fromEdge = true;
                }

                resolvedCookies.Add(new JsonObject { ["name"] = n, ["source"] = source, ["fromEdge"] = fromEdge });
            }
        }
        else if (host != null)
        {
            foreach (var (n, _) in Owner._replay.PeekJar(host))
            {
                if (seen.Add(n))
                {
                    resolvedCookies.Add(new JsonObject { ["name"] = n, ["source"] = "jar", ["fromEdge"] = false });
                }
            }
        }

        var resolvedHeaders = new JsonArray();
        if (request.Headers != null)
        {
            foreach (string? k in request.Headers.AllKeys)
            {
                if (k == null)
                {
                    continue;
                }

                string source = "explicit";
                if (k.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
                {
                    source = injectedNames.Count > 0 ? "session"
                        : explicitCookieNames.Count > 0 ? "explicit" : "jar";
                }
                else if (k.Equals("User-Agent", StringComparison.OrdinalIgnoreCase) && useBrowserSession && uaFromSession)
                {
                    source = "session";
                }
                else if (k.Equals("Referer", StringComparison.OrdinalIgnoreCase) && useBrowserSession && !refererExplicit)
                {
                    source = "session";
                }
                else if (k.Equals("Origin", StringComparison.OrdinalIgnoreCase) && useBrowserSession && !originExplicit)
                {
                    source = "session";
                }

                resolvedHeaders.Add(new JsonObject { ["name"] = k, ["source"] = source });
            }
        }

        // 无显式 Cookie 头但 replay 内置 jar 将自动携带时，补一条 jar 来源的虚拟 Cookie 头
        if (string.IsNullOrEmpty(cookieHeader) && host != null && Owner._replay.PeekJar(host).Count > 0)
        {
            resolvedHeaders.Add(new JsonObject { ["name"] = "Cookie", ["source"] = "jar" });
        }

        return new JsonObject
        {
            ["resolvedHeaders"] = resolvedHeaders,
            ["resolvedCookies"] = resolvedCookies,
        };
    }

    /// <summary>P6：匿名类型 response 无法条件省键——成功态（diagnostics==null）原样返回，
    /// 失败态序列化后附加 diagnostics 再返回 JsonObject。
    /// P10：extra（resolveSnapshot 的 resolvedHeaders/resolvedCookies）非空时一并平铺附加。</summary>
}
