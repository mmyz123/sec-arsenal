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

    /// <summary>The match branch: grep the response (or the request echo, per scope) and
    /// return only the matching lines to save tokens. When the match fails the whole body
    /// is dropped.</summary>
    private static void ApplyMatchBranch(
        Dictionary<string, object?> resp, JsonNode? args, ReplayResult result, ReplayRequest request, string? headersWarn)
    {
        string? match = new RpcArgs(args).Str("match");
        if (string.IsNullOrEmpty(match))
        {
            return;
        }

        // F6 响应 grep 前置过滤（命中只回命中行，省 token）
        int ctxScope = ParseScopeInt(args, "matchContext", MatchContextMap, 0);
        bool regex = ParseScopeInt(args, "matchScope", MatchScopeMap, 0) == 1;
        int ctxLines = Math.Clamp((new RpcArgs(args).NullableInt("contextLines") ?? (2)), 0, 50);
        var scopeText = ScopeText(result, request, ctxScope);
        var (matched, hits, gc) = GrepLines(scopeText, match, regex, ctxLines);
        resp["matched"] = matched;
        resp["hits"] = hits;
        resp["grepContext"] = gc;
        resp["truncated"] = !matched;
        resp["responseBody"] = null;   // grep 命中时只回命中行，不回整段响应体
        resp["warn"] = headersWarn;
    }

    /// <summary>The body branch: echo the (economy-truncated, PII-redacted) response body
    /// unless the match branch already ran. The hard-cap truncation is folded into
    /// truncated + warn so hashScope stays consistent.</summary>
    private void ApplyBodyBranch(
        Dictionary<string, object?> resp, JsonNode? args, ReplayResult result, string? headersWarn)
    {
        bool rbInclude = new RpcArgs(args).Bool("includeBody");
        bool rbEffective = Economy.WantsBody(rbInclude);
        DecodedBody d = rbEffective
            ? Economy.TruncateBody(result.ResponseBodyText, new RpcArgs(args).NullableInt("bodyMaxLen"))
            : new DecodedBody(null, false, result.ResponseBodyText?.Length ?? 0, null);
        string? rb = rbEffective ? Owner.RedactPii(d.body) : null;

        // P0-2：硬上限截断并入 truncated + warn（hashScope 已独立标注，此处让 truncated 语义完整）
        bool hardTrunc = result.Truncated;
        string? hardWarn = hardTrunc
            ? $"响应体在 maxResponseBytes={Core.Replay.ReplayEngine.MaxResponseBytes} 硬上限处停止读取，respSha256 基于已读部分（hashScope:truncated）"
            : null;

        var (effectiveMax, truncatedBy) = Economy.BodyPlan(new RpcArgs(args).NullableInt("bodyMaxLen"));
        Economy.ApplyBody(resp, new DecodedBody(rb, d.truncated, d.fullLen, d.decodeError),
            omitted: !rbEffective, effectiveMax, truncatedBy, hardTrunc, hardWarn ?? headersWarn);
        resp["bodyEncoding"] = result.BodyEncoding; // P1-2：显式化，调用方免按 content-type 猜
        resp["hashScope"] = result.HashScope;       // P0-2：硬上限截断时注明 respSha256 口径
        resp["matched"] = false;
        resp["hits"] = Array.Empty<string>();
    }
}
