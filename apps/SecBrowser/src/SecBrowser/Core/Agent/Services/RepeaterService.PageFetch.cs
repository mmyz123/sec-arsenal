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
    private static string BuildPageFetchExpression(JsonNode? args, string url, string method, string? body)
    {
        var opts = new JsonObject
        {
            ["method"] = method.ToUpperInvariant(),
            ["credentials"] = "include",
        };
        if (args?["headers"] is JsonObject hdrs)
        {
            opts["headers"] = hdrs.DeepClone();
        }

        if (body != null)
        {
            opts["body"] = body;
        }

        return
            "(async()=>{ try{ const r = await fetch(" + JsonSerializer.Serialize(url) + "," + opts.ToJsonString() + ");" +
            " const t = await r.text(); const h = {}; r.headers.forEach((v,k)=>{h[k]=v;});" +
            " return JSON.stringify({ status: r.status, url: r.url, headers: h, body: t });" +
            " } catch(e){ return JSON.stringify({ fetchError: String(e) }); } })()";
    }

    private static object BuildPageFetchResult(JsonElement root, string url, JsonNode? args, long timeMs)
    {
        if (root.TryGetProperty("fetchError", out var fe))
        {
            string ferr = fe.GetString() ?? "fetch failed";
            return new
            {
                ok = false,
                status = 0,
                httpOk = false,
                finalUrl = url,
                responseBody = (string?)null,
                truncated = false,
                timeMs,
                error = ferr,
                code = (string?)null,
                hint = "fetch 抛错：多为跨域 CORS/网络/证书问题（目标可能不接受本页 Origin）；改用 repeater.send 直连，或在同源页面内执行",
            };
        }

        int status = root.TryGetProperty("status", out var st) ? st.GetInt32() : 0;
        string finalUrl = root.TryGetProperty("url", out var fu) ? fu.GetString() ?? url : url;
        string respBody = root.TryGetProperty("body", out var bd) ? bd.GetString() ?? "" : "";
        var t = Economy.TruncateBody(respBody, new RpcArgs(args).NullableInt("bodyMaxLen"));
        var (effectiveMax, truncatedBy) = Economy.BodyPlan(new RpcArgs(args).NullableInt("bodyMaxLen"));
        bool httpOkLocal = status >= 200 && status < 400;
        string? hint = status is 403 or 429 or 503
            ? $"页内 fetch 也被拦截（HTTP {status}）：边缘 WAF 看指纹仍拒绝；对比 repeater.send 直连结果与浏览器内正常访问，定位拦截点后再选通道"
            : null;
        return new
        {
            ok = true,
            status,
            httpOk = httpOkLocal,
            finalUrl,
            responseBody = t.body,
            truncated = t.truncated,
            // S3（2026-10）：与 repeater.send / packetDetail / race 口径一致（增量字段；pageFetch 固定返回体，bodyOmitted=false）
            bodyOmitted = false,
            bodyMaxLenEffective = effectiveMax,
            bodyTruncatedBy = truncatedBy,
            bodyFullLen = t.fullLen,
            bodyDecodeError = t.decodeError,
            timeMs,
            error = (string?)null,
            code = (string?)null,
            hint,
        };
    }
}
