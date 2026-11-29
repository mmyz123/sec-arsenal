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
    internal static ReplayRequest BuildReplayRequest(JsonNode? args)
        => AgentContext.BuildReplayRequest(args, out _, out _);

    /// <summary>
    /// 从入参构造 ReplayRequest。headers 支持两种格式
    /// 对象式（推荐）{"K":"V"} / {"K":["a","b"]}（数组为同名多值，Add 追加）；
    /// 数组式（向后兼容）[{"name":..,"value":..}]）
    /// 传了 headers 但最终解析出 0 个头时回 headersWarn="headers_unparsed" 与原始类
    /// （object/array/invalid），禁止静默丢弃（登录态测试能力补齐·任务4）。
    /// </summary>

    /// <summary>Parse the request headers from either an array form
    /// <c>[{name,value}]</c> or an object form <c>{K:"V"} / {K:["a","b"]}</c>.
    /// A scalar (invalid) shape parses zero headers and is reported as "invalid".
    /// Returns the collection plus the detected kind.</summary>
    private static (System.Collections.Specialized.NameValueCollection Headers, string? Kind, int Parsed)
        ParseReplayHeaders(JsonNode? headersNode)
    {
        var headers = new System.Collections.Specialized.NameValueCollection();
        string? headersKind = null;
        int parsedHeaders = 0;
        if (headersNode is JsonArray arr)
        {
            headersKind = "array";
            foreach (var h in arr)
            {
                var name = h?["name"]?.GetValue<string>();
                var value = h?["value"]?.GetValue<string>();
                if (name != null)
                {
                    headers[name] = value ?? "";
                    parsedHeaders++;
                }
            }
        }
        else if (headersNode is JsonObject obj)
        {
            headersKind = "object";
            foreach (var kv in obj)
            {
                if (string.IsNullOrWhiteSpace(kv.Key))
                {
                    continue;
                }

                if (kv.Value is JsonArray multi)
                {
        // 同名多值：如 {"X-Forwarded-For": ["a", "b"]} 用 Add 追加而非覆盖
                    foreach (var mv in multi)
                    {
                        var text = HeaderValueText(mv);
                        if (text != null)
                        {
                            headers.Add(kv.Key, text);
                            parsedHeaders++;
                        }
                    }
                }
                else
                {
                    var text = HeaderValueText(kv.Value);
                    if (text != null)
                    {
                        headers[kv.Key] = text;
                        parsedHeaders++;
                    }
                }
            }
        }
        else if (headersNode != null)
        {
        // 标量（string/number/bool）等非法形态：解析 0 个头，交由下面统一告警
            headersKind = "invalid";
        }

        return (headers, headersKind, parsedHeaders);
    }

    /// <summary>Resolve the request body: structured multipart when <c>files</c> is a non-empty
    /// array (reading bytes from filePath or content; base64 or utf8), falling back to the
    /// raw <c>body</c> string otherwise (null when empty).</summary>
    private static (byte[]? Body, string? MultipartType) ResolveReplayBody(JsonNode? args)
    {
        byte[]? body;
        if (args?["files"] is JsonArray files && files.Count > 0)
        {
            // 结构化 multipart 拼装：从 filePath 读字节，或从 content 读取（字符串按 UTF8，base64 可带 encoding）
            var parts = new List<ReplayEngine.MultipartPart>();
            foreach (var f in files)
            {
                string name = f?["name"]?.GetValue<string>() ?? "file";
                string? filePath = f?["filePath"]?.GetValue<string>();
                string? content = f?["content"]?.GetValue<string>();
                byte[] data;
                if (!string.IsNullOrEmpty(filePath))
                {
                    data = System.IO.File.ReadAllBytes(filePath);
                }
                else if (content != null)
                {
                    string enc = f?["encoding"]?.GetValue<string>() ?? "utf8";
                    data = string.Equals(enc, "base64", StringComparison.OrdinalIgnoreCase)
                        ? Convert.FromBase64String(content)
                        : Encoding.UTF8.GetBytes(content);
                }
                else
                {
                    data = Array.Empty<byte>();
                }

                parts.Add(new ReplayEngine.MultipartPart
                {
                    Name = name,
                    FileName = f?["fileName"]?.GetValue<string>(),
                    ContentType = f?["contentType"]?.GetValue<string>(),
                    Data = data,
                });
            }

            var fields = new List<KeyValuePair<string, string>>();
            if (args?["fields"] is JsonArray flds)
            {
                foreach (var fl in flds)
                {
                    fields.Add(new KeyValuePair<string, string>(
                        fl?["name"]?.GetValue<string>() ?? "",
                        fl?["value"]?.GetValue<string>() ?? ""));
                }
            }

            var (mpBody, mpType) = ReplayEngine.BuildMultipart(parts, fields);
            body = mpBody;
        }
        else
        {
            string? rawBody = new RpcArgs(args).Str("body");
            body = string.IsNullOrEmpty(rawBody) ? null : Encoding.UTF8.GetBytes(rawBody);
        }

        return (body, (string?)null);
    }

    /// <summary>
    /// 从入参构造 ReplayRequest。headers 支持两种格式
    /// 对象式（推荐）{"K":"V"} / {"K":["a","b"]}（数组为同名多值，Add 追加）；
    /// 数组式（向后兼容）[{"name":..,"value":..}]）
    /// 传了 headers 但最终解析出 0 个头时回 headersWarn="headers_unparsed" 与原始类
    /// （object/array/invalid），禁止静默丢弃（登录态测试能力补齐·任务4）。
    /// </summary>

    internal static ReplayRequest BuildReplayRequest(JsonNode? args, out string? headersWarn, out string? headersKind)
    {
        headersWarn = null;
        headersKind = null;
        string url = new RpcArgs(args).RequireString("url");
        string method = (new RpcArgs(args).Str("method") ?? ("GET"));

        var headersNode = args?["headers"];
        var (headers, headersKindParsed, parsedHeaders) = ParseReplayHeaders(headersNode);
        headersKind = headersKindParsed;

        // 不静默失败：调用方传了 headers 却一个头都没解析出来 => warn + 回显原始类型
        if (headersNode != null && parsedHeaders == 0)
        {
            headersWarn = "headers_unparsed";
        }

        // Convenience: 顶层 cookie 字段（既有优先级：后写覆盖同名 Cookie，保持不变）
        if (new RpcArgs(args).Str("cookie") is string cookie && !string.IsNullOrEmpty(cookie))
        {
            headers["Cookie"] = cookie;
        }

        var (body, multipartType) = ResolveReplayBody(args);
        if (multipartType != null)
        {
            headers["Content-Type"] = multipartType;
        }

        return new ReplayRequest(url, method, headers, body);
    }

    /// <summary>P2：把 repeater 主动探针构造为入册包（origin:"repeater"），复用 S5 指纹字段。</summary>
    private PacketModel BuildRepeaterPacket(ReplayRequest request, ReplayResult result)
    {
        Uri? uri = Uri.TryCreate(request.Url ?? "", UriKind.Absolute, out var u) ? u : null;
        long id = Owner._packetStore.ReserveId();
        byte[] respBody = result.ResponseBody ?? Array.Empty<byte>();
        DateTimeOffset now = DateTimeOffset.Now;
        string contentType = result.ResponseHeaders?["Content-Type"] ?? "";
        return new PacketModel
        {
            Id = id,
            TabId = 0,
            StartedAt = now - TimeSpan.FromMilliseconds(Math.Max(0, result.TotalTimeMs)),
            CompletedAt = now,
            Url = request.Url ?? "",
            Method = string.IsNullOrEmpty(request.Method) ? "GET" : request.Method,
            Host = uri?.Host ?? TryHost(request.Url ?? ""),
            Path = uri?.AbsolutePath ?? "",
            Query = uri?.Query.TrimStart('?') ?? "",
            Scheme = uri?.Scheme ?? "http",
            MimeType = contentType,
            ResourceType = "xhr",
            Initiator = "repeater",
            StatusCode = result.StatusCode,
            StatusText = "",
            RequestHeaders = result.SentHeaders.Count > 0 ? result.SentHeaders : request.Headers ?? new NameValueCollection(),
            ResponseHeaders = result.ResponseHeaders ?? new NameValueCollection(),
            RequestBody = request.Body,
            ResponseBody = respBody,
            ReceivedContentLength = respBody.LongLength,
            BodySize = respBody.LongLength,
            IsRequestComplete = true,
            HasError = !result.Success,
            Origin = "repeater",
        };
    }

    /// <summary>
    /// repeater.send 的入参 → 目标请求：给了 name 就取已有重放项；否则支持 Burp 风格原始报文
    /// （给了 request 且没给 url 时先解析），再走统一的 BuildReplayRequest（含 headers 两种格式、
    /// 顶层 cookie、files/fields multipart）。顺带回传 headers 解析告警供响应 echo。
    /// </summary>
    private (ReplayRequest request, JsonNode? args, string? headersWarn, string? headersKind)
        ResolveSendRequest(JsonNode? args)
    {
        string name = (new RpcArgs(args).Str("name") ?? (""));
        if (!string.IsNullOrEmpty(name))
        {
            return (ItemToReplayRequest(Owner._repeater.Get(name) ?? throw RpcException.NotFound($"未找到重放项 {name}", "name")),
                args, null, null);
        }

        // 支持原始报文（Burp 风格）：给了 request 且没给 url 时先解析。
        if (string.IsNullOrEmpty(new RpcArgs(args).Str("url")) &&
            new RpcArgs(args).Str("request") is string rawSend)
        {
            args = RawRequestParser.ToArgs(rawSend, args);
        }

        var request = AgentContext.BuildReplayRequest(args, out var headersWarn, out var headersKind);
        return (request, args, headersWarn, headersKind);
    }

    public async Task<object> RepeaterSend(JsonNode? args, CancellationToken ct)
    {
        var resolved = ResolveSendRequest(args);
        args = resolved.args;
        var request = resolved.request;
        string? headersWarn = resolved.headersWarn;
        string? headersKind = resolved.headersKind;

        // 任务2：useBrowserSession —— 套用浏览器真实 Cookie/UA/Referer/Origin（默认 false 保持旧行为）。
        bool useBrowserSession = (new RpcArgs(args).NullableBool("useBrowserSession") ?? (false));
        var explicitCookieNames = ParseCookieNames(request.Headers?["Cookie"]);
        var sess = await ApplySendSessionAsync(request, args, useBrowserSession, ct);
        request = sess.Request;

        int delayMs = (new RpcArgs(args).NullableInt("delayMs") ?? (0));

        // B：corsProbe —— 自动带 Origin（覆盖同名头），一并返回 CORS 结论（四个头不参与任何截断）。
        bool corsProbe = (new RpcArgs(args).NullableBool("corsProbe") ?? (false));
        string corsOrigin = (new RpcArgs(args).Str("corsOrigin") ?? ("https://evil.example.com"));
        request = WithCorsOrigin(request, corsProbe, corsOrigin);

        // 任务2：requestEcho — 实际发出的 method/url/headers 摘要（头值按 economy.maxHeadersLen 截断），
        // 让调用方能断言"头到底发出去了没"，杜绝静默丢弃
        var requestEcho = BuildRequestEcho(request);

        // P10：resolveSnapshot — 发送前解析快照，列出最终会发出的每个头/cookie 及来源归因
        bool resolveSnapshot = (new RpcArgs(args).NullableBool("resolveSnapshot") ?? (false));
        object? resolveSnap = null;
        if (resolveSnapshot)
        {
            resolveSnap = BuildResolveSnapshot(request, useBrowserSession, explicitCookieNames,
                sess.InjectedCookies, sess.JarDomains, sess.JarTotal, TryHost(request.Url ?? ""),
                new RpcArgs(args).Str("referer") is string rf && !string.IsNullOrWhiteSpace(rf),
                new RpcArgs(args).Str("origin") is string og && !string.IsNullOrEmpty(og),
                sess.UaFromSession);
        }

        // F7/S9: probe window, apply delay, and retry on 429/503 behind one helper.
        var (result, probedWindow, s9Retries, s9WaitedMs) =
            await SendWithThrottleAsync(request, args, delayMs, ct);

        bool followRedirects = new RpcArgs(args).NullableBool("followRedirects") ?? false;
        int maxRedirects = new RpcArgs(args).NullableInt("maxRedirects") ?? 5;
        if (maxRedirects < 0 || maxRedirects > 20)
        {
            throw RpcException.Invalid("maxRedirects 必须在 0..20", "maxRedirects");
        }

        int redirects = 0;
        while (followRedirects && redirects < maxRedirects
            && result.StatusCode is >= 300 and < 400
            && result.ResponseHeaders?["Location"] is string location
            && !string.IsNullOrEmpty(location))
        {
            request = ApplyRedirect(request, location);
            redirects++;
            result = (await SendWithThrottleAsync(request, args, delayMs, ct)).Result;
        }

        // P2：主动探针入册 packetList（origin:"repeater"），带 reqId/reqSha256/fpLine——
        // 越权 A/B、凭证判别这类主动测试动作从此可进台账（入册失败只记日志，不影响发送结果）。
        long repReqId = 0;
        string repSha256 = "";
        string repFpLine = "";
        string repReqHash = "";
        try
        {
            var repPkt = BuildRepeaterPacket(request, result);
            Owner._packetStore.Add(repPkt);
            repReqId = repPkt.Id;
            repSha256 = repPkt.ReqSha256;
            repFpLine = PacketService.BuildFpLine(repPkt);
            repReqHash = repPkt.ReqHash;
        }
        catch (Exception ex)
        {
            LogService.Error("repeater.send packet register failed", ex);
        }

        bool httpOk = result.StatusCode >= 200 && result.StatusCode < 400;
        // S7：blockClass 分类（waf/app/ratelimit/unknown）+ 按类差异化的 hint，
        // 替代旧的"403 一律按边缘 WAF 引导绕过"模板（越权 403 属漏洞证据，不能被绕过话术消音）
        var (blockClass, blockHint) = ClassifyBlock(result.StatusCode, result.ResponseHeaders, result.ResponseBodyText);
        string? edgeHint = blockHint;

        // P6：失败/异常态附加 diagnostics（诊断结论 verdict 直给下一步），成功态不出现该键
        object? repeaterDiag = BuildRepeaterDiagnostics(
            result.StatusCode, result.Success, headersWarn,
            useBrowserSession, sess.CookieCount, sess.CookieTabId, sess.DomainMatched, sess.UaFromSession,
            request.Headers, sess.InjectedCookies, sess.JarDomains, sess.JarTotal, TryHost(request.Url ?? ""));

        // F6 响应体组装：公共字段一次构建，再按分支补专属键（grep 命中 / 响应体回显 / cors）。
        // 原先这里是四个几乎相同的匿名对象（cors × grep 两个维度展开），字段集合逐键等价；
        // 合并为字典后按需加键——JSON 对象无序，键顺序不构成契约，键名才是。
        var resp = BuildSendResponse(result, httpOk, blockClass, edgeHint,
            s9Retries, s9WaitedMs, delayMs, probedWindow,
            repReqId, repSha256, repReqHash, repFpLine, requestEcho, headersKind);
        resp["redirects"] = redirects;
        resp["finalUrl"] = request.Url;

        string? match = new RpcArgs(args).Str("match");
        if (!string.IsNullOrEmpty(match))
        {
            ApplyMatchBranch(resp, args, result, request, headersWarn);
        }
        else
        {
            ApplyBodyBranch(resp, args, result, headersWarn);
        }

        if (corsProbe)
        {
            resp["cors"] = BuildCorsProbe(result, corsOrigin);
        }

        return FinishResponse(resp, repeaterDiag, resolveSnap);
    }

    /// <summary>
    /// repeater.send 响应体的公共字段一次成型（原先是四段几乎相同的匿名对象）。
    /// 专属键由调用方按分支补：grep 分支补 matched/hits/grepContext/truncated/responseBody/warn，
    /// body 分支补 responseBody/truncated/bodyEncoding/hashScope/warn/matched/hits，cors 再补一个 cors 键。
    /// 字段名是对外契约（MethodCatalog 锁定），键顺序不是。
    /// </summary>
    private static Dictionary<string, object?> BuildSendResponse(
        ReplayResult result, bool httpOk, string? blockClass, string? edgeHint,
        int s9Retries, int s9WaitedMs, int delayMs, int? probedWindow,
        long repReqId, string repSha256, string repReqHash, string repFpLine,
        object requestEcho, string? headersKind)
    {
        return new Dictionary<string, object?>
        {
            ["ok"] = result.Success,
            ["status"] = result.StatusCode,
            ["httpOk"] = httpOk,
            ["blockClass"] = blockClass,
            ["throttled"] = s9Retries > 0,
            ["retries"] = s9Retries,
            ["waitedMs"] = s9WaitedMs,
            ["hint"] = edgeHint,
            ["error"] = result.Error,
            ["timeMs"] = result.TotalTimeMs,
            ["setCookies"] = result.SetCookies,
            ["appliedDelayMs"] = delayMs,
            ["probedWindowSec"] = probedWindow,
            ["reqId"] = repReqId,
            ["reqSha256"] = repSha256,
            ["reqHash"] = repReqHash,
            ["respSha256"] = repSha256,
            ["fpLine"] = repFpLine,
            ["requestEcho"] = requestEcho,
            ["headersType"] = headersKind,
        };
    }


    /// <summary>
    /// 任务2/任务5 共用的会话套用前置：useBrowserSession=false 时原样返回请求与空统计，
    /// =true 时套用浏览器真实 Cookie/UA（ApplyBrowserSessionAsync 内部已保证失败不打断）。
    /// 原先这段状态展开平铺在 RepeaterSend 里占 20 行，收进返回记录后主流程只剩一次调用。
    /// </summary>
    private async Task<SendSession> ApplySendSessionAsync(
        ReplayRequest request, JsonNode? args, bool useBrowserSession, CancellationToken ct)
    {
        if (!useBrowserSession)
        {
            // 与旧默认值逐项对齐：domainMatched 默认 true、其余为 0/false/空集合。
            return new SendSession(request, 0, null, true, false,
                new List<(string name, string domain)>(), new List<string>(), 0);
        }

        var sess = await ApplyBrowserSessionAsync(request, args, ct);
        return new SendSession(sess.request, sess.cookieCount, sess.cookieTabId,
            sess.domainMatched, sess.uaFromSession, sess.injectedCookies, sess.jarDomains, sess.jarTotal);
    }

    /// <summary>B：corsProbe=true 时把 Origin 覆盖进请求头（复制后改写，不改入参）。</summary>
    /// <summary>解析 Location 并构造重定向后的 GET；跨 host 丢弃 Cookie，避免凭据泄漏。</summary>
    internal static ReplayRequest ApplyRedirect(ReplayRequest request, string location)
    {
        string current = request.Url ?? "";
        Uri baseUri = Uri.TryCreate(current, UriKind.Absolute, out var b) ? b : new Uri("http://localhost/");
        Uri next = Uri.TryCreate(location, UriKind.Absolute, out var absolute)
            ? absolute
            : new Uri(baseUri, location);
        var headers = new NameValueCollection(request.Headers ?? new NameValueCollection());
        if (!string.Equals(baseUri.Host, next.Host, StringComparison.OrdinalIgnoreCase))
        {
            headers.Remove("Cookie");
        }

        headers.Remove("Content-Type");
        headers.Remove("Content-Length");
        return request with { Url = next.AbsoluteUri, Method = "GET", Headers = headers, Body = null };
    }

    private static ReplayRequest WithCorsOrigin(ReplayRequest request, bool corsProbe, string corsOrigin)
    {
        if (!corsProbe)
        {
            return request;
        }

        var ch = new System.Collections.Specialized.NameValueCollection();
        if (request.Headers != null)
        {
            ch.Add(request.Headers);
        }

        ch["Origin"] = corsOrigin;
        return request with { Headers = ch };
    }

    /// <summary>会话套用结果：请求 + P6/P10 diagnostics 与 P10 快照所需的会话统计。</summary>
    private sealed record SendSession(
        ReplayRequest Request,
        int CookieCount,
        int? CookieTabId,
        bool DomainMatched,
        bool UaFromSession,
        List<(string name, string domain)> InjectedCookies,
        List<string> JarDomains,
        int JarTotal);
    private async Task<(ReplayResult Result, int? ProbedWindow, int Retries, int WaitedMs)> SendWithThrottleAsync(
        ReplayRequest request, JsonNode? args, int delayMs, CancellationToken ct)
    {
        // F7: probe the rate-limit window first, then raise delayMs accordingly.
        int? probedWindow = null;
        if (new RpcArgs(args).NullableBool("autoThrottle") == true)
        {
            double margin = (new RpcArgs(args).NullableDouble("throttleMargin") ?? (1.2));
            var probe = await Owner.ExtractSvc.RatelimitProbe(BuildProbeArgs(request), ct);
            var pj = JsonSerializer.SerializeToNode(probe);
            int? w = pj?["windowGuessSec"]?.GetValue<int>();
            if (w != null && w > 0)
            {
                probedWindow = w;
                delayMs = Math.Max(delayMs, (int)(w.Value * 1000 * margin));
            }
        }

        if (delayMs > 0)
        {
            await Task.Delay(delayMs, ct);
        }

        var result = await Owner._replay.SendAsync(request, ct);

        // F7: one immediate retry on 429 with a valid Retry-After.
        if (new RpcArgs(args).NullableBool("autoThrottle") == true && result.StatusCode == 429)
        {
            var ra = result.ResponseHeaders?["Retry-After"];
            if (!string.IsNullOrEmpty(ra) && int.TryParse(ra, out int raSec) && raSec > 0)
            {
                await Task.Delay(raSec * 1000, ct);
                result = await Owner._replay.SendAsync(request, ct);
            }
        }

        // S9: agent-level global backoff (at most ThrottleMaxRetries).
        int s9Retries = 0;
        int s9WaitedMs = 0;
        if (Owner._throttleEnabled)
        {
            string s9Host = TryHost(request.Url ?? "");
            while (s9Retries < ThrottleMaxRetries)
            {
                bool hit = result.StatusCode is 429 or 503
                    || !string.IsNullOrEmpty(result.ResponseHeaders?["Retry-After"]);
                if (!hit)
                {
                    Owner.ThrottleReset(s9Host);
                    break;
                }

                Owner.ThrottleHit(s9Host);
                s9Retries++;
                int w = Owner.ThrottleDelayMs(s9Retries - 1, result.ResponseHeaders?["Retry-After"]);
                s9WaitedMs += w;
                if (w > 0)
                {
                    await Task.Delay(w, ct);
                }

                result = await Owner._replay.SendAsync(request, ct);
            }
        }

        return (result, probedWindow, s9Retries, s9WaitedMs);
    }


    public async Task<object> RepeaterSendInPage(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        string url = new RpcArgs(args).RequireString("url");
        if (!url.Contains("://") && !url.StartsWith("/"))
        {
            url = "https://" + url;
        }

        string method = (new RpcArgs(args).Str("method") ?? ("GET"));
        string? body = new RpcArgs(args).Str("body");
        var tab = Owner.GetTab(args);
        if (tab == null)
        {
            throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        }

        string expr = BuildPageFetchExpression(args, url, method, body);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var outcome = await Owner.CdpEvaluateAsync(tab, expr, awaitPromise: true, ct).ConfigureAwait(false);
        long timeMs = sw.ElapsedMilliseconds;
        if (!outcome.Ok)
        {
            return new
            {
                ok = false,
                status = 0,
                httpOk = false,
                finalUrl = url,
                responseBody = (string?)null,
                truncated = false,
                timeMs,
                error = outcome.Error ?? "eval failed",
                code = outcome.Code,
                hint = "页内 fetch 未能执行（CDP 通道/页面上下文异常）",
            };
        }

        JsonDocument? doc = null;
        try
        {
            doc = JsonDocument.Parse(outcome.Value ?? "{}");
            return BuildPageFetchResult(doc.RootElement, url, args, timeMs);
        }
        catch (Exception ex)
        {
            return new
            {
                ok = false,
                status = 0,
                httpOk = false,
                finalUrl = url,
                responseBody = (string?)null,
                truncated = false,
                timeMs,
                error = "响应解析失败: " + ex.Message,
                code = (string?)null,
                hint = (string?)null,
            };
        }
        finally
        {
            doc?.Dispose();
        }
    }

    /// <summary>
        // 任务2/任务5 共用：把浏览器真实会话（Cookie/UA/Referer/Origin）套到重放请求上
    /// 显式 Cookie 头里已有的名字不覆盖（浏览器只补缺，显式优先）；请求没带 User-Agent 才补浏览器 UA。
    /// referer/origin 参数显式覆盖。任何失败只记警告不打断（异常不打断约束）。
    /// P6：附带会话注入统计（cookie 条数/域是否匹配/UA 是否取自会话）供 diagnostics 派生；
    /// cookie 源标签 id——cookie store 不携带来源标签，恒 null（保留字段）。
    /// P10：增 injectedCookies（注入明细含域）/jarDomains（匹配到的 cookie 域）/jarTotal（jar 全量条数）。
    /// </summary>
    internal async Task<(ReplayRequest request, int cookieCount, int? cookieTabId, bool domainMatched, bool uaFromSession,
        List<(string name, string domain)> injectedCookies, List<string> jarDomains, int jarTotal)>
        ApplyBrowserSessionAsync(ReplayRequest request, JsonNode? args, CancellationToken ct)
    {
        var headers = new NameValueCollection();
        if (request.Headers != null)
        {
            headers.Add(request.Headers);
        }

        string? host = Uri.TryCreate(request.Url, UriKind.Absolute, out var uri) ? uri.Host : null;

        // 1) 浏览器真实 Cookie：取全量后按 cookie 域语义匹配（父域 cookie 也要带上）；
        //    同名 path 取 path 最长者（最具体）；显式 Cookie 头里已有的名字不覆盖
        int browserCookieCount = 0;
        bool domainMatched = false;
        var injectedCookies = new List<(string name, string domain)>();
        var jarDomains = new List<string>();
        int jarTotal = 0;
        if (host != null)
        {
            try
            {
                var cookies = await Owner.GetAllCookiesAsync(null, ct);
                var byName = new Dictionary<string, CefSharp.Cookie>(StringComparer.OrdinalIgnoreCase);
                foreach (var c in cookies)
                {
                    if (string.IsNullOrWhiteSpace(c.Name) || !CookieDomainMatchesHost(c.Domain, host))
                    {
                        continue;
                    }

                    if (c.Expires.HasValue && c.Expires.Value < DateTimeOffset.Now)
                    {
                        continue;
                    }

                    domainMatched = true;
                    if (!string.IsNullOrEmpty(c.Domain) && !jarDomains.Contains(c.Domain!, StringComparer.OrdinalIgnoreCase))
                    {
                        jarDomains.Add(c.Domain!);
                    }

                    if (!byName.TryGetValue(c.Name!, out var cur) || (c.Path?.Length ?? 0) > (cur.Path?.Length ?? 0))
                    {
                        byName[c.Name!] = c;
                    }
                }

                jarTotal = byName.Count;

                var explicitCookie = headers["Cookie"];
                var explicitNames = ParseCookieNames(explicitCookie);
                var extra = new List<string>();
                foreach (var kv in byName)
                {
                    if (explicitNames.Contains(kv.Key))
                    {
                        continue;
                    }

                    extra.Add(kv.Key + "=" + kv.Value.Value);
                    injectedCookies.Add((kv.Key, kv.Value.Domain ?? ""));
                    browserCookieCount++;
                }

                if (extra.Count > 0)
                {
                    headers["Cookie"] = string.IsNullOrEmpty(explicitCookie)
                        ? string.Join("; ", extra)
                        : explicitCookie + "; " + string.Join("; ", extra);
                }
            }
            catch (Exception ex)
            {
                LogService.Warn($"useBrowserSession 取浏览器 Cookie 失败: {ex.Message}");
            }
        }

        // 2) 浏览器真实 UA（请求已显式带 User-Agent 时保留原值）
        bool uaFromSession = false;
        if (headers["User-Agent"] == null)
        {
            var ua = await GetBrowserUserAgentAsync(ct);
            if (!string.IsNullOrEmpty(ua))
            {
                headers["User-Agent"] = ua;
                uaFromSession = true;
            }
        }

        // 3) referer/origin 显式覆盖
        if (new RpcArgs(args).Str("referer") is string referer && !string.IsNullOrWhiteSpace(referer))
        {
            headers["Referer"] = referer;
        }

        if (new RpcArgs(args).Str("origin") is string origin && !string.IsNullOrEmpty(origin))
        {
            headers["Origin"] = origin;
        }

        LogService.Info($"useBrowserSession 应用: host={host ?? "?"} 补入浏览 Cookie {browserCookieCount} ");
        return (request with { Headers = headers }, browserCookieCount, (int?)null, domainMatched, uaFromSession,
            injectedCookies, jarDomains, jarTotal);
    }

    /// <summary>cookie 域匹配：domain 与 host 相等，或 host 是 domain 的子域（.example.com 匹配 i.example.com）</summary>
    private static bool CookieDomainMatchesHost(string? domain, string host)
    {
        if (string.IsNullOrWhiteSpace(domain) || string.IsNullOrEmpty(host))
        {
            return false;
        }

        var d = domain.Trim().TrimStart('.');
        return host.Equals(d, StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith("." + d, StringComparison.OrdinalIgnoreCase);
    }

    private static HashSet<string> ParseCookieNames(string? cookieHeader)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(cookieHeader))
        {
            return names;
        }

        foreach (var part in cookieHeader.Split(';'))
        {
            var eq = part.IndexOf('=');
            if (eq > 0)
            {
                names.Add(part.Substring(0, eq).Trim());
            }
        }

        return names;
    }

    private async Task<string?> GetBrowserUserAgentAsync(CancellationToken ct)
    {
        try
        {
            var tab = Owner._currentTab();
            if (tab == null)
            {
                return null;
            }

            var (json, error) = await EvalScriptCoreAsync(tab, "navigator.userAgent", ct);
            if (!string.IsNullOrEmpty(error) || string.IsNullOrEmpty(json) || json == "undefined")
            {
                return null;
            }

            return json;
        }
        catch (Exception ex)
        {
            LogService.Warn($"useBrowserSession 取浏览器 UA 失败: {ex.Message}");
            return null;
        }
    }

    /// <summary>任务2：实际发出的 method/url/headers 摘要，头值按 economy.maxHeadersLen 截断（可观测性，杜绝静默丢弃）</summary>
    private static object BuildRequestEcho(ReplayRequest request)
    {
        int maxLen = Economy.Enabled && Economy.MaxHeadersLen > 0 ? Economy.MaxHeadersLen : 0;
        var echo = new Dictionary<string, object>();
        var h = request.Headers;
        if (h != null)
        {
            foreach (string? key in h.AllKeys)
            {
                if (key == null)
                {
                    continue;
                }

                var values = h.GetValues(key);
                if (values == null || values.Length == 0)
                {
                    continue;
                }

                var trimmed = new string[values.Length];
                for (int i = 0; i < values.Length; i++)
                {
                    var v = values[i] ?? "";
                    if (maxLen > 0 && v.Length > maxLen)
                    {
                        Economy.AccountSaved(v.Length, maxLen);
                        v = v.Substring(0, maxLen);
                    }

                    trimmed[i] = v;
                }

                echo[key] = trimmed.Length == 1 ? trimmed[0] : (object)trimmed;
            }
        }

        return new
        {
            method = request.Method,
            url = request.Url,
            headerCount = echo.Count,
            headers = echo,
            bodyLen = request.Body?.Length ?? 0,
        };
    }

    // B：由响应头判定 CORS 可利用性（四个头恒全量返回，不受 economy 头截断影响）。
    // P7：8 值 verdict（新增 REFLECT_NO_CREDENTIALS / CREDENTIALS_WITH_WILDCARD）+
    // exploitability/not e 结论字段（只增不改，原 6 值语义不变）。
    private static object BuildCorsProbe(ReplayResult result, string origin)
    {
        string? acao = HdrGet(result.ResponseHeaders, "Access-Control-Allow-Origin");
        string? acac = HdrGet(result.ResponseHeaders, "Access-Control-Allow-Credentials");
        string? location = HdrGet(result.ResponseHeaders, "Location");
        string? contentType = HdrGet(result.ResponseHeaders, "Content-Type");
        bool acacTrue = string.Equals(acac?.Trim(), "true", StringComparison.OrdinalIgnoreCase);
        string acaoTrim = acao?.Trim() ?? "";
        string verdict;
        string exploitability;
        string note;
        if (!result.Success || result.StatusCode <= 0)
        {
            verdict = "NO_RESPONSE";
            exploitability = "needs_review";
            note = "no response: cannot judge CORS";
        }
        else if (acaoTrim.Length == 0)
        {
            verdict = "CLEAN";
            exploitability = "not_exploitable";
            note = "no ACAO header: CORS not applicable";
        }
        else if (string.Equals(acaoTrim, origin, StringComparison.Ordinal) && acacTrue)
        {
            verdict = "REFLECT_ACAC";
            exploitability = "exploitable";
            note = "origin reflected with credentials: cross-origin read of authenticated response possible";
        }
        else if (string.Equals(acaoTrim, origin, StringComparison.Ordinal))
        {
            verdict = "REFLECT_NO_CREDENTIALS";
            exploitability = "not_exploitable";
            note = "origin reflected but no ACAC: credentialed cross-origin read blocked";
        }
        else if (acaoTrim == "*" && acacTrue)
        {
            verdict = "CREDENTIALS_WITH_WILDCARD";
            exploitability = "needs_review";
            note = "ACAO=* with ACAC=true (non-standard; browsers block credentialed wildcard)";
        }
        else if (acaoTrim == "*")
        {
            verdict = "WILDCARD_ACAC";
            exploitability = "exploitable";
            note = "wildcard ACAO: any origin can read the (non-credentialed) response";
        }
        else if (acacTrue)
        {
            verdict = "ACAC_ONLY";
            exploitability = "needs_review";
            note = "ACAC without matching ACAO: unusual; check for origin reflection bugs";
        }
        else
        {
            verdict = "WHITELIST_OK";
            exploitability = "not_exploitable";
            note = "whitelisted origin: not exploitable from attacker origin";
        }

        return new { acao, acac, location, contentType, verdict, exploitability, note };
    }

    // B：大小写不敏感读头（NameValueCollection 默认即不敏感，这里双保险）。
    private static string? HdrGet(System.Collections.Specialized.NameValueCollection? h, string name)
    {
        if (h == null)
        {
            return null;
        }

        var v = h[name];
        if (!string.IsNullOrEmpty(v))
        {
            return v;
        }

        foreach (string? k in h.AllKeys)
        {
            if (k != null && k.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return h[k];
            }
        }

        return null;
    }

    /// <summary>P6：判断请求是否携带认证类头（Authorization / token 类头，Cookie 不算）。</summary>
    private static bool HasAuthHeader(System.Collections.Specialized.NameValueCollection? h)
    {
        if (h == null)
        {
            return false;
        }

        foreach (string? k in h.AllKeys)
        {
            if (k == null)
            {
                continue;
            }

            if (k.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (k.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (Regex.IsMatch(k, @"token|auth|jwt|bearer|apikey|api-key", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
            {
                return true;
            }
        }

        return false;
    }


}
