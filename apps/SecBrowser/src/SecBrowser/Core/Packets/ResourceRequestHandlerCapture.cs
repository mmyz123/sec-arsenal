using CefSharp;
using CefSharp.Handler;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Logging;

namespace SecBrowser.Core.Packets;

/// <summary>
/// A per-request resource handler that:
///  - holds requests when interception is enabled (ContinueAsync),
///  - installs a response-capture filter, and
///  - finalizes the packet when the resource load completes.
/// </summary>
internal sealed class ResourceRequestHandlerCapture : ResourceRequestHandler
{
    private readonly PacketStore _store;
    private readonly InterceptRouter _intercept;
    private readonly MatchReplaceController _matchReplace;
    private readonly int _tabId;
    private readonly object _gate = new();
    private ResponseCaptureFilter? _filter;
    private readonly List<long> _hopIds = new();

    public ResourceRequestHandlerCapture(PacketStore store, InterceptRouter intercept, MatchReplaceController matchReplace, int tabId)
    {
        _store = store;
        _intercept = intercept;
        _matchReplace = matchReplace;
        _tabId = tabId;
    }

    protected override CefReturnValue OnBeforeResourceLoad(IWebBrowser chromiumWebBrowser,
        IBrowser browser, IFrame frame, IRequest request, IRequestCallback callback)
    {
        try
        {
            // Apply match-and-replace rules to the outgoing request first.
            // tabId 参与规则过滤：全局规则(Rule.TabId==null)对所有 tab 生效，带 tabId 的规则只作用于所属 tab。
            _matchReplace.ApplyToRequest(request, _tabId);

            // When interception is on, hold the request for human/agent approval.
            // 按 tab 路由：该 tab 通道开着走该通道，否则走全局通道（旧行为）。
            var held = _intercept.TryHold(_tabId, request.Identifier, request, callback);
            if (held != null)
            {
                return CefReturnValue.ContinueAsync;
            }
        }
        catch (Exception ex)
        {
            // Never let a request handler exception escape onto the CEF thread.
            LogService.Error("OnBeforeResourceLoad failed", ex);
        }

        return CefReturnValue.Continue;
    }

    protected override IResponseFilter GetResourceResponseFilter(IWebBrowser chromiumWebBrowser,
        IBrowser browser, IFrame frame, IRequest request, IResponse response)
    {
        try
        {
            long[] hopIds;
            lock (_gate)
            {
                hopIds = _hopIds.ToArray();
            }

            var filter = new ResponseCaptureFilter(_store, _tabId, request.Identifier, DateTimeOffset.Now,
                request, response, initiator: null, redirectHopIds: hopIds, matchReplace: _matchReplace);

            lock (_gate)
            {
                _filter = filter;
            }

            return filter;
        }
        catch (Exception ex)
        {
            // Never let a filter-creation error escape onto the CEF thread (it would
            // terminate the process silently). Return null -> CEF passes through.
            LogService.Error("GetResourceResponseFilter failed", ex);
            return null!;
        }
    }

    // S6 重定向链：3xx 中间跳单独落包（旧实现只留最终响应，302 原始请求行不可见）。
    // 链归属：hop 与最终包共享 RequestIdentifier（packetDetail 按此分组），排序按 Id（跳先于最终包入包）。
    protected override void OnResourceRedirect(IWebBrowser chromiumWebBrowser, IBrowser browser,
        IFrame frame, IRequest request, IResponse response, ref string newUrl)
    {
        try
        {
            var now = DateTimeOffset.Now;
            string url = request.Url ?? "";
            var resHeaders = CopyHeaders(response?.Headers);
            if ((resHeaders["Location"] ?? "").Length == 0 && !string.IsNullOrEmpty(newUrl))
            {
                resHeaders["Location"] = newUrl;
            }

            var reqBody = PostBodyReader.Read(request.PostData, out bool reqTruncated);
            var packet = new PacketModel
            {
                Id = _store.ReserveId(),
                TabId = _tabId,
                StartedAt = now,
                CompletedAt = now,
                Url = url,
                Method = request.Method ?? "GET",
                Host = TryUriPart(url, u => u.Host),
                Path = TryUriPart(url, u => u.AbsolutePath),
                Query = TryUriPart(url, u => u.Query.TrimStart('?')),
                Scheme = TryUriPart(url, u => u.Scheme),
                MimeType = response?.MimeType ?? "",
                ResourceType = request.ResourceType.ToString(),
                Initiator = null,
                StatusCode = response?.StatusCode ?? 0,
                StatusText = response?.StatusText ?? "",
                RequestIdentifier = request.Identifier,
                RequestHeaders = CopyHeaders(request.Headers),
                ResponseHeaders = resHeaders,
                RequestBody = reqBody,
                RequestBodyTruncated = reqTruncated,
                ResponseBody = null,
                ReceivedContentLength = 0,
                BodySize = 0,
                IsRequestComplete = true,
                IsRedirectHop = true,
            };

            _store.Add(packet);
            _hopIds.Add(packet.Id);
        }
        catch (Exception ex)
        {
            // 永不让异常逃到 CEF 线程（会静默杀进程）
            LogService.Error("OnResourceRedirect capture failed", ex);
        }
    }

    private static System.Collections.Specialized.NameValueCollection CopyHeaders(
        System.Collections.Specialized.NameValueCollection? headers)
    {
        var copy = new System.Collections.Specialized.NameValueCollection();
        if (headers != null)
        {
            foreach (string? key in headers.AllKeys)
            {
                if (key != null)
                {
                    copy[key] = headers[key];
                }
            }
        }

        return copy;
    }

    // O67: 请求体读取与长度闸统一收敛到 PostBodyReader。

    private static string TryUriPart(string url, Func<Uri, string> selector)
    {
        try
        {
            return selector(new Uri(url));
        }
        catch
        {
            return "";
        }
    }

    protected override void OnResourceLoadComplete(IWebBrowser chromiumWebBrowser, IBrowser browser,
        IFrame frame, IRequest request, IResponse response, UrlRequestStatus status, long receivedContentLength)
    {        ResponseCaptureFilter? filter;
        lock (_gate)
        {
            filter = _filter;
            _filter = null;
        }

        try
        {
            filter?.FinishCapture(receivedContentLength);
        }
        catch (Exception ex)
        {
            LogService.Error("OnResourceLoadComplete FinishCapture failed", ex);
        }

        try
        {
            filter?.Dispose();
        }
        catch (Exception ex)
        {
            LogService.Error("ResponseCaptureFilter dispose failed", ex);
        }

        // 链归属完成：清空本 load 的跳 id，防实例复用时串到下一次导航
        lock (_gate)
        {
            _hopIds.Clear();
        }
    }

    protected override void Dispose()
    {
        ResponseCaptureFilter? filter;
        lock (_gate)
        {
            filter = _filter;
            _filter = null;
        }

        try
        {
            filter?.Dispose();
        }
        catch (Exception ex)
        {
            LogService.Error("ResponseCaptureFilter dispose (final) failed", ex);
        }

        try
        {
            base.Dispose();
        }
        catch (Exception ex)
        {
            LogService.Error("ResourceRequestHandlerCapture base.Dispose failed", ex);
        }
    }
}