using CefSharp;
using System.Collections.Specialized;
using System.Text;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Logging;

namespace SecBrowser.Core.Packets;

/// <summary>
/// IResponseFilter that passes the response through unchanged while capturing
/// the raw bytes for the packet store. Finalization is triggered externally via
/// <see cref="FinishCapture"/> (from OnResourceLoadComplete) so the packet is
/// recorded once the whole body has streamed.
/// </summary>
public sealed class ResponseCaptureFilter : IResponseFilter
{
    private readonly PacketStore _store;
    private readonly int _tabId;
    private readonly DateTimeOffset _startedAt;
    private readonly long _packetId;
    private readonly ulong _requestIdentifier;
    private readonly string _url;
    private readonly string _method;
    private readonly string _resourceType;
    private readonly string? _initiator;
    private readonly NameValueCollection _requestHeaders;
    private readonly byte[]? _requestBody;
    private readonly NameValueCollection _responseHeaders;
    private readonly long[] _redirectHopIds;
    private readonly MemoryStream _responseBody = new();
    private long _receivedBytes;
    private byte[]? _snapshot;
    private bool _finished;
    private bool _disposed;

    /// <summary>Max response body we keep in memory per resource. Large binaries
    /// (images/video) are passed through to the browser but not buffered, to avoid
    /// O(n^2) memory growth and OOM on heavy real-world pages.</summary>
    private const long MaxCaptureBytes = 512 * 1024;

    /// <summary>Only textual responses (HTML/JS/JSON/CSS) are buffered into the
    /// packet store. Images/fonts/media are still delivered to the browser but not
    /// captured, which is what keeps memory bounded on heavy real-world sites.</summary>
    private readonly bool _captureBody;

    // 响应作用域 match-replace：存在生效规则且响应体可安全改写时，接管输出
    // （先把原文缓冲下来，在 EndOfStream 一次性改写后交给浏览器）。
    private readonly MatchReplaceController? _matchReplace;
    private readonly bool _applyResponseRules;

    /// <summary>可安全改写的最大响应体：CEF 在 EndOfStream 一次调用里能写出的量受 data_out 缓冲限制，
    /// 超过阈值的响应保持原样直通（宁可不改写，也不能截断页面）。</summary>
    private const long MaxTransformBytes = 64 * 1024;

    private static bool IsTextualMime(string mime)
    {
        // 性能重构：去掉 ToLowerInvariant() 整体小写副本分配，改用 OrdinalIgnoreCase 做包含判断（mime 为 ASCII，语义等价）。
        var m = mime ?? "";
        if (m.Contains("text", StringComparison.OrdinalIgnoreCase) ||
            m.Contains("json", StringComparison.OrdinalIgnoreCase) ||
            m.Contains("xml", StringComparison.OrdinalIgnoreCase) ||
            m.Contains("javascript", StringComparison.OrdinalIgnoreCase) ||
            m.Contains("ecmascript", StringComparison.OrdinalIgnoreCase) ||
            m.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) ||
            m.Contains("application/xhtml", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Treat missing/empty mime as potentially textual (HTML often has none).
        return string.IsNullOrEmpty(m) ||
               m.Equals("application/octet-stream", StringComparison.OrdinalIgnoreCase);
    }

    public ResponseCaptureFilter(PacketStore store, int tabId, ulong requestIdentifier,
        DateTimeOffset startedAt, IRequest request, IResponse response, string? initiator,
        long[]? redirectHopIds = null, MatchReplaceController? matchReplace = null)
    {
        _store = store;
        _tabId = tabId;
        _startedAt = startedAt;
        _packetId = store.ReserveId();
        _requestIdentifier = requestIdentifier;
        _redirectHopIds = redirectHopIds ?? System.Array.Empty<long>();

        _url = request.Url ?? "";
        _method = request.Method ?? "";
        _resourceType = request.ResourceType.ToString();
        _initiator = initiator;
        _requestHeaders = CopyHeaders(request.Headers);
        _requestBody = PostBodyReader.Read(request.PostData, out bool reqTruncated);
        RequestBodyTruncated = reqTruncated;

        StatusCode = response?.StatusCode ?? 0;
        StatusText = response?.StatusText ?? "";
        MimeType = response?.MimeType ?? "";
        _responseHeaders = CopyHeaders(response?.Headers);
        // 任务3：带 Content-Encoding(gzip/deflate/br) 的响应即使 MIME 判非文本也缓冲（上限 512KB 不变），
        // 否则登录态 API 的压缩 JSON 会被判非文本 → body 为空 → Agent 读不到真实数据。
        _captureBody = IsTextualMime(MimeType) || HasCompressionEncoding(_responseHeaders);

        // 仅当：有响应规则 + 文本体 + 未压缩 + Content-Length 已知且不超过阈值，才接管响应体。
        // 压缩体要改写必须先解压，长度也会变，风险高——保持直通，规则不生效（有日志）。
        _matchReplace = matchReplace;
        long contentLength = -1;
        if (long.TryParse(_responseHeaders["Content-Length"], out var cl))
        {
            contentLength = cl;
        }

        _applyResponseRules = matchReplace != null &&
                              _captureBody &&
                              !HasCompressionEncoding(_responseHeaders) &&
                              contentLength >= 0 &&
                              contentLength <= MaxTransformBytes &&
                              matchReplace.HasEnabledResponseRules(tabId);
    }

    private static bool HasCompressionEncoding(NameValueCollection headers)
    {
        var ce = headers?["Content-Encoding"] ?? "";
        return ce.Contains("gzip", StringComparison.OrdinalIgnoreCase) ||
               ce.Contains("deflate", StringComparison.OrdinalIgnoreCase) ||
               ce.Contains("br", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>O67: 请求体是否因上限被截断（随包入册，packet.detail 回显）。</summary>
    public bool RequestBodyTruncated { get; }

    public int StatusCode { get; }
    public string StatusText { get; }
    public string MimeType { get; }

    public bool InitFilter() => true;

    /// <summary>
    /// 流结束：接管模式下一次性改写后写出；未接管时原文原样回吐。
    /// 调用方拿到返回值后统一返回 FilterStatus.Done。
    /// </summary>
    private void FinalizeAtEndOfStream(Stream dataOut, out long dataOutWritten)
    {
        dataOutWritten = 0;

        var raw = _responseBody.ToArray();
        _snapshot = raw;

        // 未接管响应体时，正文已在各分块里直通写出，这里只收尾。
        if (!_applyResponseRules || _matchReplace == null || raw.Length == 0)
        {
            return;
        }

        // 接管模式：分块未输出，这里一次性改写后写出。
        string text;
        try
        {
            text = Encoding.UTF8.GetString(raw);
        }
        catch (Exception)
        {
            text = "";
        }

        if (!string.IsNullOrEmpty(text) && _matchReplace.ApplyToResponseText(text, _tabId, out var replaced) &&
            !ReferenceEquals(replaced, text))
        {
            var outBytes = Encoding.UTF8.GetBytes(replaced);
            if (outBytes.Length <= dataOut.Length)
            {
                dataOut.Write(outBytes, 0, outBytes.Length);
                dataOutWritten = outBytes.Length;
                return;
            }

            LogService.Warn($"match.replace: 改写后 {outBytes.Length}B 超出输出缓冲 {dataOut.Length}B，回退原文（{_url}）");
        }

        // 未命中或改写结果放不下：原样回吐，保证页面完整。
        if (raw.Length <= dataOut.Length)
        {
            dataOut.Write(raw, 0, raw.Length);
            dataOutWritten = raw.Length;
        }
        else
        {
            LogService.Warn($"match.replace: 原文 {raw.Length}B 超出输出缓冲 {dataOut.Length}B，响应可能不完整（{_url}）");
        }
    }

    /// <summary>接管模式：只缓冲、不输出（改写需要完整正文，且长度会变）。</summary>
    private FilterStatus BufferForRewrite(Stream dataIn, out long dataInRead)
    {
        dataInRead = 0;

        long bufLen2;
        try { bufLen2 = dataIn.Length; }
        catch (Exception) { bufLen2 = 0; }

        if (bufLen2 <= 0)
        {
            return FilterStatus.NeedMoreData;
        }

        int want = (int)Math.Min(bufLen2, MaxCaptureBytes - _responseBody.Length);
        if (want > 0)
        {
            var buf2 = System.Buffers.ArrayPool<byte>.Shared.Rent(want);
            try
            {
                int off2 = 0, rd2;
                while (off2 < want && (rd2 = dataIn.Read(buf2, off2, want - off2)) > 0)
                {
                    off2 += rd2;
                }

                if (off2 > 0)
                {
                    _responseBody.Write(buf2, 0, off2);
                    _receivedBytes += off2;
                    dataInRead = off2;
                }
            }
            finally
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(buf2);
            }
        }
        else
        {
            // 超出捕获上限：丢弃剩余（规则已声明只处理小体，这里不阻塞流）
            dataIn.CopyTo(Stream.Null);
            dataInRead = bufLen2;
        }

        return FilterStatus.NeedMoreData;
    }

    /// <summary>直通模式：把本次分块写给浏览器，并按上限选择性缓冲进 packet store。</summary>
    private void PumpPassthrough(Stream dataIn, Stream dataOut, out long dataInRead, out long dataOutWritten)
    {
        dataInRead = 0;
        dataOutWritten = 0;

        // Size of the data CEF handed us this call.
        long inLength;
        try { inLength = dataIn.Length; }
        catch (Exception) { inLength = dataOut.Length; }

        // We can only emit up to what dataOut can hold this call. CEF normally
        // sizes dataOut >= dataIn, so this is the common path. If dataOut is
        // smaller we consume only that much and let CEF re-feed the remainder
        // (it tracks dataInRead), rather than truncating the response.
        long toRead = inLength;
        if (toRead > dataOut.Length)
        {
            toRead = dataOut.Length;
        }

        if (toRead <= 0)
        {
            return;
        }

        int bufLen = (int)toRead;
        // 复用缓冲池，避免每个响应分块都 new byte[]（热路径，降低 GC 压力）。
        var buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(bufLen);
        try
        {
            int offset = 0;
            int read;
            while (offset < bufLen && (read = dataIn.Read(buffer, offset, bufLen - offset)) > 0)
            {
                offset += read;
            }

            if (offset <= 0)
            {
                return;
            }

            dataOut.Write(buffer, 0, offset);
            dataOutWritten = offset;
            dataInRead = offset;

            if (_finished)
            {
                return;
            }

            _receivedBytes += offset;
            // Only buffer textual bodies up to the cap; the full stream is
            // still forwarded to the browser via dataOut above.
            if (_captureBody && _responseBody.Length < MaxCaptureBytes)
            {
                _responseBody.Write(buffer, 0, offset);
            }
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    public FilterStatus Filter(Stream dataIn, out long dataInRead, Stream dataOut, out long dataOutWritten)
    {
        dataInRead = 0;
        dataOutWritten = 0;

        try
        {
            // End of stream: finalize and tell CEF the response is complete.
            if (dataIn == null)
            {
                FinalizeAtEndOfStream(dataOut, out dataOutWritten);
                return FilterStatus.Done;
            }

            // 接管模式：只缓冲、不输出（改写需要完整正文，且长度会变）。
            if (_applyResponseRules)
            {
                return BufferForRewrite(dataIn, out dataInRead);
            }

            PumpPassthrough(dataIn, dataOut, out dataInRead, out dataOutWritten);

            // IMPORTANT: signal Done ONLY when the input stream is exhausted
            // (dataIn == null above). Returning Done after a partial chunk would
            // truncate the response — for compressed/multi-chunk bodies this
            // yields a malformed stream that crashes libcef natively (0xc0000005).
            return FilterStatus.NeedMoreData;
        }
        catch (Exception ex)
        {
            LogService.Error("ResponseCaptureFilter.Filter failed", ex);
            return FilterStatus.Error;
        }
    }

    /// <summary>Called when the resource load has fully completed.</summary>
    public void FinishCapture(long receivedContentLength)
    {
        if (_finished)
        {
            return;
        }

        _finished = true;
        if (_captureBody)
        {
            _snapshot ??= _responseBody.ToArray();
        }
        else
        {
            _snapshot = null; // binary (image/media): not buffered, only delivered to browser
        }

        try
        {
        var packet = new PacketModel
        {
            Id = _packetId,
            TabId = _tabId,
            StartedAt = _startedAt,
            CompletedAt = DateTimeOffset.Now,
            Url = _url,
            Method = _method,
            Host = TryGetHost(_url),
            Path = TryGetPath(_url),
            Query = TryGetQuery(_url),
            Scheme = TryGetScheme(_url),
            MimeType = MimeType,
            ResourceType = _resourceType,
            Initiator = _initiator,
            StatusCode = StatusCode,
            StatusText = StatusText,
            RequestIdentifier = _requestIdentifier,
            RequestHeaders = _requestHeaders,
            ResponseHeaders = _responseHeaders,
            RequestBody = _requestBody,
            RequestBodyTruncated = RequestBodyTruncated,
            ResponseBody = _snapshot,
            ReceivedContentLength = receivedContentLength,
            BodySize = _snapshot?.Length ?? 0,
            IsRequestComplete = true,
            RedirectHopIds = _redirectHopIds,
        };

            _store.Add(packet);
        }
        catch (Exception ex)
        {
            LogService.Error("ResponseCaptureFilter.FinishCapture failed", ex);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            _snapshot ??= _responseBody.ToArray();
        }
        catch
        {
            // stream already closed; snapshot stays null
        }

        _responseBody.Dispose();
    }

    private static NameValueCollection CopyHeaders(NameValueCollection? headers)
    {
        var copy = new NameValueCollection();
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

    // O67: 请求体读取与长度闸统一收敛到 PostBodyReader（见该文件）。

    private static string TryGetHost(string url) => TryUri(url, u => u.Host);
    private static string TryGetPath(string url) => TryUri(url, u => u.AbsolutePath);
    private static string TryGetQuery(string url) => TryUri(url, u => u.Query.TrimStart('?'));
    private static string TryGetScheme(string url) => TryUri(url, u => u.Scheme);

    private static string TryUri(string url, Func<Uri, string> selector)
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
}
