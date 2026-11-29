using System.Collections.Concurrent;
using System.Collections.Specialized;
using System.IO.Compression;
using System.Net;
using System.Text;
using SecBrowser.Core.Logging;
using SecBrowser.Core.Packets;

namespace SecBrowser.Core.Replay;

public sealed record ReplayRequest(
    string Url,
    string Method,
    NameValueCollection Headers,
    byte[]? Body);

public sealed record ReplayResult(
    bool Success,
    int StatusCode,
    NameValueCollection ResponseHeaders,
    byte[] ResponseBody,
    string? Error,
    long TotalTimeMs)
{
    /// <summary>Set-Cookie 字符串列表（每行一个），供调用方显式提取/重挂 Cookie。</summary>
    public string[] SetCookies { get; init; } = Array.Empty<string>();

    /// <summary>P2：实际发出的请求头（msg+content，含 jar/显式 Cookie），供 repeater 包入册 packetDetail 证据。</summary>
    public NameValueCollection SentHeaders { get; init; } = new NameValueCollection();

    /// <summary>P0-2（2026-10-14）：响应体在 maxResponseBytes 硬上限处被停止读取。</summary>
    public bool Truncated { get; init; }

    /// <summary>P0-2：截断时 respSha256 基于已读部分计算，回显注明 hashScope:"truncated" 供台账判读。</summary>
    public string? HashScope => Truncated ? "truncated" : null;

    /// <summary>P1-2（2026-10-14）：bodyEncoding 显式化——调用方无需按 content-type 猜 text/base64。</summary>
    public string BodyEncoding => IsTextual ? "text" : "base64";

    public string ResponseBodyText => ResponseBody == null ? "" :
        (IsTextual ? Encoding.UTF8.GetString(ResponseBody) : Convert.ToBase64String(ResponseBody));

    private bool IsTextual => ResponseHeaders?["Content-Type"]?.Contains("text") == true
        || ResponseHeaders?["Content-Type"]?.Contains("json") == true
        || ResponseHeaders?["Content-Type"]?.Contains("xml") == true
        || ResponseHeaders?["Content-Type"]?.Contains("javascript") == true   // P1-2：application/javascript 等 JS MIME 返文本
        || ResponseHeaders?["Content-Type"]?.Contains("ecmascript") == true
        || ResponseBody?.Length == 0
        || (ResponseBody?.Length ?? 0) < 64;
}

/// <summary>
/// Builds replay requests from captured packets and sends them over HTTP(S),
/// recording the raw response. Burp-Repeater style.
/// </summary>
public sealed class ReplayEngine
{
    /// <summary>P0-2（2026-10-14）：响应体硬上限（字节），超限停止读取防进程被打死。默认 2MB；agent.setResponseLimit 可调。</summary>
    public static long MaxResponseBytes = 2 * 1024 * 1024;

    private readonly HttpClient _http;
    private readonly object _jarLock = new();
    // 显式 Cookie jar：按 host 存 name=value，跨请求自动携带（类似 curl -b/-c）。
    private readonly Dictionary<string, Dictionary<string, string>> _jar = new(StringComparer.OrdinalIgnoreCase);

    public ReplayEngine()
    {
        // 关闭 HttpClient 自带的 cookie 处理，改由本类显式管理，避免 IP/主机场景下的静默丢失。
        // O8(2026-10-14): 显式 keep-alive 连接池——同 host 连续重放复用 socket（HTTP/1.1 默认即复用，此处钉死池参数）。
        _http = new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.All,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
            MaxConnectionsPerServer = 32,
        })
        {
            Timeout = SecBrowser.Core.Constants.HttpClientTimeout,
        };
    }

    /// <summary>O66: 解压并限长（gzip/deflate bomb 防护），与 packet.detail 的 DecompressLimited 同口径。</summary>
    private static byte[] DecompressLimited(Stream input, Func<Stream, Stream> factory)
    {
        using var ds = factory(input);
        using var output = new MemoryStream();
        var buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(81920);
        try
        {
            long total = 0;
            int read;
            while ((read = ds.Read(buffer, 0, buffer.Length)) > 0)
            {
                total += read;
                int room = SecBrowser.Core.Constants.MaxDecompressedBytes - (int)output.Length;
                if (room > 0)
                {
                    output.Write(buffer, 0, Math.Min(room, read));
                }

                if (total > (long)SecBrowser.Core.Constants.MaxDecompressedBytes * 4)
                {
                    break;
                }
            }

            return output.ToArray();
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>Builds a mutable replay request from a captured packet.</summary>
    public static ReplayRequest BuildFromPacket(PacketModel packet)
    {
        var headers = new NameValueCollection();
        if (packet.RequestHeaders != null)
        {
            foreach (string? key in packet.RequestHeaders.AllKeys)
            {
                if (key == null)
                {
                    continue;
                }

                // Skip hop-by-hop headers that HttpClient manages automatically.
                if (key.Equals("Host", StringComparison.OrdinalIgnoreCase) ||
                    key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
                    key.Equals("Connection", StringComparison.OrdinalIgnoreCase) ||
                    key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
                    key.Equals("Accept-Encoding", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                headers[key] = packet.RequestHeaders[key];
            }
        }

        return new ReplayRequest(packet.Url, packet.Method, headers, packet.RequestBody);
    }

    /// <summary>P10：peek 内置 Cookie jar 中该 host 的 name/value（零发包，供 resolveSnapshot 归因）。</summary>
    public List<(string name, string value)> PeekJar(string? host)
    {
        var list = new List<(string, string)>();
        if (string.IsNullOrEmpty(host))
        {
            return list;
        }

        lock (_jarLock)
        {
            if (_jar.TryGetValue(host!, out var dict))
            {
                foreach (var kv in dict)
                {
                    list.Add((kv.Key, kv.Value));
                }
            }
        }

        return list;
    }


    /// <summary>
    /// 应用 Cookie：显式 Cookie（capture 原始头 / 顶层 cookie / useBrowserSession 合并结果）必须真实发出。
    /// 旧实现此处只做了"跳过循环"却从未 Add，导致带 Cookie 的请求被静默剥掉 → 重放丢登录态 302。
    /// 无显式 Cookie 时回落到 host 维度的 jar。
    /// </summary>
    private void ApplyCookies(HttpRequestMessage msg, ReplayRequest request, string? host)
    {
        string? explicitCookie = request.Headers?["Cookie"];
        if (explicitCookie != null)
        {
            msg.Headers.TryAddWithoutValidation("Cookie", explicitCookie);
            return;
        }

        if (host == null)
        {
            return;
        }

        var jarCookies = new List<string>();
        lock (_jarLock)
        {
            if (_jar.TryGetValue(host, out var dict))
            {
                foreach (var kv in dict)
                {
                    jarCookies.Add($"{kv.Key}={kv.Value}");
                }
            }
        }

        if (jarCookies.Count > 0)
        {
            msg.Headers.TryAddWithoutValidation("Cookie", string.Join("; ", jarCookies));
        }
    }

    /// <summary>
    /// 把请求头搬到 HttpRequestMessage：Content-Type 透传原始值（含 multipart boundary / charset），
    /// 用 Parse 避免构造器吞参数；Cookie 由 ApplyCookies 统一处理，避免重复添加。
    /// </summary>
    private static void ApplyHeaders(HttpRequestMessage msg, ReplayRequest request)
    {
        if (request.Headers == null)
        {
            return;
        }

        foreach (string? key in request.Headers.AllKeys)
        {
            if (key == null)
            {
                continue;
            }

            var value = request.Headers[key] ?? "";
            if (key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
            {
                if (request.Body != null)
                {
                    msg.Content = new ByteArrayContent(request.Body);
                    msg.Content.Headers.ContentType = System.Net.Http.Headers.MediaTypeHeaderValue.Parse(value);
                }

                continue;
            }

            if (key.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!msg.Headers.TryAddWithoutValidation(key, value))
            {
                msg.Content?.Headers.TryAddWithoutValidation(key, value);
            }
        }

        if (msg.Content == null && request.Body != null)
        {
            msg.Content = new ByteArrayContent(request.Body);
        }
    }

    /// <summary>快照实际发出的头（msg + content），供 repeater 的 packetDetail 取证。</summary>
    private static NameValueCollection SnapshotSentHeaders(HttpRequestMessage msg)
    {
        var sentHeaders = new NameValueCollection();

        foreach (var h in msg.Headers)
        {
            sentHeaders[h.Key] = string.Join(", ", h.Value);
        }

        if (msg.Content != null)
        {
            foreach (var h in msg.Content.Headers)
            {
                sentHeaders[h.Key] = string.Join(", ", h.Value);
            }
        }

        if (sentHeaders["Host"] == null &&
            Uri.TryCreate(msg.RequestUri?.ToString() ?? "", UriKind.Absolute, out var shost) &&
            !string.IsNullOrEmpty(shost.Host))
        {
            sentHeaders["Host"] = shost.Authority;
        }

        return sentHeaders;
    }

    /// <summary>把响应头（含 content 头）拍平成 NameValueCollection。</summary>
    private static NameValueCollection FlattenResponseHeaders(HttpResponseMessage resp)
    {
        var respHeaders = new NameValueCollection();
        foreach (var h in resp.Headers)
        {
            respHeaders[h.Key] = string.Join(", ", h.Value);
        }

        if (resp.Content.Headers != null)
        {
            foreach (var h in resp.Content.Headers)
            {
                respHeaders[h.Key] = string.Join(", ", h.Value);
            }
        }

        return respHeaders;
    }

    /// <summary>显式 Cookie jar：写入 Set-Cookie，供后续请求自动携带。</summary>
    private void StoreSetCookies(string[]? setCookies, string? host)
    {
        if (setCookies == null || host == null)
        {
            return;
        }

        lock (_jarLock)
        {
            var dict = GetOrAddJar(host);
            foreach (var sc in setCookies)
            {
                int semi = sc.IndexOf(';');
                string pair = semi >= 0 ? sc.Substring(0, semi) : sc;
                int eq = pair.IndexOf('=');
                if (eq > 0)
                {
                    dict[pair.Substring(0, eq)] = pair.Substring(eq + 1);
                }
            }
        }
    }

    /// <summary>
    /// P0-2（2026-10-14）：流式读取 + maxResponseBytes 硬上限——超限停止读取，
    /// 绝不让超限体进内存/序列化通道。
    /// </summary>
    private async Task<(byte[] Body, bool Truncated)> ReadBodyLimitedAsync(HttpResponseMessage resp, CancellationToken ct)
    {
        long hardLimit = MaxResponseBytes;
        using var respStream = await resp.Content.ReadAsStreamAsync(ct);
        using var ms = new MemoryStream();
        var buf = new byte[81920];
        long total = 0;
        int read;
        while ((read = await respStream.ReadAsync(buf, ct)) > 0)
        {
            total += read;
            if (total > hardLimit)
            {
                int keep = (int)(hardLimit - (total - read));
                if (keep > 0) ms.Write(buf, 0, keep);
                return (ms.ToArray(), true);
            }

            ms.Write(buf, 0, read);
        }

        return (ms.ToArray(), false);
    }

    /// <summary>Decode compressed bodies regardless of handler settings.</summary>
    private static (byte[] Body, bool Decoded) DecompressIfNeeded(byte[] body, string encoding)
    {
        if (body.Length == 0)
        {
            return (body, false);
        }

        if (encoding.Contains("gzip", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                using var input = new MemoryStream(body);
                return (DecompressLimited(input, s => new GZipStream(s, CompressionMode.Decompress)), true);
            }
            catch
            {
                // keep raw body if decompression fails
            }
        }
        else if (encoding.Contains("deflate", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                using var input = new MemoryStream(body);
                return (DecompressLimited(input, s => new DeflateStream(s, CompressionMode.Decompress)), true);
            }
            catch
            {
                // keep raw body if decompression fails
            }
        }

        return (body, false);
    }

    public async Task<ReplayResult> SendAsync(ReplayRequest request, CancellationToken ct = default)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            using var msg = new HttpRequestMessage(new HttpMethod(request.Method), request.Url);

            string? host = TryHost(request.Url);
            ApplyCookies(msg, request, host);
            ApplyHeaders(msg, request);

            var sentHeaders = SnapshotSentHeaders(msg);

            using var resp = await _http.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, ct);

            // Defensive check: if the input URL had a query, it must survive.
            if (Uri.TryCreate(request.Url, UriKind.Absolute, out var inputUri) &&
                !string.IsNullOrEmpty(inputUri.Query) &&
                string.IsNullOrEmpty(msg.RequestUri?.Query))
            {
                LogService.Warn($"重放 query 丢失: 输入={request.Url} 实际发送={msg.RequestUri?.AbsoluteUri}");
            }

            var respHeaders = FlattenResponseHeaders(resp);

            var setCookies = respHeaders.GetValues("Set-Cookie");
            StoreSetCookies(setCookies, host);

            var (body, respTruncated) = await ReadBodyLimitedAsync(resp, ct);

            string encoding = respHeaders["Content-Encoding"] ?? "";
            var (decodedBody, decompressed) = DecompressIfNeeded(body, encoding);
            if (decompressed)
            {
                respHeaders.Remove("Content-Encoding");
            }

            sw.Stop();
            return new ReplayResult(true, (int)resp.StatusCode, respHeaders, decodedBody, null, sw.ElapsedMilliseconds)
            {
                SetCookies = setCookies ?? Array.Empty<string>(),
                SentHeaders = sentHeaders,
                Truncated = respTruncated,
            };
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new ReplayResult(false, 0, new NameValueCollection(), Array.Empty<byte>(), ex.Message, sw.ElapsedMilliseconds);
        }
    }

    public void Dispose() => _http.Dispose();

    private static string? TryHost(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var u))
        {
            return NormalizeHost(u.Host);
        }

        return null;
    }

    // 性能重构：host 归一化（Trim+小写）在每次重放请求都会调用且高度重复，缓存避免重复字符串分配与计算。
    private static readonly ConcurrentDictionary<string, string> _normalizedHostCache = new();

    private static string NormalizeHost(string h) => _normalizedHostCache.GetOrAdd(h, x => x.Trim().ToLowerInvariant());

    private Dictionary<string, string> GetOrAddJar(string host)
    {
        if (!_jar.TryGetValue(host, out var d))
        {
            d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            _jar[host] = d;
        }

        return d;
    }

    /// <summary>multipart 文件片段。</summary>
    public sealed class MultipartPart
    {
        public string Name { get; set; } = "";
        public string? FileName { get; set; }
        public string? ContentType { get; set; }
        public byte[] Data { get; set; } = Array.Empty<byte>();
    }

    /// <summary>根据字段与文件片段组装 multipart/form-data 请求体，返回 (body, content-type)。</summary>
    public static (byte[] Body, string ContentType) BuildMultipart(
        IEnumerable<MultipartPart> files,
        IEnumerable<KeyValuePair<string, string>>? fields = null)
    {
        string boundary = "----SecBrowserFormBoundary" + Guid.NewGuid().ToString("N");
        var segs = new List<byte[]>();
        var enc = Encoding.UTF8;

        if (fields != null)
        {
            foreach (var f in fields)
            {
                segs.Add(enc.GetBytes(
                    $"--{boundary}\r\n" +
                    $"Content-Disposition: form-data; name=\"{f.Key}\"\r\n\r\n" +
                    f.Value + "\r\n"));
            }
        }

        foreach (var f in files)
        {
            string ct = string.IsNullOrWhiteSpace(f.ContentType) ? "application/octet-stream" : f.ContentType;
            string disp = string.IsNullOrWhiteSpace(f.FileName)
                ? $"Content-Disposition: form-data; name=\"{f.Name}\""
                : $"Content-Disposition: form-data; name=\"{f.Name}\"; filename=\"{f.FileName}\"";
            segs.Add(enc.GetBytes($"--{boundary}\r\n{disp}\r\nContent-Type: {ct}\r\n\r\n"));
            segs.Add(f.Data);
            segs.Add(enc.GetBytes("\r\n"));
        }

        segs.Add(enc.GetBytes($"--{boundary}--\r\n"));

        int total = 0;
        foreach (var s in segs)
        {
            total += s.Length;
        }

        var body = new byte[total];
        int off = 0;
        foreach (var s in segs)
        {
            Buffer.BlockCopy(s, 0, body, off, s.Length);
            off += s.Length;
        }

        return (body, $"multipart/form-data; boundary={boundary}");
    }
}
