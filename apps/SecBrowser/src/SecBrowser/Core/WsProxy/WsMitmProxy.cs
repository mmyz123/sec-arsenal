using System.Buffers;
using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Logging;
using SecBrowser.Core.Packets;

using static SecBrowser.Core.Constants;

namespace SecBrowser.Core.WsProxy;

/// <summary>
/// 内建 WebSocket MITM 通道。基于 TcpListener 实现嵌入式 HTTP/WS 代理（127.0.0.1:<port>），
/// 把 CEF 流量导过来：
///  - CONNECT（https/wss）：原样隧道，保持加密浏览可用（wss 不在本实现内做 TLS 终止）。
///  - 明文 http：正向转发（保持普通浏览可用）。
///  - ws:// 升级：终止+中转，沿途暴露收/发帧供拦截/改 payload/丢弃（内建化 mitmproxy）。
/// 复用 cert.setIgnoreErrors 处理上游证书。
/// </summary>
public sealed class WsMitmProxy : IDisposable
{
    private TcpListener? _listener;
    private Thread? _thread;
    private int _port;
    private volatile bool _running;
    private volatile bool _holdFrames = true;

    private readonly List<HeldFrame> _held = new();
    private readonly object _gate = new();
    private long _frameId;

    /// <summary>O69: 因挂起总数超上限被自动放行的帧数（ws.intercept.list 回显）。</summary>
    private long _heldDropped;

    // O58(2026-10-16): 隧道可取消令牌源——Stop() 时 Cancel，CONNECT 双向拷贝随 token 及时回收，
    // 不再有"无取消、阻塞到连接关闭"的隧道长占线程。Start 时换新实例（旧 token 已取消语义仍正确）。
    private CancellationTokenSource _tunnelCts = new();

    // O11(2026-10-14): 进程级共享上游 HttpClient——连接池复用，不再每请求 new+Dispose
    //（SocketsHttpHandler 池可 keep-alive，避免 socket 进 TIME_WAIT）。UseCookies=false 同旧语义。
    private static readonly HttpClient SharedUpstream = CreateSharedUpstream();

    private static HttpClient CreateSharedUpstream()
    {
        return new HttpClient(new SocketsHttpHandler
        {
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
            MaxConnectionsPerServer = 64,
        })
        {
            Timeout = HttpClientTimeout,
        };
    }

    public bool Enabled => _running;

    private sealed class ActiveWs
    {
        public ClientWebSocket Upstream { get; init; } = null!;
        public Stream Client { get; init; } = null!;
    }

    private sealed class FrameRule
    {
        public long Id { get; set; }
        public string Dir { get; set; } = "both";
        public string Find { get; set; } = "";
        public string Replace { get; set; } = "";
        public bool IsRegex { get; set; }
    }

    private readonly ConcurrentDictionary<string, ActiveWs> _active = new();
    private readonly List<FrameRule> _frameRules = new();
    private long _nextRuleId = 1;

    // O28(2026-10-15): SetEnabled 全 async——CEF 代理偏好写入 await CEF 泵完成，
    // 不再 .GetAwaiter().GetResult() 阻塞调用线程（配合 O22 分发 async 化）。
    public async Task<object> SetEnabledAsync(bool enabled, int port, bool intercept)
    {
        if (enabled)
        {
            Start(port, intercept);
            await SetCefProxyAsync(port, true).ConfigureAwait(false);
        }
        else
        {
            Stop();
            await SetCefProxyAsync(0, false).ConfigureAwait(false);
        }

        return new { ok = true, enabled = _running, port = _port, intercept = _holdFrames };
    }

    private void Start(int port, bool intercept)
    {
        if (_running)
        {
            Stop();
        }

        _tunnelCts = new CancellationTokenSource();
        _port = port;
        _holdFrames = intercept;
        _listener = new TcpListener(IPAddress.Loopback, port);
        _listener.Start();
        _running = true;
        _thread = new Thread(ListenLoop) { Name = "WsMitmProxy", IsBackground = true };
        _thread.Start();
        LogService.Info($"WS MITM 代理已启动: {LocalHost}:{port} (intercept={_holdFrames})");
    }

    private void Stop()
    {
        _running = false;
        // O58: 取消所有在途 CONNECT 隧道（双向 CopyStream 读随 token 解除，立即回收）。
        try
        {
            _tunnelCts.Cancel();
        }
        catch
        {
        }

        try
        {
            _listener?.Stop();
        }
        catch
        {
        }

        // 快照后锁外释放：TrySetResult 会内联续体，HoldAsync 的 _held.Remove 在同线程重入
        // _gate 后于 foreach 进行中改集合 → InvalidOperationException（2026-10-16 冒烟触发）。
        List<HeldFrame> pending;
        lock (_gate)
        {
            pending = new List<HeldFrame>(_held);
            _held.Clear();
        }

        foreach (var h in pending)
        {
            try
            {
                h.Tcs.TrySetResult(new FrameDecision { Data = h.Data });
            }
            catch
            {
            }
        }

        LogService.Info("WS MITM 代理已停止");
    }

    private void ListenLoop()
    {
        while (_running)
        {
            TcpClient? client = null;
            try
            {
                client = _listener!.AcceptTcpClient();
            }
            catch (SocketException)
            {
                break;
            }
            catch
            {
                continue;
            }

            BootLog.Step("ws_mitm_conn", "accepted port=" + _port);
            var c = client;
            ThreadPool.QueueUserWorkItem(_ => HandleClient(c));
        }
    }

    private void HandleClient(TcpClient client)
    {
        // O11: 整条处理链异步化（CONNECT 隧道仍跑线程池长任务），finally 关 socket 等 await 完。
        _ = HandleClientAsync(client);
    }

    private async Task HandleClientAsync(TcpClient client)
    {
        try
        {
            // O57: 只读缓冲流包一层——请求头逐字节读全部落在读缓冲内（无逐字节 syscall），
            // 写方向直通零缓冲（响应头/帧/隧道字节时序与裸流完全一致，不引入 flush 义务）。
            // 超读字节留在读缓冲内，body/隧道/WS 阶段经同一实例读取不丢字节（与原逐字节读等价）。
            using var stream = new ReadBufferedStream(client.GetStream());
            if (!TryReadHttpRequest(stream, out var method, out var target, out var headers, out var body))
            {
                BootLog.Step("ws_mitm_req", "parse_failed");
                return;
            }

            BootLog.Step("ws_mitm_req", method + " " + target
                + " upgrade=" + (headers.TryGetValue("Upgrade", out var uv) ? uv : "-"));

            if (string.Equals(method, "CONNECT", StringComparison.OrdinalIgnoreCase))
            {
                // O58: 去 Task.Run（全程 async 不钉线程）+ 挂 Stop 可取消 token。
                await TunnelAsync(stream, target, _tunnelCts.Token);
                return;
            }

            if (headers.TryGetValue("Upgrade", out var up) &&
                up.Equals("websocket", StringComparison.OrdinalIgnoreCase))
            {
                await HandleWsMitmAsync(stream, target, headers);
                return;
            }

            await ForwardHttpAsync(stream, method, target, headers, body);
        }
        catch (OperationCanceledException)
        {
            // O58: 代理 Stop() 取消隧道——正常收口，不记错误。
        }
        catch (Exception ex)
        {
            LogService.Error("WS MITM 客户端处理错误", ex);
        }
        finally
        {
            try
            {
                client.Close();
            }
            catch
            {
            }
        }
    }

    private static bool TryReadHttpRequest(Stream stream, out string method, out string target,
        out Dictionary<string, string> headers, out byte[] body)
    {
        method = "";
        target = "";
        headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        body = Array.Empty<byte>();

        // O57+O45: header 收集改 ArrayPool 租借（免 List<byte> 扩容 + ToArray 整份拷贝）；
        // 每字节读落在 ReadBufferedStream 读缓冲内（免每字节 syscall）。上限 64KB 同旧。
        const int HeaderMax = 64 * 1024;
        byte[] headerBuf = ArrayPool<byte>.Shared.Rent(HeaderMax + 1);
        try
        {
            int count = 0;
            while (true)
            {
                int n = stream.Read(headerBuf, count, 1);
                if (n <= 0)
                {
                    return false;
                }

                count += n;
                if (count >= 4 &&
                    headerBuf[count - 1] == (byte)'\n' && headerBuf[count - 2] == (byte)'\r' &&
                    headerBuf[count - 3] == (byte)'\n' && headerBuf[count - 4] == (byte)'\r')
                {
                    break;
                }

                if (count > HeaderMax)
                {
                    return false;
                }
            }

            var headerText = Encoding.ASCII.GetString(headerBuf, 0, count);
            var lines = headerText.Split("\r\n");
            var reqLine = lines[0].Split(' ');
            if (reqLine.Length < 2)
            {
                return false;
            }

            method = reqLine[0];
            target = reqLine[1];
            for (int i = 1; i < lines.Length; i++)
            {
                if (string.IsNullOrEmpty(lines[i]))
                {
                    continue;
                }

                var idx = lines[i].IndexOf(':');
                if (idx <= 0)
                {
                    continue;
                }

                headers[lines[i].Substring(0, idx).Trim()] = lines[i].Substring(idx + 1).Trim();
            }

            if (method is "POST" or "PUT" or "PATCH")
            {
                if (headers.TryGetValue("Content-Length", out var cl) && int.TryParse(cl, out var len) && len > 0)
                {
                    body = ReadExact(stream, len);
                }
            }

            return true;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(headerBuf);
        }
    }

    private static byte[] ReadExact(Stream stream, int len)
    {
        var buf = new byte[len];
        int got = 0;
        while (got < len)
        {
            int n = stream.Read(buf, got, len - got);
            if (n <= 0)
            {
                break;
            }

            got += n;
        }

        return buf;
    }

    private async Task TunnelAsync(Stream clientStream, string target, CancellationToken ct)
    {
        var parts = target.Split(':');
        string host = parts[0];
        int port = parts.Length > 1 && int.TryParse(parts[1], out var p) ? p : 443;
        using var upstream = new TcpClient();
        try
        {
            ct.ThrowIfCancellationRequested();
            await upstream.ConnectAsync(host, port, ct);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex)
        {
            LogService.Error($"WS MITM CONNECT 失败 {target}: {ex.Message}");
            try
            {
                var resp = Encoding.ASCII.GetBytes("HTTP/1.1 502 Bad Gateway\r\n\r\n");
                clientStream.Write(resp, 0, resp.Length);
            }
            catch
            {
            }

            return;
        }

        var ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
        await clientStream.WriteAsync(ok, ct);

        // 非 443 的 CONNECT 多半是 ws:// 或明文 HTTP：Chrome 会用 CONNECT 建隧道，
        // 然后才在隧道里发 Upgrade 请求。若继续按不透明隧道转发，帧永远到不了拦截器。
        if (port != 443 && TryReadHttpRequest(clientStream, out var innerMethod, out var innerTarget,
                out var innerHeaders, out var innerBody))
        {
            BootLog.Step("ws_mitm_inner", innerMethod + " " + innerTarget
                + " upgrade=" + (innerHeaders.TryGetValue("Upgrade", out var iv) ? iv : "-"));
            if (innerHeaders.TryGetValue("Upgrade", out var upgrade) &&
                upgrade.Equals("websocket", StringComparison.OrdinalIgnoreCase))
            {
                await HandleWsMitmAsync(clientStream, innerTarget, innerHeaders);
                return;
            }

            await ForwardHttpAsync(clientStream, innerMethod, innerTarget, innerHeaders, innerBody);
            return;
        }

        using var upStream = upstream.GetStream();
        var c2u = CopyStream(clientStream, upStream, ct);
        var u2c = CopyStream(upStream, clientStream, ct);
        // O58: await（原 Task.WaitAny 阻塞线程）；任一方向断开或 token 取消即收口，usings 关两端。
        await Task.WhenAny(c2u, u2c);
    }

    private static async Task CopyStream(Stream from, Stream to, CancellationToken ct)
    {
        var buf = new byte[ReadBufferSize];
        try
        {
            while (true)
            {
                int n = await from.ReadAsync(buf.AsMemory(0, buf.Length), ct);
                if (n <= 0)
                {
                    break;
                }

                await to.WriteAsync(buf.AsMemory(0, n), ct);
                await to.FlushAsync(ct);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException
            and not IOException
            and not ObjectDisposedException
            and not SocketException)
        {
            // O17: 正常断连/半关静默；其余（非预期）记一行便于排障
            LogService.Error($"WS MITM 流拷贝异常: {ex.GetType().Name}: {ex.Message}");
        }
        catch
        {
            // normal disconnect / RST / O58 取消 — expected paths
        }
    }

    // O11: 真异步转发——共享连接池 + await，不再 .GetAwaiter().GetResult() 阻塞转发线程。
    // O17: 失败必记日志 + 502（原有 LogService.Error 保留；msg/upstream 为共享/局部无泄漏）。
    // O55: ResponseHeadersRead 流式——体不再整段进内存（原 ResponseContentRead 全缓冲，大响应峰值高）。
    private async Task ForwardHttpAsync(Stream clientStream, string method, string target,
        Dictionary<string, string> headers, byte[] body)
    {
        // 响应头一旦发给客户端就不可再补 502（会污染转发流）——断连收口，仅记日志。
        bool headerSent = false;
        try
        {
            using var msg = new HttpRequestMessage(new HttpMethod(method), target);
            if (body.Length > 0)
            {
                msg.Content = new ByteArrayContent(body);
                if (headers.TryGetValue("Content-Type", out var ct))
                {
                    msg.Content.Headers.ContentType = System.Net.Http.Headers.MediaTypeHeaderValue.Parse(ct);
                }
            }

            foreach (var kv in headers)
            {
                if (kv.Key is "Host" or "Proxy-Connection" or "Content-Length" or "Connection")
                {
                    continue;
                }

                msg.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
            }

            using var resp = await SharedUpstream.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, CancellationToken.None);
            var sb = new StringBuilder();
            sb.Append($"HTTP/1.1 {(int)resp.StatusCode} {resp.ReasonPhrase}\r\n");
            foreach (var h in resp.Headers)
            {
                sb.Append($"{h.Key}: {string.Join(", ", h.Value)}\r\n");
            }

            if (resp.Content.Headers != null)
            {
                foreach (var h in resp.Content.Headers)
                {
                    sb.Append($"{h.Key}: {string.Join(", ", h.Value)}\r\n");
                }
            }

            sb.Append("\r\n");
            var headerBytes = Encoding.ASCII.GetBytes(sb.ToString());
            await clientStream.WriteAsync(headerBytes, CancellationToken.None);
            headerSent = true;
            if (resp.Content != null)
            {
                using var rs = await resp.Content.ReadAsStreamAsync(CancellationToken.None);
                // O55: 边读边转（ReadBufferSize 滚动缓冲），不再整段缓冲——行为等价，峰值内存 O(buffer)。
                await rs.CopyToAsync(clientStream, ReadBufferSize, CancellationToken.None);
            }

            await clientStream.FlushAsync(CancellationToken.None);
        }
        catch (Exception ex)
        {
            LogService.Error($"WS MITM 正向转发失败 {method} {target}: {ex.Message}");
            if (!headerSent)
            {
                try
                {
                    var r = Encoding.ASCII.GetBytes("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
                    await clientStream.WriteAsync(r, CancellationToken.None);
                }
                catch
                {
                    // client gone — nothing to reply to
                }
            }
        }
    }

    private async Task HandleWsMitmAsync(Stream clientStream, string target,
        Dictionary<string, string> headers)
    {
        ClientWebSocket? upstreamWs = null;
        string connId = Guid.NewGuid().ToString("N");
        string? key = headers.TryGetValue("Sec-WebSocket-Key", out var k) ? k : null;
        if (string.IsNullOrEmpty(key))
        {
            return;
        }

        bool handshakeSent = false;
        try
        {
            // 先连上游再回 101：上游不可达时回 502，而不是发完 101 再掐断（假升级）。
            upstreamWs = new ClientWebSocket();
            upstreamWs.Options.RemoteCertificateValidationCallback = (_, _, _, _) => true;
            var offered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (headers.TryGetValue("Sec-WebSocket-Protocol", out var sp) && !string.IsNullOrWhiteSpace(sp))
            {
                foreach (var part in sp.Split(','))
                {
                    var name = part.Trim();
                    if (name.Length > 0 && offered.Add(name))
                    {
                        try { upstreamWs.Options.AddSubProtocol(name); } catch (ArgumentException) { }
                    }
                }
            }

            if (offered.Count == 0)
            {
                // 对端（Agent /ws）恒回显 jsonrpc；报价对上游总是安全的（RFC6455 允许不选中）。
                offered.Add("jsonrpc");
                upstreamWs.Options.AddSubProtocol("jsonrpc");
            }

            await upstreamWs.ConnectAsync(BuildWsUri(target, headers), CancellationToken.None);
            LogService.Info($"WS MITM 上游已连接 ({connId}) uri={BuildWsUri(target, headers)}");

            // 完成服务端握手（accept 按客户端自己的 key 计算，与上游独立握手无关）
            var accept = ComputeAccept(key);
            var handshake = new StringBuilder();
            handshake.Append("HTTP/1.1 101 Switching Protocols\r\n");
            handshake.Append("Upgrade: websocket\r\n");
            handshake.Append("Connection: Upgrade\r\n");
            handshake.Append($"Sec-WebSocket-Accept: {accept}\r\n\r\n");
            var hb = Encoding.ASCII.GetBytes(handshake.ToString());
            await clientStream.WriteAsync(hb, CancellationToken.None);
            handshakeSent = true;
            _active[connId] = new ActiveWs { Upstream = upstreamWs, Client = clientStream };

            var ct = CancellationToken.None;
            var t1 = RelayClientToUpstream(connId, clientStream, upstreamWs, ct);
            var t2 = RelayUpstreamToClient(connId, clientStream, upstreamWs, ct);
            await Task.WhenAny(t1, t2);
        }
        catch (Exception ex)
        {
            LogService.Error($"WS MITM 中继错误 ({connId})", ex);
            if (!handshakeSent)
            {
                try
                {
                    var r = Encoding.ASCII.GetBytes("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
                    await clientStream.WriteAsync(r, CancellationToken.None);
                }
                catch
                {
                    // client gone — nothing to reply to
                }
            }
        }
        finally
        {
            _active.TryRemove(connId, out _);
            try
            {
                if (upstreamWs?.State == WebSocketState.Open)
                {
                    await upstreamWs.CloseAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None);
                }

                upstreamWs?.Dispose();
            }
            catch
            {
            }
        }
    }

    /// <summary>客户端可能以 http(s):// 或 origin-form（/path）给出绝对目标；统一归一为 ws(s)://，
    /// 否则 ClientWebSocket.ConnectAsync 抛 ArgumentException（2026-10-16 冒烟发现的既有缺陷）。</summary>
    private static Uri BuildWsUri(string target, Dictionary<string, string> headers)
    {
        if (target.StartsWith("/", StringComparison.Ordinal))
        {
            string host = headers.TryGetValue("Host", out var h) && !string.IsNullOrWhiteSpace(h)
                ? h
                : $"{LocalHost}:{DefaultAgentPort}";
            target = $"ws://{host}{target}";
        }

        if (!Uri.TryCreate(target, UriKind.Absolute, out var uri))
        {
            throw new ArgumentException($"无法解析 WS 上游目标: {target}");
        }

        if (uri.Scheme == "http")
        {
            return new UriBuilder(uri) { Scheme = "ws" }.Uri;
        }

        if (uri.Scheme == "https")
        {
            return new UriBuilder(uri) { Scheme = "wss" }.Uri;
        }

        return uri;
    }

    private async Task RelayClientToUpstream(string connId, Stream client, ClientWebSocket upstream, CancellationToken ct)
    {
        try
        {
            while (_running && client.CanRead)
            {
                var (opcode, data) = await MiniWsServer.ReadFrameAsync(client, ct);
                LogService.Debug($"WS MITM t1 读到客户端帧 ({connId}) op={opcode} len={data.Length}");
                if (opcode == 0x8)
                {
                    return;
                }

                var msgType = opcode == 0x2 ? WebSocketMessageType.Binary : WebSocketMessageType.Text;
                byte[]? outData = data;
                if (_holdFrames)
                {
                    outData = await HoldAsync(connId, "sent", msgType, data, ct);
                    if (outData == null)
                    {
                        continue;
                    }
                }

                outData = ApplyFrameRules("sent", outData);
                if (upstream.State == WebSocketState.Open)
                {
                    await upstream.SendAsync(new ArraySegment<byte>(outData), msgType, true, ct);
                    LogService.Debug($"WS MITM t1 已上送 ({connId}) len={outData.Length}");
                }
            }
        }
        catch (EndOfStreamException)
        {
            // 客户端正常/突断收尾——非错误
            LogService.Info($"WS MITM client 连接结束 ({connId})");
        }
        catch (Exception ex)
        {
            // 中继断点必须留痕（原静默吞掉，2026-10-16 排查 WS 帧 recv=0 全靠补日志）
            LogService.Error($"WS MITM client->upstream 中继异常 ({connId})", ex);
        }
    }

    private async Task RelayUpstreamToClient(string connId, Stream client, ClientWebSocket upstream, CancellationToken ct)
    {
        var buf = new byte[ReadBufferSize];
        try
        {
            while (_running && upstream.State == WebSocketState.Open)
            {
                using var ms = new MemoryStream();
                WebSocketReceiveResult res;
                do
                {
                    res = await upstream.ReceiveAsync(new ArraySegment<byte>(buf), ct);
                    if (res.MessageType == WebSocketMessageType.Close)
                    {
                        return;
                    }

                    ms.Write(buf, 0, res.Count);
                }
                while (!res.EndOfMessage);

                byte[] data = ms.ToArray();
                LogService.Debug($"WS MITM t2 收到上游帧 ({connId}) len={data.Length} type={res.MessageType}");
                byte[]? outData = data;
                if (_holdFrames)
                {
                    outData = await HoldAsync(connId, "received", res.MessageType, data, ct);
                    if (outData == null)
                    {
                        continue;
                    }
                }

                outData = ApplyFrameRules("received", outData);
                if (client.CanWrite)
                {
                    await MiniWsServer.WriteFrameAsync(client, res.MessageType == WebSocketMessageType.Binary ? 0x2 : 0x1, outData, ct);
                    LogService.Debug($"WS MITM t2 已写回客户端 ({connId}) len={outData?.Length ?? 0}");
                }
            }
        }
        catch (WebSocketException)
        {
            // 上游/客户端任一侧正常断开
            LogService.Info($"WS MITM upstream/client 连接结束 ({connId})");
        }
        catch (Exception ex)
        {
            LogService.Error($"WS MITM upstream->client 中继异常 ({connId})", ex);
        }
    }

    private async Task<byte[]?> HoldAsync(string connId, string dir, WebSocketMessageType op, byte[] data, CancellationToken ct)
    {
        // Stop 只会清空并释放"当时已挂起"的帧；在途中继续体可能在此后又读到新帧并重新挂入
        // （2026-10-17 D 场景实测 Stop 后 held=1）。已停止则直接放行，不再挂起。
        if (!_running)
        {
            return data;
        }

        // O69 单帧闸：超大帧不挂起，直接放行（挂起会把它长期留在 _held 里）。
        if (data.Length > Constants.MaxWsFrameBytes)
        {
            LogService.Debug($"WS MITM 帧超上限不挂起: {data.Length}B > {Constants.MaxWsFrameBytes}B");
            return data;
        }

        long id = Interlocked.Increment(ref _frameId);
        var held = new HeldFrame
        {
            Id = id,
            ConnId = connId,
            Dir = dir,
            Opcode = op == WebSocketMessageType.Binary ? 2 : 1,
            Data = data,
            Tcs = new TaskCompletionSource<FrameDecision>(),
        };
        // O69 总量闸：超上限按最旧优先自动放行（与 O52 丢最早帧同口径），并回显 heldTruncated。
        // 遵守重入陷阱：锁内只做集合操作并快照被淘汰项，TrySetResult 一律锁外调用。
        List<HeldFrame>? evicted = null;
        lock (_gate)
        {
            if (_held.Count >= Constants.MaxHeldFrames)
            {
                int need = _held.Count - Constants.MaxHeldFrames + 1;
                evicted = _held.GetRange(0, need);
                _held.RemoveRange(0, need);
                _heldDropped += evicted.Count;
            }

            _held.Add(held);
        }

        if (evicted != null)
        {
            foreach (var e in evicted)
            {
                e.Tcs.TrySetResult(new FrameDecision { Data = e.Data });
            }
        }

        FrameDecision decision;
        try
        {
            decision = await held.Tcs.Task.WaitAsync(WsDecisionTimeout, ct);
        }
        catch
        {
            decision = new FrameDecision { Data = data };
        }

        lock (_gate)
        {
            _held.Remove(held);
        }

        return decision.Drop ? null : (decision.Data ?? data);
    }

    private static string ComputeAccept(string key)
    {
        const string guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        using var sha = SHA1.Create();
        var hash = sha.ComputeHash(Encoding.ASCII.GetBytes(key + guid));
        return Convert.ToBase64String(hash);
    }

    private byte[] ApplyFrameRules(string dir, byte[] data)
    {
        List<FrameRule> rules;
        lock (_gate)
        {
            if (_frameRules.Count == 0)
            {
                return data;
            }

            rules = _frameRules.Where(r => r.Dir == "both" || r.Dir == dir).ToList();
        }

        if (rules.Count == 0)
        {
            return data;
        }

        string text = Encoding.UTF8.GetString(data);
        foreach (var rule in rules)
        {
            if (rule.Find.Length == 0)
            {
                continue;
            }

            text = rule.IsRegex
                ? Regex.Replace(text, rule.Find, rule.Replace)
                : text.Replace(rule.Find, rule.Replace, StringComparison.OrdinalIgnoreCase);
        }

        return Encoding.UTF8.GetBytes(text);
    }

    public object FrameRuleAdd(JsonNode? args)
    {
        string find = args?["find"]?.GetValue<string>() ?? "";
        if (find.Length == 0)
        {
            throw new ArgumentException("find 不能为空");
        }

        string dir = (args?["dir"]?.GetValue<string>() ?? "both").ToLowerInvariant();
        if (dir is not ("both" or "sent" or "received"))
        {
            throw new ArgumentException("dir 必须是 both/sent/received");
        }

        var rule = new FrameRule
        {
            Id = Interlocked.Increment(ref _nextRuleId),
            Dir = dir,
            Find = find,
            Replace = args?["replace"]?.GetValue<string>() ?? "",
            IsRegex = args?["isRegex"]?.GetValue<bool>() ?? false,
        };
        lock (_gate)
        {
            _frameRules.Add(rule);
        }

        return new { ok = true, id = rule.Id, dir, find = rule.Find, replace = rule.Replace };
    }

    public object FrameRuleList(JsonNode? args)
    {
        lock (_gate)
        {
            return new { ok = true, count = _frameRules.Count, items = _frameRules.ToArray() };
        }
    }

    public object FrameRuleClear(JsonNode? args)
    {
        lock (_gate)
        {
            int count = _frameRules.Count;
            _frameRules.Clear();
            return new { ok = true, removed = count };
        }
    }

    public async Task<object> InjectFrame(JsonNode? args)
    {
        string connId = args?["connId"]?.GetValue<string>() ?? "";
        string dir = (args?["dir"]?.GetValue<string>() ?? "toUpstream").ToLowerInvariant();
        string payload = args?["payload"]?.GetValue<string>() ?? "";
        if (connId.Length == 0 || payload.Length == 0)
        {
            throw new ArgumentException("connId 与 payload 不能为空");
        }

        if (!_active.TryGetValue(connId, out var active))
        {
            throw RpcException.State($"WS 连接 {connId} 不存在或已关闭", "连接关闭后 connId 会失效，请从 ws.intercept.list 重新获取");
        }

        byte[] bytes = Encoding.UTF8.GetBytes(payload);
        if (dir == "toupstream")
        {
            await active.Upstream.SendAsync(new ArraySegment<byte>(bytes), WebSocketMessageType.Text, true, CancellationToken.None);
        }
        else if (dir == "toclient")
        {
            await MiniWsServer.WriteFrameAsync(active.Client, 0x1, bytes, CancellationToken.None);
        }
        else
        {
            throw new ArgumentException("dir 必须是 toUpstream 或 toClient");
        }

        return new { ok = true, connId, dir, length = bytes.Length };
    }

    // ===== intercept 控制（供 ws.intercept.* 调用） =====

    public object ListIntercepts()
    {
        lock (_gate)
        {
            return new
            {
                enabled = _running,
                held = _held.Count,
                heldDropped = _heldDropped,
                heldTruncated = _heldDropped > 0,
                items = _held.Select(h => new
                {
                    id = h.Id,
                    connId = h.ConnId,
                    dir = h.Dir,
                    opcode = h.Opcode,
                    payload = Encoding.UTF8.GetString(h.Data),
                }).ToList(),
            };
        }
    }

    public object GetIntercept(long id)
    {
        lock (_gate)
        {
            var h = _held.FirstOrDefault(x => x.Id == id);
            if (h == null)
            {
                throw RpcException.NotFound($"未找到被挂起的 WS 帧 {id}", "id");
            }

            return new { id = h.Id, connId = h.ConnId, dir = h.Dir, opcode = h.Opcode, payload = Encoding.UTF8.GetString(h.Data) };
        }
    }

    public object ForwardIntercept(long id, string? payload)
    {
        lock (_gate)
        {
            var h = _held.FirstOrDefault(x => x.Id == id);
            if (h == null)
            {
                throw RpcException.NotFound($"未找到被挂起的 WS 帧 {id}", "id");
            }

            h.Tcs.TrySetResult(new FrameDecision
            {
                Data = payload == null ? h.Data : Encoding.UTF8.GetBytes(payload),
            });
            return new { ok = true, id };
        }
    }

    public object DropIntercept(long id)
    {
        lock (_gate)
        {
            var h = _held.FirstOrDefault(x => x.Id == id);
            if (h == null)
            {
                throw RpcException.NotFound($"未找到被挂起的 WS 帧 {id}", "id");
            }

            h.Tcs.TrySetResult(new FrameDecision { Drop = true });
            return new { ok = true, id };
        }
    }

    private sealed class HeldFrame
    {
        public long Id;
        public string ConnId = "";
        public string Dir = "";
        public int Opcode;
        public byte[] Data = Array.Empty<byte>();
        public TaskCompletionSource<FrameDecision> Tcs = new();
    }

    private sealed class FrameDecision
    {
        public bool Drop;
        public byte[]? Data;
    }

    /// <summary>O57(2026-10-16): 只读缓冲流——读方向内置缓冲（代理请求头逐字节读全部落缓冲内，
    /// 消除每字节一次 syscall；body/CONNECT 隧道/WS 帧后续读取经同一实例，超读字节零丢失、字节保真）；
    /// 写方向直通底层流（零缓冲、零 flush 义务——响应头/帧/隧道字节时序与裸 NetworkStream 完全一致）。
    /// 不用 System.IO.BufferedStream 的原因：其写侧也缓冲，代理"写响应头→等体"的时序依赖 flush 纪律，
    /// 逐点补 flush 易在后续改动中被遗漏引入死等；只读缓冲从结构上消除该风险面。</summary>
    private sealed class ReadBufferedStream : Stream
    {
        private readonly Stream _inner;
        private readonly byte[] _buf;
        private int _pos;
        private int _len;

        public ReadBufferedStream(Stream inner)
        {
            _inner = inner;
            _buf = new byte[ReadBufferSize];
        }

        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => _inner.CanWrite;
        public override long Length => _inner.Length;
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        private bool HasBuffered => _pos < _len;

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (HasBuffered)
            {
                int n = Math.Min(count, _len - _pos);
                Array.Copy(_buf, _pos, buffer, offset, n);
                _pos += n;
                return n;
            }

            if (count >= _buf.Length)
            {
                return _inner.Read(buffer, offset, count);
            }

            int filled = _inner.Read(_buf, 0, _buf.Length);
            if (filled <= 0)
            {
                return 0;
            }

            int take = Math.Min(count, filled);
            Array.Copy(_buf, 0, buffer, offset, take);
            _pos = take;
            _len = filled;
            return take;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (HasBuffered)
            {
                int n = Math.Min(buffer.Length, _len - _pos);
                new ReadOnlyMemory<byte>(_buf, _pos, n).CopyTo(buffer);
                _pos += n;
                return ValueTask.FromResult(n);
            }

            if (buffer.Length >= _buf.Length)
            {
                return _inner.ReadAsync(buffer, cancellationToken);
            }

            return ReadIntoBufferAsync(buffer, cancellationToken);
        }

        private async ValueTask<int> ReadIntoBufferAsync(Memory<byte> buffer, CancellationToken ct)
        {
            int filled = await _inner.ReadAsync(_buf.AsMemory(0, _buf.Length), ct).ConfigureAwait(false);
            if (filled <= 0)
            {
                return 0;
            }

            int take = Math.Min(buffer.Length, filled);
            _buf.AsMemory(0, take).CopyTo(buffer);
            _pos = take;
            _len = filled;
            return take;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        }

        public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            => _inner.WriteAsync(buffer, cancellationToken);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => _inner.WriteAsync(buffer, offset, count, cancellationToken);
        public override void Flush() => _inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private static async Task SetCefProxyAsync(int port, bool ignoreCert)
    {
        try
        {
            RequestCaptureHandler.IgnoreCertErrors = ignoreCert;
            var dict = port == 0
                ? new Dictionary<string, object> { ["mode"] = "direct" }
                : new Dictionary<string, object>
                {
                    ["mode"] = "fixed_servers",
                    ["server"] = $"http://127.0.0.1:{port}",
                    // Chromium 默认绕过 loopback；不覆盖的话ws://127.0.0.1 的流量到不了本代理。
                    ["bypass"] = "<-loopback>",
                };
            // O28: await CEF STA 泵完成偏好写入（ConfigureAwait(false) 防上下文回压），不阻塞调用线程。
            await CefHost.Instance.RunOnCefThreadAsync(() =>
            {
                try
                {
                    var ctx = CefSharp.Cef.GetGlobalRequestContext();
                    ctx.SetPreference("proxy", dict, out _);
                }
                catch
                {
                }

                return 0;
            }).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            LogService.Error("WS MITM 设置 CEF 代理失败", ex);
        }
    }

    public void Dispose()
    {
        Stop();
    }
}
