using SecBrowser.Core.Agent.Rpc;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Logging;
using System.Collections;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using static SecBrowser.Core.Constants;

namespace SecBrowser.Core.Agent;

/// <summary>
/// Part of <c>AgentServer</c>: WebSocket accept/loop.
/// Split out of AgentServer.cs (same partial class -- call sites unchanged).
/// </summary>
public sealed partial class AgentServer : IDisposable
{
    // ===== WebSocket support =====

    private void HandleWebSocket(HttpListenerContext ctx)
    {
        _ = AcceptWebSocketAndLoopAsync(ctx);
    }

    private async Task AcceptWebSocketAndLoopAsync(HttpListenerContext ctx)
    {
        // RFC6455：服务器只能从客户端已报价的子协议里选（或全不选）。
        string? offered = ctx.Request.Headers["Sec-WebSocket-Protocol"];
        string? subProto = null;
        if (!string.IsNullOrWhiteSpace(offered))
        {
            foreach (var part in offered.Split(','))
            {
                if (part.Trim().Equals("jsonrpc", StringComparison.OrdinalIgnoreCase))
                {
                    subProto = "jsonrpc";
                    break;
                }
            }
        }

        HttpListenerWebSocketContext wsCtx;
        try
        {
            // 走 .NET 官方握手：手写101 经 HttpListener 序列化会丢 Connection: Upgrade
            // （restricted header 静默吞掉），严格客户端 ClientWebSocket 因此拒连
            // （2026-10-16 冒烟发现的既有缺陷）。
            wsCtx = await ctx.AcceptWebSocketAsync(subProto).ConfigureAwait(false);
            LogService.Info($"WS 会话已建立 subProto={subProto ?? "(none)"} remote={ctx.Request.RemoteEndPoint}");
        }
        catch (Exception ex)
        {
            LogService.Error("AcceptWebSocketAsync failed", ex);
            try
            {
                ctx.Response.StatusCode = HttpBadRequest;
                ctx.Response.Close();
            }
            catch
            {
                // malformed handshake — connection already gone
            }

            return;
        }

        await WebSocketLoopAsync(wsCtx.WebSocket).ConfigureAwait(false);
    }

    private async Task WebSocketLoopAsync(WebSocket ws)
    {
        // O49(2026-10-16): buffer 提到循环外复用 + BCL WebSocket.ReceiveAsync/SendAsync——
        // 分片/跨读重组与 ping/pong 交给 BCL（原手写解析假设"一读一帧"，帧跨读即被丢弃），
        // 持久 WS 会话不再钉死线程池线程；_cts 注销时优雅退出。
        var buffer = new byte[AgentBufferSize];
        var ms = new MemoryStream();
        const int maxBytes = 8 * 1024 * 1024;
        try
        {
            while (_running && ws.State == WebSocketState.Open)
            {
                ms.SetLength(0);
                WebSocketReceiveResult result;
                do
                {
                    result = await ws.ReceiveAsync(new ArraySegment<byte>(buffer), _cts.Token).ConfigureAwait(false);
                    if (result.MessageType == WebSocketMessageType.Close)
                    {
                        try
                        {
                            await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None).ConfigureAwait(false);
                        }
                        catch
                        {
                            // peer already gone
                        }

                        return;
                    }

                    ms.Write(buffer, 0, result.Count);
                    if (ms.Length > maxBytes)
                    {
                        try
                        {
                            await ws.CloseAsync(WebSocketCloseStatus.MessageTooBig, "message too large", CancellationToken.None).ConfigureAwait(false);
                        }
                        catch
                        {
                        }

                        return;
                    }
                } while (!result.EndOfMessage);

                if (result.MessageType != WebSocketMessageType.Text)
                {
                    continue; // binary frames are not part of the JSON-RPC contract
                }

                string text = Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
                LogService.Debug($"WS 收到消息 len={text.Length} type={result.MessageType}");
                var swDisp = System.Diagnostics.Stopwatch.StartNew();
                string resultJson = await DispatchJsonRpcAsync(text).ConfigureAwait(false);
                swDisp.Stop();
                LogService.Debug($"WS 派发完成 {swDisp.ElapsedMilliseconds}ms len={resultJson.Length}");
                var outBytes = Encoding.UTF8.GetBytes(resultJson);
                await ws.SendAsync(new ArraySegment<byte>(outBytes), WebSocketMessageType.Text, true, _cts.Token).ConfigureAwait(false);
                LogService.Debug($"WS 响应已发送 len={outBytes.Length}");
            }
        }
        catch (OperationCanceledException)
        {
            // agent shutting down
        }
        catch (WebSocketException)
        {
            // client disconnected mid-frame
        }
        catch (Exception ex)
        {
            LogService.Error("WebSocket loop error", ex);
        }
        finally
        {
            try
            {
                ws.Dispose();
            }
            catch
            {
            }
        }
    }
}
