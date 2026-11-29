using System.Net.WebSockets;
using System.Text;

using static SecBrowser.Core.Constants;

namespace SecBrowser.Core.WsProxy;

/// <summary>
/// 极简 WebSocket 服务端帧编解码：在原始 NetworkStream 上读写（客户端发来的帧是 masked，
/// 服务端发出的帧不 mask）。足以支撑 ws:// MITM 中继（文本/二进制/关闭）。
/// </summary>
internal static class MiniWsServer
{
    public static async Task<(int opcode, byte[] payload)> ReadFrameAsync(Stream stream, CancellationToken ct)
    {
        // 2026-10-17: 头/掩码/负载全异步读。原实现用同步 ReadByte 读头——在异步中继链里
        // 钉住线程池线程等待对端字节，t2(upstream->client) 的 IOCP 续体因此排不到线程，
        // 响应要在客户端断开（t1 同步读返回-1 释放线程）后才被处理（实测 12s 假死）。
        var hdr = new byte[2];
        await ReadExactAsync(stream, hdr, 2, ct).ConfigureAwait(false);

        int opcode = hdr[0] & 0x0F;
        bool masked = (hdr[1] & 0x80) != 0;
        long len = hdr[1] & 0x7F;
        if (len == 126)
        {
            var ext = new byte[2];
            await ReadExactAsync(stream, ext, 2, ct).ConfigureAwait(false);
            len = (ext[0] << 8) | ext[1];
        }
        else if (len == 127)
        {
            var ext = new byte[8];
            await ReadExactAsync(stream, ext, 8, ct).ConfigureAwait(false);
            len = 0;
            for (int i = 0; i < 8; i++)
            {
                len = (len << 8) | ext[i];
            }
        }

        // O68: 帧长闸——对端可声明 2^40 级长度，直接 new byte[len] 会瞬间打爆进程。
        if (len < 0 || len > MaxWsFrameBytes)
        {
            throw new WebSocketException($"WS 帧长 {len} 超过上限 {MaxWsFrameBytes}，已拒绝该连接");
        }

        byte[]? mask = null;
        if (masked)
        {
            mask = new byte[WsMaskLength];
            await ReadExactAsync(stream, mask, WsMaskLength, ct).ConfigureAwait(false);
        }

        var payload = new byte[len];
        await ReadExactAsync(stream, payload, payload.Length, ct).ConfigureAwait(false);

        if (masked && mask != null)
        {
            for (long i = 0; i < len; i++)
            {
                payload[i] ^= mask[i % 4];
            }
        }

        // 仅处理单帧（FIN 强制视为单条消息）
        return (opcode, payload);
    }

    private static async Task ReadExactAsync(Stream s, byte[] buf, int count, CancellationToken ct)
    {
        int off = 0;
        while (off < count)
        {
            int n = await s.ReadAsync(buf.AsMemory(off, count - off), ct).ConfigureAwait(false);
            if (n <= 0)
            {
                throw new EndOfStreamException("WS 读取中断");
            }

            off += n;
        }
    }

    public static async Task WriteFrameAsync(Stream stream, int opcode, byte[] data, CancellationToken ct)
    {
        // O68: 固定栈上大小数组替代 List<byte>+ToArray（每帧少两次分配）
        var header = new byte[10];
        int headerLen;
        header[0] = (byte)(0x80 | (opcode & 0x0F));
        if (data.Length < 126)
        {
            header[1] = (byte)data.Length;
            headerLen = 2;
        }
        else if (data.Length <= ushort.MaxValue)
        {
            header[1] = 126;
            header[2] = (byte)(data.Length >> 8);
            header[3] = (byte)(data.Length & 0xFF);
            headerLen = 4;
        }
        else
        {
            header[1] = 127;
            for (int i = 7; i >= 0; i--)
            {
                header[2 + (7 - i)] = (byte)((long)data.Length >> (8 * i) & 0xFF);
            }

            headerLen = 10;
        }

        await stream.WriteAsync(header.AsMemory(0, headerLen), ct);
        await stream.WriteAsync(data, ct);
        await stream.FlushAsync(ct);
    }
}
