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

internal sealed partial class BrowserService
{
    private static async Task<string?> TryQueryCnameAsync(string host, CancellationToken ct)
    {
        try
        {
            foreach (var server in GetSystemDnsServers())
            {
                ct.ThrowIfCancellationRequested();
                var cname = await QueryCnameOnceAsync(server, host, ct).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(cname))
                {
                    return cname;
                }
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogService.Warn($"CNAME 查询跳过: {ex.Message}");
        }

        return null;
    }

    private static List<System.Net.IPAddress> GetSystemDnsServers()
    {
        var list = new List<System.Net.IPAddress>();
        try
        {
            foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up)
                {
                    continue;
                }

                foreach (var dns in nic.GetIPProperties().DnsAddresses)
                {
                    if (dns.AddressFamily == AddressFamily.InterNetwork && !list.Contains(dns))
                    {
                        list.Add(dns);
                    }
                }

                if (list.Count > 0)
                {
                    break;
                }
            }
        }
        catch (Exception ex)
        {
            LogService.Warn($"DNS 服务器枚举跳过: {ex.Message}");
        }

        return list.Take(2).ToList();
    }

    private static async Task<string?> QueryCnameOnceAsync(System.Net.IPAddress server, string host, CancellationToken ct)
    {
        using var udp = new UdpClient();
        var query = BuildCnameQuery(host, out int qid);
        var ep = new System.Net.IPEndPoint(server, 53);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(800);
        try
        {
            await udp.SendAsync(query, query.Length, ep).ConfigureAwait(false);
            var resp = await udp.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
            return ParseCnameResponse(resp.Buffer, qid);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static byte[] BuildCnameQuery(string host, out int qid)
    {
        qid = Random.Shared.Next(1, 65535);
        using var ms = new MemoryStream();
        void W16(int v)
        {
            ms.WriteByte((byte)(v >> 8));
            ms.WriteByte((byte)(v & 0xFF));
        }

        W16(qid);
        W16(0x0100); // RD=1
        W16(1);      // QDCOUNT
        W16(0);      // ANCOUNT
        W16(0);      // NSCOUNT
        W16(0);      // ARCOUNT
        foreach (var label in host.TrimEnd('.').Split('.'))
        {
            var b = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)b.Length);
            ms.Write(b, 0, b.Length);
        }

        ms.WriteByte(0);
        W16(5); // QTYPE=CNAME
        W16(1); // QCLASS=IN
        return ms.ToArray();
    }

    private static string? ParseCnameResponse(byte[] buf, int qid)
    {
        if (buf.Length < 12)
        {
            return null;
        }

        int id = (buf[0] << 8) | buf[1];
        if (id != qid)
        {
            return null;
        }

        int flags = (buf[2] << 8) | buf[3];
        if ((flags & 0x000F) != 0)
        {
            return null;
        }

        int qd = (buf[4] << 8) | buf[5];
        int an = (buf[6] << 8) | buf[7];
        int pos = 12;
        for (int i = 0; i < qd && pos < buf.Length; i++)
        {
            pos = SkipDnsName(buf, pos);
            pos += 4;
        }

        for (int i = 0; i < an && pos + 10 <= buf.Length; i++)
        {
            pos = SkipDnsName(buf, pos);
            if (pos + 10 > buf.Length)
            {
                return null;
            }

            int type = (buf[pos] << 8) | buf[pos + 1];
            int rdlen = (buf[pos + 8] << 8) | buf[pos + 9];
            pos += 10;
            if (pos + rdlen > buf.Length)
            {
                return null;
            }

            if (type == 5)
            {
                var name = ReadDnsName(buf, pos);
                return string.IsNullOrEmpty(name) ? null : name;
            }

            pos += rdlen;
        }

        return null;
    }

    private static int SkipDnsName(byte[] buf, int pos)
    {
        while (pos < buf.Length)
        {
            int len = buf[pos];
            if (len == 0)
            {
                return pos + 1;
            }

            if ((len & 0xC0) == 0xC0)
            {
                return pos + 2;
            }

            pos += 1 + len;
        }

        return pos;
    }

    private static string? ReadDnsName(byte[] buf, int start)
    {
        var labels = new List<string>();
        int pos = start;
        int jumps = 0;
        while (pos < buf.Length && jumps <= 10 && labels.Count <= 64)
        {
            int len = buf[pos];
            if (len == 0)
            {
                break;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= buf.Length)
                {
                    return null;
                }

                pos = ((len & 0x3F) << 8) | buf[pos + 1];
                jumps++;
                continue;
            }

            if ((len & 0xC0) != 0 || pos + 1 + len > buf.Length)
            {
                return null;
            }

            labels.Add(Encoding.ASCII.GetString(buf, pos + 1, len));
            pos += 1 + len;
        }

        return labels.Count == 0 ? null : string.Join('.', labels);
    }

    // 2.5 指数退避 + 抖动：基值 250ms，封顶 8s。attempt 从 1 起
}
