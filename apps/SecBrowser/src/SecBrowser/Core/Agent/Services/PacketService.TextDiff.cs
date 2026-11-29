using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using SecBrowser.Core.Packets;

namespace SecBrowser.Core.Agent;

/// <summary>
/// packet.diffText：对两个已抓包的响应/请求体做行级 LCS diff。
/// 只用于人工比对（如越权/角色差异），不做漏洞判定。
/// </summary>
internal sealed partial class PacketService
{
    public object PacketDiffText(JsonNode? args)
    {
        var a = new RpcArgs(args);
        long idA = a.RequireLong("a");
        long idB = a.RequireLong("b");
        string part = (a.Str("part") ?? "response").ToLowerInvariant();
        int maxLines = a.Int("maxLines", 500);
        if (part != "request" && part != "response")
        {
            throw RpcException.Invalid("part 必须是 request 或 response", "part");
        }

        if (maxLines < 10 || maxLines > 5000)
        {
            throw RpcException.Invalid("maxLines 必须在 10..5000", "maxLines");
        }

        var pa = Owner._packetStore.GetById(idA)
            ?? throw RpcException.NotFound($"数据包 {idA} 不存在", "a");
        var pb = Owner._packetStore.GetById(idB)
            ?? throw RpcException.NotFound($"数据包 {idB} 不存在", "b");

        string textA = part == "response"
            ? DecodeCapturedBody(pa, 500000).body ?? ""
            : pa.RequestBodyText;
        string textB = part == "response"
            ? DecodeCapturedBody(pb, 500000).body ?? ""
            : pb.RequestBodyText;

        var linesA = SplitLines(textA, maxLines);
        var linesB = SplitLines(textB, maxLines);
        var changes = DiffTextLines(linesA.Lines, linesB.Lines);
        return new
        {
            ok = true,
            a = idA,
            b = idB,
            part,
            added = changes.Count(c => c.Op == "+"),
            removed = changes.Count(c => c.Op == "-"),
            truncatedA = linesA.Truncated,
            truncatedB = linesB.Truncated,
            changes = changes.Take(200).Select(c => new { op = c.Op, text = c.Text }).ToArray(),
            hint = "行级 LCS diff；截断后只对保留窗口比对",
        };
    }

    private static (List<string> Lines, bool Truncated) SplitLines(string text, int max)
    {
        string normalized = text.Replace("\r\n", "\n").Replace('\r', '\n');
        string[] all = normalized.Split('\n');
        bool truncated = all.Length > max;
        return (all.Take(max).ToList(), truncated);
    }

    internal sealed record TextChange(string Op, string Text);

    internal static List<TextChange> DiffTextLines(List<string> a, List<string> b)
    {
        int n = a.Count, m = b.Count;
        if ((long)n * m > 250000)
        {
            // 超大输入退化为逐行位置对比，避免 O(n*m) 内存爆炸。
            var fallback = new List<TextChange>();
            int shared = Math.Min(n, m);
            for (int i = 0; i < shared; i++)
            {
                if (a[i] != b[i])
                {
                    fallback.Add(new TextChange("-", a[i]));
                    fallback.Add(new TextChange("+", b[i]));
                }
            }

            for (int i = shared; i < n; i++) fallback.Add(new TextChange("-", a[i]));
            for (int i = shared; i < m; i++) fallback.Add(new TextChange("+", b[i]));
            return fallback;
        }

        var dp = new int[n + 1, m + 1];
        for (int i = n - 1; i >= 0; i--)
        {
            for (int j = m - 1; j >= 0; j--)
            {
                dp[i, j] = a[i] == b[j] ? dp[i + 1, j + 1] + 1 : Math.Max(dp[i + 1, j], dp[i, j + 1]);
            }
        }

        var result = new List<TextChange>();
        int x = 0, y = 0;
        while (x < n && y < m)
        {
            if (a[x] == b[y])
            {
                x++; y++;
            }
            else if (dp[x + 1, y] >= dp[x, y + 1])
            {
                result.Add(new TextChange("-", a[x++]));
            }
            else
            {
                result.Add(new TextChange("+", b[y++]));
            }
        }

        while (x < n) result.Add(new TextChange("-", a[x++]));
        while (y < m) result.Add(new TextChange("+", b[y++]));
        return result;
    }
}
