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

internal sealed class SourceService
{
    /// <summary>C 阶层：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal SourceService(AgentActions owner) => Owner = new AgentContext(owner);

    private static object SourceNodeToJson(SourceNode node, bool includeContent = false)
    {
        var children = node.IsFolder
            ? node.Children.Select(c => SourceNodeToJson(c, includeContent)).ToList()
            : new List<object>();
        return new
        {
            name = node.Name,
            path = node.Path,
            isFolder = node.IsFolder,
            content = includeContent && !node.IsFolder ? node.Content : null,
            children,
        };
    }

    public object SourceTree()
    {
        return new
        {
            roots = Owner._sources.GetRoots().Select(r => SourceNodeToJson(r, includeContent: false)).ToList(),
        };
    }

    public object SourceReadFile(JsonNode? args)
    {
        string path = new RpcArgs(args).RequireString("path");
        string? content = Owner._sources.ReadFile(path);
        if (content == null)
        {
            throw RpcException.NotFound(
                $"未找到源码文件 {path}。请 navigate 让页面产生请求（源码来自捕获 HTTP 响应体），再 source.tree 查看可用路径", "path");
        }

        // O77: 单趟扫描统计行数（等价 Replace("\r\n","\n").Split('\n').Length），不再整文件拷贝+行数组
        int total = CountLinesNormalized(content);
        int start = Math.Clamp((new RpcArgs(args).NullableInt("start") ?? (1)), 1, Math.Max(1, total));
        int end = (new RpcArgs(args).NullableInt("end") ?? (total));
        if (end < start)
        {
            end = start;
        }

        end = Math.Min(end, total);

        // 2.3 省 token：启用节流时默认最多返回 50 行（可被 maxLines 覆盖）。
        int maxLines = (new RpcArgs(args).NullableInt("maxLines") ?? ((Economy.Enabled ? 50 : 0)));
        if (maxLines > 0 && end - start + 1 > maxLines)
        {
            end = start + maxLines - 1;
        }

        return new
        {
            path,
            start,
            end,
            totalLines = total,
            truncated = start > 1 || end < total,
            content = ExtractLines(content, start, end),
        };
    }

    /// <summary>O77: 行数统计（仅 "\r\n"/"\n" 视为行分隔，孤立 "\r" 属行内容——与旧 Split 语义逐字一致）。</summary>
    private static int CountLinesNormalized(string text)
    {
        int count = 1;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c == '\n')
            {
                count++;
            }
            else if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n')
            {
                count++;
                i++;
            }
        }

        return count;
    }

    /// <summary>O77: 抽取 [startLine, endLine]（1 基、闭区间）并按 "\n" 连接——只物化需要区段，不再生成全量行数组。</summary>
    private static string ExtractLines(string text, int startLine, int endLine)
    {
        var sb = new StringBuilder();
        int lineNo = 1;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            bool isSeparator = c == '\n' || (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n');
            if (isSeparator)
            {
                if (lineNo >= startLine && lineNo <= endLine)
                {
                    sb.Append('\n');
                }

                lineNo++;
                if (c == '\r')
                {
                    i++; // 跳过 \r\n 的 \n
                }

                if (lineNo > endLine)
                {
                    break;
                }

                continue;
            }

            if (lineNo >= startLine && lineNo <= endLine)
            {
                sb.Append(c);
            }
        }

        // join 语义：最后一行末尾不带换行
        if (sb.Length > 0 && sb[^1] == '\n')
        {
            sb.Length--;
        }

        return sb.ToString();
    }

    public object SourceSearch(JsonNode? args)
    {
        string keyword = (new RpcArgs(args).Str("keyword") ?? (new RpcArgs(args).Str("q")))
                         ?? throw new ArgumentException("缺少 keyword");
        string? ext = new RpcArgs(args).Str("ext");
        var results = Owner._sources.Search(keyword, 200);
        if (!string.IsNullOrEmpty(ext))
        {
            results = results.Where(m => m.Path.EndsWith(ext, StringComparison.OrdinalIgnoreCase)).ToList();
        }
        return new
        {
            keyword,
            count = results.Count,
            results = results.Select(m => new { path = m.Path, index = m.Index, line = m.Line, snippet = m.Snippet }).ToList(),
        };
    }

    public object SourceSearchInFile(JsonNode? args)
    {
        string path = new RpcArgs(args).RequireString("path");
        string keyword = (new RpcArgs(args).Str("keyword") ?? (new RpcArgs(args).Str("q")))
                         ?? throw new ArgumentException("缺少 keyword");
        var results = Owner._sources.SearchInFile(path, keyword);
        return new
        {
            path,
            keyword,
            count = results.Count,
            results = results.Select(m => new { index = m.Index, line = m.Line, snippet = m.Snippet }).ToList(),
        };
    }

    // ===== F1 白盒 请求→源码行 映射 =====

    public object WhiteboxIndex(JsonNode? args)
    {
        string repo = new RpcArgs(args).RequireString("repoPath");
        string lang = (new RpcArgs(args).Str("lang") ?? ("php"));
        bool force = (new RpcArgs(args).NullableBool("force") ?? (false));
        return Owner._whitebox.Index(repo, lang, force);
    }

    public Task<object> WhiteboxIndexAsync(JsonNode? args, CancellationToken ct)
    {
        string repo = new RpcArgs(args).RequireString("repoPath");
        string lang = (new RpcArgs(args).Str("lang") ?? ("php"));
        bool force = (new RpcArgs(args).NullableBool("force") ?? (false));
        return Owner._whitebox.IndexAsync(repo, lang, force, ct);
    }

    public object WhiteboxMap(JsonNode? args)
    {
        string repo = new RpcArgs(args).RequireString("repoPath");
        var req = args?["request"] ?? throw new ArgumentException("缺少 request");
        string method = req["method"]?.GetValue<string>() ?? "GET";
        string url = req["url"]?.GetValue<string>() ?? throw new ArgumentException("缺少 request.url");
        bool force = (new RpcArgs(args).NullableBool("force") ?? (false));
        return Owner._whitebox.Map(repo, method, url, force);
    }

    public Task<object> WhiteboxMapAsync(JsonNode? args, CancellationToken ct)
    {
        string repo = new RpcArgs(args).RequireString("repoPath");
        var req = args?["request"] ?? throw new ArgumentException("缺少 request");
        string method = req["method"]?.GetValue<string>() ?? "GET";
        string url = req["url"]?.GetValue<string>() ?? throw new ArgumentException("缺少 request.url");
        bool force = (new RpcArgs(args).NullableBool("force") ?? (false));
        return Owner._whitebox.MapAsync(repo, method, url, force, ct);
    }

    // ===== F5 盲注自动基线 Diff =====

    internal static void CollectSource(SourceNode node, FingerRules.Input input, ref int budget)
    {
        if (budget <= 0)
        {
            return;
        }

        if (!node.IsFolder)
        {
            if (node.Content != null && budget > 0)
            {
                int take = Math.Min(node.Content.Length, budget);
                input.SourceText += node.Content.Substring(0, take);
                budget -= take;
                input.JsFileNames.Add(node.Name);
            }

            return;
        }

        foreach (var child in node.Children)
        {
            CollectSource(child, input, ref budget);
        }
    }

}
