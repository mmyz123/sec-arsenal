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
/// Part of <c>AgentServer</c>: error envelope, didYouMean/Levenshtein, JSON parse diagnostics.
/// Split out of AgentServer.cs (same partial class -- call sites unchanged).
/// </summary>
public sealed partial class AgentServer : IDisposable
{
    /// <summary>
    /// 2.6 统一错误响应：error.data 固定结构 { code(语义), message, hint, doc, diagnostics }，
    /// 便于 AI/skill 程序化判断与自动修正（如 PARAM_MISSING 带 hint 指明正确参数名）。
    /// </summary>
    /// <summary>未知方法统一构造：didYouMean（Levenshtein 最近 3 个）+ 保持既有 message/jsonRpc 形态。</summary>
    private static RpcException UnknownMethod(string method, int jsonRpcCode, string? doc)
    {
        var names = MethodCatalog.AllMethodNames();
        var candidates = names
            .Select(n => (Name: n, Dist: SuggestDistance(method, n)))
            .Where(x => x.Dist <= Math.Max(6, method.Length / 2))
            .OrderBy(x => x.Dist).ThenBy(x => x.Name.Length)
            .Take(3)
            .Select(x => x.Name)
            .ToArray();
        string hint = candidates.Length > 0
            ? $"相近方法: {string.Join(", ", candidates)}；用 rpc.methods 查看全部支持的方法"
            : "用 rpc.methods 查看全部支持的方法";
        return new RpcException("UNKNOWN_METHOD", $"未知方法: {method}", hint, doc,
            data: new { didYouMean = candidates, deprecatedCode = "PARAM_MISSING" },
            jsonRpcCode: jsonRpcCode);
    }

    private static int SuggestDistance(string method, string candidate)
    {
        int d = Levenshtein(method, candidate);
        int dot = candidate.LastIndexOf('.');
        if (dot >= 0 && dot < candidate.Length - 1)
        {
            d = Math.Min(d, Levenshtein(method, candidate[(dot + 1)..]) + 1);
        }

        return d;
    }

    private static int Levenshtein(string a, string b)
    {
        int n = a.Length;
        int m = b.Length;
        if (n == 0) return m;
        if (m == 0) return n;
        var dp = new int[m + 1];
        for (int j = 0; j <= m; j++) dp[j] = j;
        for (int i = 1; i <= n; i++)
        {
            int prev = dp[0];
            dp[0] = i;
            for (int j = 1; j <= m; j++)
            {
                int tmp = dp[j];
                dp[j] = Math.Min(Math.Min(dp[j] + 1, dp[j - 1] + 1), prev + (a[i - 1] == b[j - 1] ? 0 : 1));
                prev = tmp;
            }
        }

        return dp[m];
    }

    /// <summary>P3：把 JsonException 定位到原始报文字符位置，回显 ±40 字符上下文与疑似原因。</summary>
    private static (string message, object data) BuildJsonParseError(string body, JsonException ex)
    {
        var lines = body.Replace("\r\n", "\n").Split('\n');
        int lineNo = ex.LineNumber.HasValue ? (int)ex.LineNumber.Value : 0;
        if (lineNo < 0 || lineNo >= lines.Length)
        {
            lineNo = Math.Clamp(lineNo, 0, Math.Max(0, lines.Length - 1));
        }

        string line = lines[lineNo];
        long byteCol = ex.BytePositionInLine ?? 0;
        byte[] lineBytes = Encoding.UTF8.GetBytes(line);
        int cut = (int)Math.Min(byteCol, lineBytes.Length);
        string prefix = Encoding.UTF8.GetString(lineBytes, 0, cut);
        int globalPos = 0;
        for (int i = 0; i < lineNo; i++)
        {
            globalPos += lines[i].Length + 1;
        }

        globalPos = Math.Min(globalPos + prefix.Length, body.Length);

        int winStart = Math.Max(0, globalPos - 40);
        int winEnd = Math.Min(body.Length, globalPos + 40);
        string window = body.Substring(winStart, winEnd - winStart);
        int local = globalPos - winStart;
        string before = window.Substring(0, local);
        string tail = window.Substring(local);
        string marked = tail.Length > 0 ? "▶" + tail[0] + "◀" + tail.Substring(1) : "▶EOF◀";

        var suspects = new List<string>();
        if (window.Contains("\\s") || window.Contains("\\d") || window.Contains("\\w") || window.Contains("\\b"))
        {
            suspects.Add("疑似未双重转义的正则元字符 \\s/\\d/\\w/\\b（JSON 字符串内需写成 \\\\s）");
        }

        if (globalPos < body.Length && body[globalPos] == '"')
        {
            suspects.Add("疑似未转义的双引号：字符串被提前闭合（JSON 内需写成 \\\"）");
        }

        if (globalPos < body.Length && body[globalPos] == '\\')
        {
            suspects.Add("疑似孤立反斜杠：\\ 后必须跟合法转义符（\\\\ \\\" \\n 等）");
        }

        if (suspects.Count == 0)
        {
            suspects.Add("检查出错位置附近的引号配对与反斜杠转义");
        }

        string message = $"JSON 解析失败（第 {lineNo + 1} 行第 {prefix.Length + 1} 字符）：{ex.Message}";
        var data = new
        {
            rawMessage = ex.Message,
            line = lineNo + 1,
            column = prefix.Length + 1,
            charPos = globalPos,
            context = before + marked,
            suspects,
            tip = "复杂/含正则的 JS 脚本改用 browser.eval {\"scriptFile\":\"C:/path/script.js\"}，服务端读文件执行，彻底绕开 JSON 转义",
        };
        return (message, data);
    }

    private static string Error(string? id, string message, int jsonRpcCode, string? semanticCode = null, string? hint = null, string? doc = null, object? diagnostics = null, object? data = null)
    {
        // O39: data 序列化出的是一棵全新树，直接收养为 dataObj，省去逐键 DeepClone
        //（语义等价：非对象/ null → 空对象；code/message/hint/doc 仍随后写入覆盖）。
        var dataObj = JsonSerializer.SerializeToNode(data) as JsonObject ?? new JsonObject();

        dataObj["code"] = semanticCode ?? "INTERNAL";
        dataObj["message"] = message;
        if (hint != null)
        {
            dataObj["hint"] = hint;
        }

        if (doc != null)
        {
            dataObj["doc"] = doc;
        }

        if (diagnostics != null)
        {
            dataObj["diagnostics"] = JsonSerializer.SerializeToNode(diagnostics);
        }

        var error = new JsonObject
        {
            ["code"] = jsonRpcCode,
            ["message"] = message,
            ["data"] = dataObj,
        };

        var resp = new JsonObject
        {
            ["jsonrpc"] = "2.0",
            ["id"] = id == null ? null : JsonNode.Parse(id),
            ["error"] = error,
        };
        return resp.ToJsonString();
    }
}
