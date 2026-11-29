using System.Text.RegularExpressions;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// U1（第五轮）围栏：手写 `new RpcException(...)` 必须显式声明传输码。
///
/// 为什么必须语句级（括号配平）：30 处漏码站点里多数是跨行语句，行级正则只看
/// `new RpcException(` 那一行，`jsonRpcCode` 出现在后面几行时判据看不见——
/// 于是「行级守卫绿着，调用方拿到 -32603」。第四轮正是靠行级统计漏掉了这 30 处。
///
/// 为什么配平要跳过字符串字面量：消息里出现不配对的 `(`/`)` 会提前截断语句范围，
/// 把后面的 `jsonRpcCode:` 参数划到判定区之外，判成「缺失」甚至漏判。
///
/// 反向验证（必须实测，方法见报告）：临时把任意一处的 `jsonRpcCode: -32602` 删掉
/// → 本测试 FAIL 并打印 文件:行；恢复后通过。
/// </summary>
public class RpcTransportCodeTests
{
    private static readonly string RepoRoot = FindRepoRoot();

    private static string FindRepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        for (int i = 0; i < 8; i++)
        {
            var candidate = Path.Combine(dir, "src", "SecBrowser");
            if (Directory.Exists(candidate))
            {
                return dir;
            }

            var parent = Path.GetDirectoryName(dir);
            if (parent == null)
            {
                break;
            }

            dir = parent;
        }

        throw new InvalidOperationException("找不到 src/SecBrowser 目录");
    }

    /// <summary>语句级提取：从 `new RpcException(` 的 '(' 起配平到对应 ')'，
    /// 跳过字符串字面量与转义。返回整条构造语句（含 `new RpcException(` 本身）。
    /// <paramref name="ctorStart"/> 是正则命中的 `new` 位置。</summary>
    private static string ExtractStatement(string text, int ctorStart)
    {
        int open = text.IndexOf('(', ctorStart);
        if (open < 0)
        {
            return string.Empty;
        }

        int depth = 1;
        bool inStr = false;
        bool esc = false;
        int i = open + 1;
        while (i < text.Length && depth > 0)
        {
            var ch = text[i];
            if (inStr)
            {
                if (esc) { esc = false; }
                else if (ch == '\\') { esc = true; }
                else if (ch == '"') { inStr = false; }
            }
            else if (ch == '"') { inStr = true; }
            else if (ch == '(') { depth++; }
            else if (ch == ')') { depth--; }
            i++;
        }

        return text.Substring(ctorStart, i - ctorStart);
    }

    /// <summary>
    /// 剥离语句里的字符串字面量与字符字面量，只留代码骨架。
    ///
    /// 为什么不能直接 `stmt.Contains("jsonRpcCode")`：消息文本本身可以含这个词
    /// （实测：反向验证注入 `new RpcException("X", "反向验证：不带 jsonRpcCode")`
    /// 就被这种判据放行）。判定必须落在**具名参数位置**上，即字面量之外的
    /// `jsonRpcCode:`。剥掉字面量后该词只可能出现在命名参数处。
    /// </summary>
    private static string StripLiterals(string stmt)
    {
        var sb = new System.Text.StringBuilder(stmt.Length);
        bool inStr = false;
        bool esc = false;
        foreach (var ch in stmt)
        {
            if (inStr)
            {
                if (esc) { esc = false; }
                else if (ch == '\\') { esc = true; }
                else if (ch == '"')
                {
                    inStr = false;
                    sb.Append('"'); // 保留空串占位，避免把相邻标识符粘成一个词
                }

                continue;
            }

            if (ch == '"')
            {
                inStr = true;
                sb.Append('"');
                continue;
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    private static readonly Regex Ctor = new(@"new\s+RpcException\(", RegexOptions.Compiled);

    /// <summary>列出全仓每个手写 RpcException 构造语句的 缺码站点（文件:行）。</summary>
    private static List<string> MissingSites()
    {
        var offenders = new List<string>();
        var srcRoot = Path.Combine(RepoRoot, "src");
        foreach (var file in Directory.GetFiles(srcRoot, "*.cs", SearchOption.AllDirectories))
        {
            var text = File.ReadAllText(file);
            foreach (Match m in Ctor.Matches(text))
            {
                var stmt = ExtractStatement(text, m.Index);
                if (StripLiterals(stmt).Contains("jsonRpcCode", StringComparison.Ordinal))
                {
                    continue;
                }

                var line = text.Substring(0, m.Index).Count(c => c == '\n') + 1;
                var rel = Path.GetRelativePath(RepoRoot, file);
                offenders.Add($"{rel}:{line}");
            }
        }

        return offenders;
    }

    [Fact]
    public void Every_hand_rolled_RpcException_declares_transport_code()
    {
        var offenders = MissingSites();

        Assert.True(offenders.Count == 0,
            "这些 new RpcException(...) 没传 jsonRpcCode：AgentServer 的 `ex.JsonRpcCode ?? -32603` " +
            "会把它们静默兜底成内部错误，调用方按 JSON-RPC 标准分流时会当成 Agent 崩了：\n  " +
            string.Join("\n  ", offenders));
    }

    /// <summary>
    /// 自检：提取器必须是语句级的。
    /// 构造一个跨行样本（`jsonRpcCode` 在第 3 行），断言整段被收进语句范围——
    /// 若有人把守卫改回行级，这条会先失败，而不是让主守卫默默放行。
    /// </summary>
    [Fact]
    public void Extractor_covers_multi_line_construction()
    {
        const string sample = "var e = new RpcException(\n    \"X\",\n    \"msg\",\n    jsonRpcCode: -32602);\n";
        int ctor = sample.IndexOf("new RpcException(", StringComparison.Ordinal);
        var stmt = ExtractStatement(sample, ctor);

        Assert.Contains("jsonRpcCode", stmt);
        Assert.EndsWith(")", stmt);

        // 反向：不带码的跨行样本必须被判为缺码。
        const string bad = "var e = new RpcException(\n    \"X\",\n    \"msg\",\n    \"doc\");\n";
        int ctor2 = bad.IndexOf("new RpcException(", StringComparison.Ordinal);
        Assert.DoesNotContain("jsonRpcCode", ExtractStatement(bad, ctor2));
    }

    /// <summary>
    /// 自检：消息文本里含 `jsonRpcCode` 字样不得被当成「已传码」。
    /// 这是反向验证实测出的漏洞形态——注入样本 `new RpcException("X","…不带 jsonRpcCode")`
    /// 让整段 Contains 判据放行。判定必须落在命名参数位置（字面量之外）。
    /// </summary>
    [Fact]
    public void Key_in_message_text_does_not_count_as_transport_code()
    {
        const string sample = "var e = new RpcException(\"X\", \"反向验证：不带 jsonRpcCode\");\n";
        int ctor = sample.IndexOf("new RpcException(", StringComparison.Ordinal);
        var stmt = ExtractStatement(sample, ctor);

        // 原文含该词，剥掉字面量后必须不含。
        Assert.Contains("jsonRpcCode", stmt);
        Assert.DoesNotContain("jsonRpcCode", StripLiterals(stmt));
    }

    /// <summary>
    /// 自检：字符串里的括号不得提前结束语句。
    /// 若配平不跳字面量，`"(缺括号"` 会让范围在参数表中途断掉，
    /// 后面真正的 `jsonRpcCode:` 被切出判定区——判成缺失（误报）。
    /// </summary>
    [Fact]
    public void Extractor_ignores_parens_inside_string_literals()
    {
        const string sample = "var e = new RpcException(\"X\", \"未找到 (缺括号\", jsonRpcCode: -32602);\n";
        int ctor = sample.IndexOf("new RpcException(", StringComparison.Ordinal);
        var stmt = ExtractStatement(sample, ctor);

        Assert.Contains("jsonRpcCode", stmt);
        Assert.Contains("(缺括号", stmt);
    }
}
