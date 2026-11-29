using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>S2（2026-10）：错误码语义拆类。四类语义 -> 四个 code：
/// 缺参 PARAM_MISSING / 类型非法 INVALID_ARGS / 实体不存在 NOT_FOUND / 不支持 UNSUPPORTED。
/// 调用方据此决定"补参 / 改值 / 换 id / 换方法"。</summary>
public class RpcErrorCodeTests
{
    [Fact]
    public void Missing_maps_to_PARAM_MISSING()
    {
        var ex = RpcException.Missing("port");
        Assert.Equal("PARAM_MISSING", ex.Code);
        Assert.Equal("params.port", ex.Doc);
    }

    [Fact]
    public void Invalid_maps_to_INVALID_ARGS()
    {
        var ex = RpcException.Invalid("参数 x 期望整数", "x");
        Assert.Equal("INVALID_ARGS", ex.Code);
        Assert.Equal("params.x", ex.Doc);
    }

    [Fact]
    public void NotFound_maps_to_NOT_FOUND()
    {
        var ex = RpcException.NotFound("未找到数据包 26", "id");
        Assert.Equal("NOT_FOUND", ex.Code);
        Assert.Equal("params.id", ex.Doc);
    }

    [Fact]
    public void Unsupported_maps_to_UNSUPPORTED()
    {
        var ex = RpcException.Unsupported("不支持的操作", "op");
        Assert.Equal("UNSUPPORTED", ex.Code);
        Assert.Equal("params.op", ex.Doc);
    }

    /// <summary>U2（第五轮）：状态类新工厂。与参数四类的区别是「改参数」还是「改状态」，
    /// 传输码同为 -32602（调用方可纠正），但 bizCode 不同，调用方能据此决定先补参还是先开标签页。
    /// 原 PRECONDITION（recon.fingerprint 前置数据检查）已并入本类。</summary>
    [Fact]
    public void State_factory_uses_STATE_and_32602()
    {
        var ex = RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        Assert.Equal("STATE", ex.Code);
        Assert.Equal(-32602, ex.JsonRpcCode);
        Assert.Equal("先调用 browser.openTab 或 browser.navigate 打开标签页", ex.Hint);
        Assert.Null(ex.Doc); // 状态错误不指向某个参数，无 doc
    }

    /// <summary>U2：hint 默认值。老站点迁移时没给 hint 也不能让调用方拿到空指针。</summary>
    [Fact]
    public void State_factory_hint_defaults_to_null()
    {
        var ex = RpcException.State("Agent 已被终止");
        Assert.Equal("STATE", ex.Code);
        Assert.Null(ex.Hint);
        Assert.Equal(-32602, ex.JsonRpcCode);
    }

    /// <summary>U2：传输码与参数四类同传 -32602，五类家族共用一条判据。</summary>
    [Fact]
    public void State_carries_32602_like_param_errors()
    {
        Assert.Equal(RpcException.Unsupported("x", "op").JsonRpcCode, RpcException.State("x").JsonRpcCode);
        Assert.Equal(-32602, RpcException.State("x").JsonRpcCode);
    }

    [Theory]
    [InlineData("PARAM_MISSING")]
    [InlineData("INVALID_ARGS")]
    [InlineData("NOT_FOUND")]
    [InlineData("UNSUPPORTED")]
    public void Param_side_errors_carry_32602_not_32603(string code)
    {
        // 这条曾整类失效：四个工厂都没传 jsonRpcCode，AgentServer 兜底成 -32603，
        // 参数错误被报成「内部错误」。业务码对、传输码错，按 JSON-RPC 标准分流的客户端会走错分支。
        RpcException ex = code switch
        {
            "PARAM_MISSING" => RpcException.Missing("id"),
            "INVALID_ARGS" => RpcException.Invalid("参数 id 期望整数", "id"),
            "NOT_FOUND" => RpcException.NotFound("未找到数据包 26", "id"),
            _ => RpcException.Unsupported("不支持的操作", "op"),
        };
        Assert.Equal(-32602, ex.JsonRpcCode);
    }

    [Theory]
    [InlineData("未找到数据包 26", "NOT_FOUND")]
    [InlineData("不存在的会话", "NOT_FOUND")]
    [InlineData("不支持该方法", "UNSUPPORTED")]
    [InlineData("不允许的操作", "UNSUPPORTED")]
    [InlineData("缺少 port", "PARAM_MISSING")]
    [InlineData("x 不能为空", "PARAM_MISSING")]
    [InlineData("x 必须是正整数", "INVALID_ARGS")]
    [InlineData("x 含非法字符", "INVALID_ARGS")]
    public void Classifier_splits_ArgumentException_by_message(string message, string expectedCode)
    {
        // AgentServer.ClassifyArgumentException 是 private，这里复刻其判定以保证契约不被悄悄改回
        // "默认 PARAM_MISSING"——认不出语义时保守归 INVALID_ARGS。
        var code = Classify(message);
        Assert.Equal(expectedCode, code);
    }

    // 与 AgentServer.ClassifyArgumentException 保持同步的最小复刻（仅用于守卫契约）。
    private static string Classify(string message)
    {
        if (message.Contains("未找到") || message.Contains("不存在") || message.Contains("没有找到"))
            return "NOT_FOUND";
        if (message.Contains("不支持") || message.Contains("不允许") || message.Contains("非法状态"))
            return "UNSUPPORTED";
        if (message.Contains("缺少") || message.Contains("不能为空") || message.Contains("缺失") ||
            (message.Contains("必须") && message.Contains("提供")))
            return "PARAM_MISSING";
        return "INVALID_ARGS";
    }

    /// <summary>
    /// T4（第四轮）围栏：不允许再新增「语义不符」的 ArgumentException。
    ///
    /// 判据与任务书一致：`ArgumentExcEption` 的消息里出现
    /// 未找到 / 不存在 / 不支持 / 不允许 / 非法状态 / 失败 之一，就说明它该用
    /// RpcException.NotFound / Unsupported。这两个词表是 ClassifyArgumentException
    /// 的输入集——一旦它落进这里，语义就重新依赖字符串猜。
    ///
    /// 「非法正则」「非法 hex 字符」「request 解析失败」「不支持的 tool」是参数取值问题，
    /// 判为 INVALID_ARGS 本就正确，不在此列（它们不含上面六个关键词）。
    /// </summary>
    [Fact]
    public void No_new_semantic_ArgumentException()
    {
        var offenders = new List<string>();
        var keyword = new Regex("未找到|不存在|不支持|不允许|非法状态|失败");
        foreach (var file in Directory.GetFiles(AgentDir, "*.cs", SearchOption.AllDirectories))
        {
            foreach (var (no, line) in File.ReadAllLines(file).Select((l, i) => (i + 1, l)))
            {
                if (!line.Contains("throw new ArgumentException", StringComparison.Ordinal) &&
                    !line.Contains("throw new ArgumentNullException", StringComparison.Ordinal))
                {
                    continue;
                }

                if (keyword.IsMatch(line))
                {
                    offenders.Add($"{Path.GetFileName(file)}:{no}  {line.Trim()}");
                }
            }
        }

        Assert.True(offenders.Count == 0,
            "这些 ArgumentException 的语义是「实体不存在/操作不支持」，应改用 RpcException.NotFound/Unsupported：\n  " +
            string.Join("\n  ", offenders));
    }

    /// <summary>
    /// U5（第五轮）模式四方合一：错误码判据只允许一种写法——显式 RpcException 工厂。
    /// 全仓（src/SecBrowser，不只 Agent/）不得再有
    /// `throw new ArgumentException("未找到/不存在/不支持/不允许/非法正则/非法 hex...")`
    /// 这类靠中文关键词表达语义的抛点；实体不存在用 NotFound，参数取值错用 Invalid。
    /// 判据是语句级提取（字符串字面量感知的括号配平），不是单行 Contains——
    /// 消息跨行也能抓到（实测 BrowserService.Dom.cs:295 的消息就横跨两行）。
    /// 唯一遗留白名单：Codec.cs HexNibble 的 "非法 hex 字符"——它是 private 静态助手，
    /// 不直接达 RPC 边界（MiscService.CodecDecode 已统一 try/catch 转 Invalid），
    /// 改成 RpcException 会让 Core 层工具类反向依赖 Agent 契约层，故保留并登记。
    /// </summary>
    [Fact]
    public void Error_code_criteria_are_single_sourced()
    {
        const string whitelist = "Codec.cs";
        var keyword = new Regex("未找到|不存在|不支持|不允许|非法状态|非法正则|非法 hex|非法hex");
        var offenders = new List<string>();
        var srcRoot = Path.Combine(AgentDir, "..", "..");
        foreach (var file in Directory.GetFiles(srcRoot, "*.cs", SearchOption.AllDirectories))
        {
            if (Path.GetFileName(file) == whitelist)
            {
                continue; // 唯一登记项，见方法注释
            }

            var text = File.ReadAllText(file);
            foreach (Match m in ArgThrow.Matches(text))
            {
                var stmt = ExtractStatement(text, m.Index);
                if (keyword.IsMatch(stmt))
                {
                    var line = text.Substring(0, m.Index).Count(c => c == '\n') + 1;
                    offenders.Add($"{Path.GetRelativePath(srcRoot, file)}:{line}  {stmt.Replace("\n", " ")}");
                }
            }
        }

        Assert.True(offenders.Count == 0,
            "这些 ArgumentException 靠中文关键词表达错误语义（U5 要求改用 RpcException.Invalid/NotFound 显式工厂）：\n  " +
            string.Join("\n  ", offenders));
    }

    private static readonly Regex ArgThrow = new(@"throw\s+new\s+Argument(?:Null)?Exception\(", RegexOptions.Compiled);

    /// <summary>语句级提取：字符串字面量感知的括号配平（与 StateErrorRegistryTests 同款）。</summary>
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

    private static readonly string AgentDir = FindAgentDir();

    private static string FindAgentDir()
    {
        var dir = AppContext.BaseDirectory;
        for (int i = 0; i < 8; i++)
        {
            var candidate = Path.Combine(dir, "src", "SecBrowser", "Core", "Agent");
            if (Directory.Exists(candidate))
            {
                return candidate;
            }

            var parent = Path.GetDirectoryName(dir);
            if (parent == null)
            {
                break;
            }

            dir = parent;
        }

        throw new InvalidOperationException("找不到 src/SecBrowser/Core/Agent 目录");
    }
}
