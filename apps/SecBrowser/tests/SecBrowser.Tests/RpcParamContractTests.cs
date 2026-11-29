using System.IO;
using System.Text.RegularExpressions;
using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// 参数级契约：MethodCatalog 的 ParamSpec 是 agent 经 rpc.methodSchema 发现能力的唯一来源。
/// 声明一个代码从不读取的参数，等于让 agent「按 schema 传了、被静默忽略、还收到 ok:true」——
/// 与"类型错时报 -32603"相反，这类错误没有任何症状。
///
/// 方法名级一致性已由 RpcContractTests 覆盖，本类只补参数级。判据刻意只取两条**零误报**的：
///   P1 声明的参数名必须在 RPC 面源码里以字符串字面量出现（真被读取必然出现）
///   P2 处理器签名 (_,_) 完全不接收 args 的方法，不得声明任何参数
/// 不追踪调用链：参数常被打包成对象继续向下传，静态文本追不完整。强行做会让数十条假阳
/// 淹没真信号——门禁的噪声比没有门禁更糟。
/// </summary>
public class RpcParamContractTests
{
    private static readonly string AgentDir = FindAgentDir();
    private static readonly string SrcDir = Path.GetDirectoryName(Path.GetDirectoryName(Path.GetDirectoryName(AgentDir))!)!;

    [Fact]
    public void Declared_params_appear_as_literals_in_rpc_surface()
    {
        string source = RpcSurfaceText();
        var missing = new List<string>();
        foreach (MethodMeta meta in MethodCatalog.Methods)
        {
            foreach (ParamSpec p in meta.Params)
            {
                if (!source.Contains($"\"{p.Name}\"", StringComparison.Ordinal))
                {
                    missing.Add($"{meta.Name}.{p.Name}");
                }
            }
        }

        Assert.True(missing.Count == 0,
            "MethodCatalog 声明了源码里从不出现的参数（agent 照 schema 传会被静默忽略）: "
            + string.Join(", ", missing));
    }

    [Fact]
    public void Handlers_ignoring_args_declare_no_params()
    {
        string dispatch = File.ReadAllText(Path.Combine(AgentDir, "AgentServer.Rpc.cs"));
        var bad = new List<string>();
        foreach (MethodMeta meta in MethodCatalog.Methods)
        {
            bool ignoresArgs = Regex.IsMatch(dispatch,
                @"\.Add\(""" + Regex.Escape(meta.Name) + @""",\s*\(_\s*,\s*_\)");
            if (ignoresArgs && meta.Params.Length > 0)
            {
                bad.Add($"{meta.Name}: {string.Join("/", meta.Params.Select(p => p.Name))}");
            }
        }

        Assert.True(bad.Count == 0,
            "处理器签名 (_,_) 不接收 args，但 MethodCatalog 给这些方法声明了参数: "
            + string.Join(", ", bad));
    }

    /// <summary>RPC 面源码全文；排除 MethodCatalog 自身，防止「目录自己提到自己」造成自证。</summary>
    private static string RpcSurfaceText()
    {
        var sb = new System.Text.StringBuilder();
        foreach (string f in Directory.EnumerateFiles(SrcDir, "*.cs", SearchOption.AllDirectories))
        {
            if (Path.GetFileName(f) == "MethodCatalog.cs")
            {
                continue;
            }

            sb.AppendLine(File.ReadAllText(f));
        }

        Assert.True(sb.Length > 0, $"未扫到任何源码（{SrcDir}）——围栏空转等于没立");
        return sb.ToString();
    }

    private static string FindAgentDir()
    {
        var dir = AppContext.BaseDirectory;
        for (int i = 0; i < 8; i++)
        {
            string candidate = Path.Combine(dir, "src", "SecBrowser", "Core", "Agent");
            if (Directory.Exists(candidate))
            {
                return candidate;
            }

            string? parent = Path.GetDirectoryName(dir);
            if (parent == null)
            {
                break;
            }

            dir = parent;
        }

        throw new InvalidOperationException("找不到 src/SecBrowser/Core/Agent 目录");
    }
}
