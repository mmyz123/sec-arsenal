using System.Text.RegularExpressions;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Agent.Rpc;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// 契约测试：分发表（AgentServer.Rpc.cs 的注册项）与 MethodCatalog 必须一致。
/// 这是防止「加了方法忘了登记」/「目录与实现漂移」的护栏。
/// </summary>
public class RpcContractTests
{
    [Fact]
    public void Registry_keys_match_method_catalog()
    {
        string path = RepoFile("src/SecBrowser/Core/Agent/AgentServer.Rpc.cs");
        string source = File.ReadAllText(path);

        var registered = Regex.Matches(source, @"\.Add\(""([^""]+)""")
            .Select(m => m.Groups[1].Value)
            .ToHashSet(StringComparer.Ordinal);

        var catalog = MethodCatalog.AllMethodNames().ToHashSet(StringComparer.Ordinal);

        Assert.NotEmpty(registered);
        Assert.NotEmpty(catalog);

        var missingHandlers = catalog.Except(registered).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        Assert.True(missingHandlers.Length == 0,
            "MethodCatalog 中存在但未登记处理器: " + string.Join(", ", missingHandlers));

        var undeclared = registered
            .Except(catalog)
            .Except(RpcRegistry.DispatchOnlyMethods)
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToArray();
        Assert.True(undeclared.Length == 0,
            "已登记但既不在 MethodCatalog 也不是传输层自有端点: " + string.Join(", ", undeclared));
    }

    [Fact]
    public void Dispatch_only_methods_are_registered()
    {
        string source = File.ReadAllText(RepoFile("src/SecBrowser/Core/Agent/AgentServer.Rpc.cs"));
        foreach (string method in RpcRegistry.DispatchOnlyMethods)
        {
            Assert.Contains($".Add(\"{method}\"", source, StringComparison.Ordinal);
        }
    }

    private static string RepoFile(string relative)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            string candidate = Path.Combine(dir.FullName, relative.Replace('/', Path.DirectorySeparatorChar));
            if (File.Exists(candidate))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        throw new FileNotFoundException($"找不到仓库文件: {relative}");
    }
}
