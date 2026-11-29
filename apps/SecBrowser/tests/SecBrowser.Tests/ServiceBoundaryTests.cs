using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// 架构护栏：AgentActions 只保留共享状态/核心入口，领域逻辑必须在 Services/ 下。
/// 新增 AgentActions.*.cs 时先问：它是不是又长回 god class 了。
/// </summary>
public class ServiceBoundaryTests
{
    [Fact]
    public void AgentActions_partials_are_limited_to_core_and_state()
    {
        string dir = Path.GetDirectoryName(RepoFile("src/SecBrowser/Core/Agent/AgentActions.cs"))!;

        string[] partials = Directory.GetFiles(dir, "AgentActions.*.cs")
            .Select(Path.GetFileName)
            .Where(name => name != "AgentActions.Core.cs")
            .OrderBy(name => name, StringComparer.Ordinal)
            .ToArray()!;

        Assert.True(partials.Length == 0,
            "以下领域逻辑仍留在 AgentActions partial 中: " + string.Join(", ", partials));
    }

    [Fact]
    public void AgentActions_is_under_the_line_budget()
    {
        string path = RepoFile("src/SecBrowser/Core/Agent/AgentActions.cs");
        int lines = File.ReadAllLines(path).Length;

        Assert.True(lines < 700, $"AgentActions.cs 已增长到 {lines} 行，检查是否该拆出服务");
    }

    [Fact]
    public void Services_stay_under_the_line_budget()
    {
        string dir = Path.GetDirectoryName(RepoFile("src/SecBrowser/Core/Agent/AgentActions.cs"))!;
        string servicesDir = Path.Combine(dir, "Services");

        // 预算按"单个文件"计：大服务允许用 <Name>.<Domain>.cs partial 按域拆分，
        // 而不是继续在一个文件里堆。
        var offenders = Directory.GetFiles(servicesDir, "*.cs")
            .Select(path => (Name: Path.GetFileName(path), Lines: File.ReadAllLines(path).Length))
            .Where(f => f.Lines > 1_000)
            .OrderByDescending(f => f.Lines)
            .Select(f => $"{f.Name}={f.Lines}")
            .ToArray();

        Assert.True(offenders.Length == 0,
            "以下服务文件超过 1,000 行，请按域拆出 partial： " + string.Join(", ", offenders));
    }

    [Fact]
    public void DevToolsService_facade_stays_small()
    {
        string path = RepoFile("src/SecBrowser/Core/Agent/Services/DevToolsService.cs");
        int lines = File.ReadAllLines(path).Length;

        Assert.True(lines < 400,
            $"DevToolsService.cs 已增长到 {lines} 行，领域代码应放进 DevToolsService.<Domain>.cs");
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
