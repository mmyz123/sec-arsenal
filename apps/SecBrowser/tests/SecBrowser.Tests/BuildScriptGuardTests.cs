using System;
using System.IO;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// T7（第四轮）：给构建链加回归守卫。
///
/// 背景：`build.ps1` 曾经用 `dotnet test --no-build`，于是新写的测试根本没被编译，
/// 跑的是上一次的 dll——实测加了 7 个用例后总数仍是 187，「全绿」是假的。
/// 这行不靠人记住，靠这条测试钉住。
/// </summary>
public class BuildScriptGuardTests
{
    private static string BuildScriptPath()
    {
        var dir = AppContext.BaseDirectory;
        for (int i = 0; i < 8; i++)
        {
            var candidate = Path.Combine(dir, "build.ps1");
            if (File.Exists(candidate))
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

        throw new FileNotFoundException("找不到 build.ps1（仓库根目录）");
    }

    private static string Text() => File.ReadAllText(BuildScriptPath());

    [Fact]
    public void Dotnet_test_never_uses_no_build()
    {
        var text = Text();

        // 只看非注释行：注释里解释了为什么不用 --no-build，那是说明不是调用。
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("#", StringComparison.Ordinal))
            {
                continue;
            }

            if (!line.Contains("dotnet test", StringComparison.OrdinalIgnoreCase) &&
                !line.Contains("$dotnet test", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            Assert.False(line.Contains("--no-build", StringComparison.OrdinalIgnoreCase),
                "build.ps1 的 dotnet test 又用上了 --no-build：" +
                "它只编译了 src，测试项目是旧 dll，新写的围栏测试会静默不生效。\n实际行: " + line);
        }
    }

    [Fact]
    public void Publish_targets_the_directory_launch_script_uses()
    {
        var text = Text();

        Assert.Contains("dotnet publish", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(@"publish\SecBrowser", text.Replace("/", "\\"), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Tests_run_after_the_source_build()
    {
        var text = Text();
        int build = text.IndexOf("dotnet build", StringComparison.OrdinalIgnoreCase);
        int test = text.IndexOf("dotnet test", StringComparison.OrdinalIgnoreCase);

        Assert.True(build >= 0, "build.ps1 里没有 dotnet build");
        Assert.True(test >= 0, "build.ps1 里没有 dotnet test");
        Assert.True(test > build,
            "build.ps1 的 dotnet test 出现在 dotnet build 之前：测试会跑旧 dll。");
    }
}
