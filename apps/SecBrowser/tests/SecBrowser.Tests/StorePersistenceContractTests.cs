using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// O9（2026-10-24）：`agent.setStorePersistence` 的契约文字必须与代码分支一致。
///
/// 原先是「true=启用(默认)」，但代码里 <c>enabled</c> 没有默认值——
/// <c>SetStorePersistence</c> 的首个分支就是
/// <c>if (enable == false || (enable == null &amp;&amp; path == null &amp;&amp; !restore))</c> → <c>DisablePersistence()</c>。
/// 也就是说「什么参数都不传」走的是**关闭**，文档写反了。
/// 调用方按文档「默认开启」理解，就会以为没调过也已经落盘，重启后拿不到任何包。
/// </summary>
public class StorePersistenceContractTests
{
    private static MethodMeta Meta()
    {
        Assert.True(MethodCatalog.TryGet("agent.setStorePersistence", out var meta, out _, out _));
        Assert.NotNull(meta);
        return meta!;
    }

    [Fact]
    public void Enabled_param_is_documented_as_off_by_default()
    {
        var enabled = Meta().Params.Single(p => p.Name == "enabled");

        Assert.Contains("默认关闭", enabled.Desc);
        // 旧文案的真实错误点：把「默认」挂到了「启用」上。
        Assert.DoesNotContain("启用(默认)", enabled.Desc);
        Assert.DoesNotContain("启用（默认）", enabled.Desc);
    }

    [Fact]
    public void Restore_param_says_it_needs_persistence_already_enabled()
    {
        var restore = Meta().Params.Single(p => p.Name == "restore");

        Assert.Contains("已启用", restore.Desc);
    }

    [Fact]
    public void Preconditions_state_that_restore_is_still_required_after_enabling()
    {
        var meta = Meta();

        Assert.NotNull(meta.Preconditions);
        string all = string.Join("\n", meta.Preconditions!);
        // 「启用持久化」和「读回包与 req#」是两件事，必须都写出来，否则调用方只做前者。
        Assert.Contains("restore:true", all);
        Assert.Contains("默认关闭", all);
    }

    [Fact]
    public void Every_param_still_has_a_description()
    {
        // O9 只改文字，不改形状：参数名集合与必填性都不能动。
        string[] names = Meta().Params.Select(p => p.Name).ToArray();

        Assert.Equal(new[] { "enabled", "path", "bodyHashOnly", "restore" }, names);
        Assert.All(Meta().Params, p => Assert.False(p.Required));
        Assert.All(Meta().Params, p => Assert.False(string.IsNullOrWhiteSpace(p.Desc)));
    }
}
