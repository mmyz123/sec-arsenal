using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// 外置脚本护栏：资源名拼错、块标记丢失、占位符漏渲染，都会在测试里暴露，
/// 而不是运行时把空脚本或 "{{selector}}" 注入页面。
/// </summary>
public class CascaderScriptTests
{
    [Fact]
    public void Resolve_root_helper_is_embedded_and_callable()
    {
        string script = CascaderScripts.ResolveRoot;

        Assert.Contains("function resolveRoot(el)", script, StringComparison.Ordinal);
        Assert.Contains("ant-cascader-menus", script, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("open-coords")]
    [InlineData("open-js")]
    [InlineData("panel-open")]
    [InlineData("list")]
    [InlineData("item-coords")]
    [InlineData("item-click")]
    public void Every_block_exists_and_keeps_its_iife_shape(string block)
    {
        string body = CascaderScripts.GetBlock(block).Trim();

        Assert.StartsWith("(function(){", body, StringComparison.Ordinal);
        Assert.EndsWith("})();", body, StringComparison.Ordinal);
    }

    [Fact]
    public void Rendering_substitutes_every_placeholder()
    {
        string script = CascaderScripts.Render("list", new Dictionary<string, string>
        {
            ["resolveRoot"] = CascaderScripts.ResolveRoot,
            ["selector"] = "\"#city\"",
            ["level"] = "2",
        });

        Assert.Contains("document.querySelector(\"#city\")", script, StringComparison.Ordinal);
        Assert.Contains("Math.min(2, menus.length - 1)", script, StringComparison.Ordinal);
        Assert.Contains("function resolveRoot(el)", script, StringComparison.Ordinal);
        Assert.DoesNotContain("{{", script, StringComparison.Ordinal);
    }

    [Fact]
    public void Item_blocks_take_the_item_index()
    {
        string script = CascaderScripts.Render("item-coords", new Dictionary<string, string>
        {
            ["resolveRoot"] = CascaderScripts.ResolveRoot,
            ["selector"] = "\"#city\"",
            ["level"] = "1",
            ["itemIndex"] = "3",
        });

        Assert.Contains("items[3]", script, StringComparison.Ordinal);
        Assert.Contains("Math.min(1, menus.length - 1)", script, StringComparison.Ordinal);
        Assert.DoesNotContain("{{", script, StringComparison.Ordinal);
    }

    [Fact]
    public void Missing_placeholder_value_throws_instead_of_shipping_broken_js()
    {
        var ex = Assert.Throws<InvalidOperationException>(
            () => CascaderScripts.Render("panel-open", new Dictionary<string, string>
            {
                ["selector"] = "\"#city\"",
            }));

        Assert.Contains("resolveRoot", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Unknown_block_throws()
    {
        Assert.Throws<InvalidOperationException>(() => CascaderScripts.GetBlock("no-such-block"));
    }

    [Theory]
    [InlineData("plain", "\"plain\"")]
    [InlineData("a\"b", "\"a\\\"b\"")]
    [InlineData("a\\b", "\"a\\\\b\"")]
    [InlineData("line\nbreak", "\"line\\nbreak\"")]
    public void Json_escaping_keeps_selectors_safe(string input, string expected)
    {
        Assert.Equal(expected, CascaderScripts.Json(input));
    }

    [Fact]
    public void Json_null_stays_null()
    {
        Assert.Equal("null", CascaderScripts.Json(null));
    }

    [Fact]
    public void Resource_name_mapping_uses_the_expected_layout()
    {
        Assert.Equal(
            "SecBrowser.Assets.Scripts.cascader.cascader.js",
            AgentScripts.ToResourceName("scripts/cascader/cascader.js"));
        Assert.Equal(
            "SecBrowser.Assets.Scripts.stealth.js",
            AgentScripts.ToResourceName("scripts/stealth.js"));
    }
}
