using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

public class CascaderMatchTests
{
    private static JsonArray Items(params string[] texts)
    {
        var array = new JsonArray();
        for (int i = 0; i < texts.Length; i++)
        {
            array.Add(new JsonObject
            {
                ["text"] = texts[i],
                ["idx"] = i,
                ["isLeaf"] = i == texts.Length - 1,
            });
        }

        return array;
    }

    [Fact]
    public void Exact_match_wins_over_partial()
    {
        var (index, text) = DevToolsService.MatchCascaderItem(
            Items("浙江省", "浙江", "江苏省"), "浙江");

        Assert.Equal(1, index);
        Assert.Equal("浙江", text);
    }

    [Fact]
    public void Falls_back_to_contains()
    {
        var (index, text) = DevToolsService.MatchCascaderItem(
            Items("杭州市", "宁波市"), "宁波");

        Assert.Equal(1, index);
        Assert.Equal("宁波市", text);
    }

    [Fact]
    public void Falls_back_to_reverse_contains()
    {
        var (index, text) = DevToolsService.MatchCascaderItem(
            Items("浙江"), "浙江省杭州市");

        Assert.Equal(0, index);
        Assert.Equal("浙江", text);
    }

    [Fact]
    public void Falls_back_to_first_token()
    {
        var (index, _) = DevToolsService.MatchCascaderItem(
            Items("浙江省", "江苏省"), "浙江 杭州");

        Assert.Equal(0, index);
    }

    [Fact]
    public void Unmatched_target_returns_minus_one()
    {
        var (index, text) = DevToolsService.MatchCascaderItem(
            Items("浙江省", "江苏省"), "广东省");

        Assert.Equal(-1, index);
        Assert.Equal("", text);
    }
}
