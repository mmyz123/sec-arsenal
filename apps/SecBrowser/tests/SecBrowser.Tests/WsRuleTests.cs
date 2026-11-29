using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.WsProxy;
using Xunit;

namespace SecBrowser.Tests;

public class WsRuleTests
{
    [Fact]
    public void Frame_rule_can_be_added_listed_and_cleared()
    {
        var proxy = new WsMitmProxy();
        var added = JsonNode.Parse(JsonSerializer.Serialize(proxy.FrameRuleAdd(
            JsonNode.Parse("{\"find\":\"secret\",\"replace\":\"X\",\"dir\":\"sent\"}"))))!.AsObject();
        Assert.True(added["ok"]!.GetValue<bool>());

        var list = JsonNode.Parse(JsonSerializer.Serialize(proxy.FrameRuleList(null)))!.AsObject();
        Assert.Equal(1, list["count"]!.GetValue<int>());

        var cleared = JsonNode.Parse(JsonSerializer.Serialize(proxy.FrameRuleClear(null)))!.AsObject();
        Assert.Equal(1, cleared["removed"]!.GetValue<int>());
    }

    [Fact]
    public void Empty_find_is_rejected()
    {
        var proxy = new WsMitmProxy();
        Assert.Throws<System.ArgumentException>(() => proxy.FrameRuleAdd(JsonNode.Parse("{\"find\":\"\"}")));
    }
}
