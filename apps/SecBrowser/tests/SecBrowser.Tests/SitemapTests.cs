using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

public class SitemapTests
{
    private static AgentActions CreateActions()
    {
        var automation = new AutomationController();
        return new AgentActions(
            automation,
            new LoginGuard(automation),
            new PacketStore(),
            new InterceptController(),
            new RepeaterStore(),
            new SiteSourceStore(),
            () => null,
            _ => Task.CompletedTask,
            new MatchReplaceController());
    }

    [Fact]
    public void Path_templates_are_normalized()
    {
        Assert.Equal("/api/users/{id}", SitemapService.NormalizePath("/api/users/12345"));
        Assert.Equal("/u/{uuid}/profile", SitemapService.NormalizePath("/u/550e8400-e29b-41d4-a716-446655440000/profile"));
        Assert.Equal("/", SitemapService.NormalizePath(""));
    }

    [Fact]
    public void Empty_store_returns_explicit_summary()
    {
        var actions = CreateActions();
        var node = JsonNode.Parse(JsonSerializer.Serialize(actions.SitemapSvc.Build(JsonNode.Parse("{}"))))!.AsObject();

        Assert.True(node["ok"]!.GetValue<bool>());
        Assert.Equal(0, node["scanned"]!.GetValue<int>());
        Assert.Equal(0, node["summary"]!["hosts"]!.GetValue<int>());
    }

    [Fact]
    public void Invalid_limit_is_rejected()
    {
        var actions = CreateActions();
        Assert.Throws<RpcException>(() => actions.SitemapSvc.Build(JsonNode.Parse("{\"limit\":0}")));
    }
}
