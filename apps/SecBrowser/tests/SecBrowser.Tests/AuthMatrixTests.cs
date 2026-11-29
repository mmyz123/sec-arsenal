using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

public class AuthMatrixTests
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
    public async Task Empty_endpoints_are_rejected()
    {
        var actions = CreateActions();
        var ex = await Assert.ThrowsAsync<RpcException>(() => actions.AuthMatrixSvc.RunAsync(
            JsonNode.Parse("{\"endpoints\":[],\"roles\":[{\"name\":\"a\",\"session\":\"a\"},{\"name\":\"b\",\"session\":\"b\"}]}"),
            CancellationToken.None));
        Assert.Equal("INVALID_ARGS", ex.Code);
    }

    [Fact]
    public async Task Two_roles_are_required()
    {
        var actions = CreateActions();
        var ex = await Assert.ThrowsAsync<RpcException>(() => actions.AuthMatrixSvc.RunAsync(
            JsonNode.Parse("{\"endpoints\":[\"http://x/\"],\"roles\":[{\"name\":\"a\",\"session\":\"a\"}]}"),
            CancellationToken.None));
        Assert.Equal("INVALID_ARGS", ex.Code);
    }

    [Fact]
    public async Task Missing_named_session_is_reported()
    {
        var actions = CreateActions();
        var ex = await Assert.ThrowsAsync<RpcException>(() => actions.AuthMatrixSvc.RunAsync(
            JsonNode.Parse("{\"endpoints\":[\"http://x/\"],\"roles\":[{\"name\":\"a\",\"session\":\"a\"},{\"name\":\"b\",\"session\":\"b\"}]}"),
            CancellationToken.None));
        Assert.Equal("NOT_FOUND", ex.Code);
    }
}
