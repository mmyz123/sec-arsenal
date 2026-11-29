using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

public class ProjectExportTests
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
    public void Empty_export_has_explicit_count()
    {
        var result = JsonNode.Parse(JsonSerializer.Serialize(
            CreateActions().ProjectExportSvc.Export(JsonNode.Parse("{}"))))!.AsObject();

        Assert.True(result["ok"]!.GetValue<bool>());
        Assert.Equal(0, result["count"]!.GetValue<int>());
    }

    [Fact]
    public void Import_restores_ledger_entries_and_skips_duplicates()
    {
        var automation = new AutomationController();
        var store = new PacketStore();
        var actions = new AgentActions(automation, new LoginGuard(automation), store,
            new InterceptController(), new RepeaterStore(), new SiteSourceStore(),
            () => null, _ => Task.CompletedTask, new MatchReplaceController());
        string json = "{\"packets\":[{\"reqId\":7,\"method\":\"GET\",\"url\":\"http://x/a\",\"status\":200,\"host\":\"x\"}]}";

        var first = JsonNode.Parse(JsonSerializer.Serialize(actions.ProjectExportSvc.Import(
            JsonNode.Parse("{\"json\":" + JsonSerializer.Serialize(json) + "}"))))!.AsObject();
        Assert.Equal(1, first["imported"]!.GetValue<int>());

        var second = JsonNode.Parse(JsonSerializer.Serialize(actions.ProjectExportSvc.Import(
            JsonNode.Parse("{\"json\":" + JsonSerializer.Serialize(json) + "}"))))!.AsObject();
        Assert.Equal(1, second["skipped"]!.GetValue<int>());
    }

    [Fact]
    public void Invalid_limit_is_rejected()
    {
        Assert.Throws<RpcException>(() => CreateActions().ProjectExportSvc.Export(JsonNode.Parse("{\"limit\":0}")));
    }
}
