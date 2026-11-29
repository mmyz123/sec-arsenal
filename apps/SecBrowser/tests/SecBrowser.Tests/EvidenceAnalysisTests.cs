using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

public class EvidenceAnalysisTests
{
    private static (AgentActions Actions, PacketStore Store) Create()
    {
        var store = new PacketStore();
        var automation = new AutomationController();
        var actions = new AgentActions(
            automation, new LoginGuard(automation), store, new InterceptController(),
            new RepeaterStore(), new SiteSourceStore(), () => null, _ => Task.CompletedTask,
            new MatchReplaceController());
        return (actions, store);
    }

    [Fact]
    public void Timeline_is_sorted_and_filtered()
    {
        var (actions, store) = Create();
        store.Add(new PacketModel { Id = 1, Session = "A", Method = "GET", Url = "http://x/1", Host = "x", Path = "/1", StatusCode = 200, StartedAt = DateTimeOffset.Now.AddSeconds(-2) });
        store.Add(new PacketModel { Id = 2, Session = "B", Method = "POST", Url = "http://x/2", Host = "x", Path = "/2", StatusCode = 403, StartedAt = DateTimeOffset.Now.AddSeconds(-1) });

        var result = JsonNode.Parse(JsonSerializer.Serialize(actions.EvidenceAnalysisSvc.Timeline(
            JsonNode.Parse("{\"sessionId\":\"A\"}"))))!.AsObject();
        Assert.Equal(1, result["count"]!.GetValue<int>());
        Assert.Equal(1, result["events"]!.AsArray()[0]!["reqId"]!.GetValue<int>());
    }

    [Fact]
    public void Compare_sessions_reports_only_endpoints()
    {
        var (actions, store) = Create();
        store.Add(new PacketModel { Id = 1, Session = "A", Method = "GET", Url = "http://x/a", Host = "x", Path = "/a", StatusCode = 200 });
        store.Add(new PacketModel { Id = 2, Session = "B", Method = "GET", Url = "http://x/b", Host = "x", Path = "/b", StatusCode = 200 });

        var result = JsonNode.Parse(JsonSerializer.Serialize(actions.EvidenceAnalysisSvc.CompareSessions(
            JsonNode.Parse("{\"sessionA\":\"A\",\"sessionB\":\"B\"}"))))!.AsObject();
        Assert.Single(result["onlyA"]!.AsArray());
        Assert.Single(result["onlyB"]!.AsArray());
    }

    [Fact]
    public void Same_sessions_are_rejected()
    {
        var (actions, _) = Create();
        Assert.Throws<RpcException>(() => actions.EvidenceAnalysisSvc.CompareSessions(
            JsonNode.Parse("{\"sessionA\":\"A\",\"sessionB\":\"A\"}")));
    }
}
