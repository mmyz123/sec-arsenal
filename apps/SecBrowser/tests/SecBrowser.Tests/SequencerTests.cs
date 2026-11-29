using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

public class SequencerTests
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

    private static JsonObject Analyze(AgentActions actions, object args)
        => JsonNode.Parse(JsonSerializer.Serialize(actions.SequencerSvc.Analyze(JsonNode.Parse(JsonSerializer.Serialize(args)))))!.AsObject();

    [Fact]
    public void Repeated_tokens_are_weak()
    {
        var actions = CreateActions();
        var result = Analyze(actions, new { tokens = new[] { "abc", "abc", "abc", "abc" } });

        Assert.Equal("weak", result["verdict"]!.GetValue<string>());
        Assert.Equal(1, result["unique"]!.GetValue<int>());
        Assert.True(result["warnings"]!.AsArray().Count > 0);
    }

    [Fact]
    public void Distinct_long_tokens_report_high_entropy()
    {
        var actions = CreateActions();
        var tokens = Enumerable.Range(0, 16).Select(_ => Guid.NewGuid().ToString("N")).ToArray();
        var result = Analyze(actions, new { tokens });

        Assert.Equal(16, result["unique"]!.GetValue<int>());
        Assert.True(result["entropyBitsPerChar"]!.GetValue<double>() > 3.5);
        Assert.NotEqual("weak", result["verdict"]!.GetValue<string>());
    }

    [Fact]
    public void Explicit_tokens_are_required()
    {
        var actions = CreateActions();
        var ex = Assert.Throws<RpcException>(() => actions.SequencerSvc.Analyze(JsonNode.Parse("{}")));
        Assert.Equal("STATE", ex.Code);
    }

    [Fact]
    public void Invalid_min_samples_is_rejected()
    {
        var actions = CreateActions();
        Assert.Throws<RpcException>(() => actions.SequencerSvc.Analyze(JsonNode.Parse(
            "{\"tokens\":[\"a\",\"b\"],\"minSamples\":1}")));
    }
}
