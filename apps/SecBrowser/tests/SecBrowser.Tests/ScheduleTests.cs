using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

public class ScheduleTests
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
    public void Empty_list_is_explicit()
    {
        var result = JsonNode.Parse(JsonSerializer.Serialize(
            CreateActions().ScheduleSvc.List(null)))!.AsObject();
        Assert.Equal(0, result["count"]!.GetValue<int>());
    }

    [Fact]
    public void Add_requires_dispatcher_and_valid_delay()
    {
        var actions = CreateActions();
        Assert.Equal("STATE", Assert.Throws<RpcException>(() => actions.ScheduleSvc.Add(
            JsonNode.Parse("{\"method\":\"scan.passive\"}"))).Code);

        actions.RpcInvoke = (_, _) => Task.FromResult<object>("ok");
        Assert.Throws<RpcException>(() => actions.ScheduleSvc.Add(
            JsonNode.Parse("{\"method\":\"scan.passive\",\"delayMs\":-1}")));
    }

    [Fact]
    public void Cron_expression_is_parsed_and_matched()
    {
        Assert.True(ScheduleService.IsValidCron("*/5 * * * *"));
        Assert.True(ScheduleService.IsValidCron("0 2 * * 1"));
        Assert.False(ScheduleService.IsValidCron("* * * *"));
        Assert.True(ScheduleService.CronMatches("*/5 * * * *", new DateTime(2026, 11, 21, 10, 15, 0)));
        Assert.False(ScheduleService.CronMatches("*/5 * * * *", new DateTime(2026, 11, 21, 10, 16, 0)));
        Assert.True(ScheduleService.CronMatches("0 2 * * 1", new DateTime(2026, 11, 23, 2, 0, 0))); // Monday
    }

    [Fact]
    public async Task One_shot_task_runs_and_can_be_cancelled()
    {
        var actions = CreateActions();
        actions.RpcInvoke = (_, _) => Task.FromResult<object>("done");
        var added = JsonNode.Parse(JsonSerializer.Serialize(actions.ScheduleSvc.Add(
            JsonNode.Parse("{\"method\":\"agent.status\",\"delayMs\":0}"))))!.AsObject();
        long id = added["id"]!.GetValue<long>();

        await Task.Delay(300);
        var listed = JsonNode.Parse(JsonSerializer.Serialize(actions.ScheduleSvc.List(null)))!.AsObject();
        var item = listed["items"]!.AsArray()[0]!.AsObject();
        Assert.Equal(id, item["id"]!.GetValue<long>());
        Assert.True(item["runs"]!.GetValue<int>() >= 1);

        var cancelled = JsonNode.Parse(JsonSerializer.Serialize(actions.ScheduleSvc.Cancel(
            JsonNode.Parse("{\"id\":" + id + "}"))))!.AsObject();
        Assert.True(cancelled["cancelled"]!.GetValue<bool>());
    }
}
