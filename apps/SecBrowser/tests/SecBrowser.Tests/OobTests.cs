using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

public class OobTests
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
    public void Invalid_port_is_rejected()
    {
        var actions = CreateActions();
        Assert.Throws<RpcException>(() => actions.OobSvc.Endpoint(JsonNode.Parse("{\"port\":80}")));
    }

    [Fact]
    public void Unknown_token_is_reported_for_check_and_payload()
    {
        var actions = CreateActions();
        Assert.Equal("NOT_FOUND", Assert.Throws<RpcException>(() =>
            actions.OobSvc.Check(JsonNode.Parse("{\"token\":\"missing\"}"))).Code);
        Assert.Equal("NOT_FOUND", Assert.Throws<RpcException>(() =>
            actions.OobSvc.Payload(JsonNode.Parse("{\"token\":\"missing\"}"))).Code);
    }

    [Fact]
    public void Payload_shape_is_json_serializable()
    {
        var actions = CreateActions();
        // 无法在单测里安全注册 token（会真的开 HttpListener），这里只验证异常出口形态。
        var ex = Assert.Throws<RpcException>(() => actions.OobSvc.Payload(JsonNode.Parse("{}")));
        Assert.Equal("PARAM_MISSING", ex.Code);
        Assert.NotNull(JsonSerializer.Serialize(new { ex.Code, ex.Hint }));
    }

    [Fact]
    public void Remote_base_url_must_be_http()
    {
        var actions = CreateActions();
        Assert.Throws<RpcException>(() => actions.OobSvc.RemoteSet(JsonNode.Parse("{\"baseUrl\":\"ftp://x\"}")));
    }

    [Fact]
    public void Remote_payload_generates_protocol_templates()
    {
        var actions = CreateActions();
        actions.OobSvc.RemoteSet(JsonNode.Parse("{\"baseUrl\":\"https://collab.example.com\"}"));
        var endpoint = JsonNode.Parse(JsonSerializer.Serialize(
            actions.OobSvc.RemoteEndpoint(null)))!.AsObject();
        string token = endpoint["token"]!.GetValue<string>();

        var dns = JsonNode.Parse(JsonSerializer.Serialize(actions.OobSvc.RemotePayload(
            JsonNode.Parse("{\"token\":\"" + token + "\",\"protocol\":\"dns\"}"))))!.AsObject();
        Assert.Contains("nslookup", dns["payload"]!.GetValue<string>());

        var smtp = JsonNode.Parse(JsonSerializer.Serialize(actions.OobSvc.RemotePayload(
            JsonNode.Parse("{\"token\":\"" + token + "\",\"protocol\":\"smtp\"}"))))!.AsObject();
        Assert.Contains("mailto:", smtp["payload"]!.GetValue<string>());
    }

    [Fact]
    public void Remote_endpoint_requires_configuration()
    {
        var actions = CreateActions();
        var status = JsonNode.Parse(JsonSerializer.Serialize(actions.OobSvc.RemoteStatus(null)))!.AsObject();
        Assert.False(status["configured"]!.GetValue<bool>());
        Assert.Equal("STATE", Assert.Throws<RpcException>(() =>
            actions.OobSvc.RemoteEndpoint(null)).Code);
    }
}
