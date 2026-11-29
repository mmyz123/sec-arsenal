using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// H 阶段：导出给 Agent 的回显必须已脱敏。
/// 这条链路（packet → curl 文本）是敏感数据最容易被原样带出去的地方，
/// 用真实 <see cref="PacketService"/> 端到端验证，而不是只测正则。
/// </summary>
public class PacketExportRedactionTests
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

    private static PacketModel PacketWithBody(byte[] body) => new()
    {
        Id = 1,
        Url = "https://example.test/api/login",
        Method = "POST",
        StatusCode = 200,
        MimeType = "application/json",
        RequestHeaders = new System.Collections.Specialized.NameValueCollection { ["Accept"] = "application/json" },
        RequestBody = body,
    };

    private static PacketModel JsonPacket(string json) =>
        PacketWithBody(System.Text.Encoding.UTF8.GetBytes(json));

    [Fact]
    public void Curl_export_masks_phone_numbers_in_the_request_body()
    {
        var actions = CreateActions();
        int hits = 0;

        string curl = actions.PacketSvc.BuildCurlCommand(JsonPacket("{\"phone\":\"13800138000\"}"), ref hits);

        Assert.True(hits > 0, "手机号应被计入 PII 命中");
        Assert.DoesNotContain("13800138000", curl);
    }

    [Fact]
    public void Curl_export_masks_emails_in_the_request_body()
    {
        var actions = CreateActions();
        int hits = 0;

        string curl = actions.PacketSvc.BuildCurlCommand(JsonPacket("{\"mail\":\"alice@example.com\"}"), ref hits);

        Assert.True(hits > 0);
        Assert.DoesNotContain("alice@example.com", curl);
    }

    [Fact]
    public void Curl_export_keeps_non_sensitive_body_intact()
    {
        var actions = CreateActions();
        int hits = 0;

        string curl = actions.PacketSvc.BuildCurlCommand(JsonPacket("{\"q\":\"hello\",\"page\":2}"), ref hits);

        Assert.Equal(0, hits);
        Assert.Contains("hello", curl);
        Assert.Contains("https://example.test/api/login", curl);
    }

    [Fact]
    public void Curl_export_marks_binary_bodies_as_omitted()
    {
        var actions = CreateActions();
        int hits = 0;

        string curl = actions.PacketSvc.BuildCurlCommand(
            PacketWithBody(new byte[] { 0xFF, 0xFE, 0x00, 0x01 }), ref hits);

        Assert.Contains("binary body omitted", curl);
    }
}
