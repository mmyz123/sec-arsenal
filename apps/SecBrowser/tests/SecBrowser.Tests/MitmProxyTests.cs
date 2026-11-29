using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

public class MitmProxyTests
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

    private static JsonObject Result(object value)
        => JsonNode.Parse(JsonSerializer.Serialize(value))!.AsObject();

    [Fact]
    public void Status_when_stopped_is_explicit()
    {
        var actions = CreateActions();

        var status = Result(actions.MitmSvc.Status(null));

        Assert.True(status["ok"]!.GetValue<bool>());
        Assert.False(status["running"]!.GetValue<bool>());
        Assert.Equal("stopped", status["state"]!.GetValue<string>());
    }

    [Fact]
    public void Invalid_port_is_rejected()
    {
        var actions = CreateActions();
        Assert.Throws<RpcException>(() => actions.MitmSvc.Start(JsonNode.Parse("{\"port\":80}")));
        Assert.Throws<RpcException>(() => actions.MitmSvc.Start(JsonNode.Parse("{\"port\":70000}")));
    }

    [Fact]
    public void Cert_trust_requires_a_running_proxy()
    {
        var actions = CreateActions();

        var ex = Assert.Throws<RpcException>(() => actions.MitmSvc.CertTrust(null));

        Assert.Equal("STATE", ex.Code);
        Assert.NotNull(ex.Hint);
    }

    [Fact]
    public void Stop_when_not_running_reports_not_running()
    {
        var actions = CreateActions();

        var stopped = Result(actions.MitmSvc.Stop(null));

        Assert.False(stopped["ok"]!.GetValue<bool>());
        Assert.Equal("NOT_RUNNING", stopped["code"]!.GetValue<string>());
    }

    [Fact]
    public void Header_rules_replace_whole_header_value()
    {
        var headers = new Titanium.Web.Proxy.Http.HeaderCollection();
        headers.AddHeader("X-Test", "secret-abc");
        var rules = new List<MitmProxyService.MitmRule>
        {
            new() { Target = "header", Name = "X-Test", Find = "secret", Replace = "public" },
        };

        MitmProxyService.ApplyHeaderRules(rules, headers);

        Assert.Equal("public-abc", headers.GetFirstHeader("X-Test")!.Value);
    }

    [Fact]
    public void Cert_status_when_stopped_is_explicit()
    {
        var actions = CreateActions();
        var status = JsonNode.Parse(JsonSerializer.Serialize(actions.MitmSvc.CertStatus(null)))!.AsObject();

        Assert.False(status["running"]!.GetValue<bool>());
        Assert.False(status["hasRootCertificate"]!.GetValue<bool>());
        Assert.Throws<RpcException>(() => actions.MitmSvc.CertRegenerate(null));
        Assert.Throws<RpcException>(() => actions.MitmSvc.CertExportPem(null));
    }

    [Fact]
    public void Intercept_requires_a_running_proxy()
    {
        var actions = CreateActions();

        var ex = Assert.Throws<RpcException>(() =>
            actions.MitmSvc.InterceptSetEnabled(JsonNode.Parse("{\"enabled\":true}")));

        Assert.Equal("STATE", ex.Code);
    }

    [Fact]
    public void Intercept_list_is_empty_when_stopped()
    {
        var actions = CreateActions();

        var list = Result(actions.MitmSvc.InterceptList(null));

        Assert.True(list["ok"]!.GetValue<bool>());
        Assert.Equal(0, list["held"]!.GetValue<int>());
    }

    [Fact]
    public void Forward_unknown_frame_reports_not_found()
    {
        var actions = CreateActions();

        var ex = Assert.Throws<RpcException>(() =>
            actions.MitmSvc.InterceptForward(JsonNode.Parse("{\"id\":999}")));

        Assert.Equal("NOT_FOUND", ex.Code);
    }

    [Fact]
    public void Rule_add_list_remove_and_clear()
    {
        var actions = CreateActions();

        var added = Result(actions.MitmSvc.RuleAdd(JsonNode.Parse(
            "{\"scope\":\"response\",\"target\":\"body\",\"find\":\"secret\",\"replace\":\"REDACTED\"}")));
        long id = added["id"]!.GetValue<long>();
        Assert.True(added["ok"]!.GetValue<bool>());

        var listed = Result(actions.MitmSvc.RuleList(null));
        Assert.Equal(1, listed["count"]!.GetValue<int>());

        var removed = Result(actions.MitmSvc.RuleRemove(JsonNode.Parse("{\"id\":" + id + "}")));
        Assert.True(removed["ok"]!.GetValue<bool>());
        Assert.Equal(0, Result(actions.MitmSvc.RuleList(null))["count"]!.GetValue<int>());
    }

    [Fact]
    public void Rule_rewrite_supports_plain_and_regex()
    {
        var plain = new List<MitmProxyService.MitmRule>
        {
            new() { Target = "body", Find = "SECRET", Replace = "X", CaseSensitive = false },
        };
        Assert.Equal("X=1", MitmProxyService.ApplyRules(plain, "body", "secret=1"));

        var regex = new List<MitmProxyService.MitmRule>
        {
            new() { Target = "url", Find = "id=\\d+", Replace = "id=1", IsRegex = true },
        };
        Assert.Equal("/p?id=1", MitmProxyService.ApplyRules(regex, "url", "/p?id=12345"));
    }

    [Fact]
    public void Rule_add_rejects_unknown_scope()
    {
        var actions = CreateActions();
        Assert.Throws<RpcException>(() => actions.MitmSvc.RuleAdd(JsonNode.Parse(
            "{\"scope\":\"both\",\"find\":\"a\"}")));
    }
}
