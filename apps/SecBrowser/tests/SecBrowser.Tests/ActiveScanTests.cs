using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

public class ActiveScanTests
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

    private static JsonObject Resp(string body, int status = 200, long timeMs = 100) => new()
    {
        ["status"] = status,
        ["responseBody"] = body,
        ["timeMs"] = timeMs,
        ["reqId"] = 42,
    };

    [Fact]
    public void Reflected_probe_is_reported()
    {
        var signal = ActiveScanService.Evaluate(
            "SECBREFLECT9", Resp("<html>SECBREFLECT9</html>"), 200, 20, 100, "<html>x</html>",
            Array.Empty<string>());

        Assert.NotNull(signal);
        Assert.Equal("reflection", signal!.Category);
        Assert.Equal("medium", signal.Severity);
    }

    [Fact]
    public void Echoed_command_marker_is_high_severity()
    {
        var signal = ActiveScanService.Evaluate(
            "; echo SECBCMD", Resp("result=SECBCMD"), 200, 20, 100, "plain",
            Array.Empty<string>());

        Assert.NotNull(signal);
        Assert.Equal("cmd", signal!.Category);
        Assert.Equal("high", signal.Severity);
    }

    [Fact]
    public void Sql_error_signature_is_reported()
    {
        var signal = ActiveScanService.Evaluate(
            "1'", Resp("You have an error in your SQL syntax"), 200, 20, 100, "ok",
            Array.Empty<string>());

        Assert.NotNull(signal);
        Assert.Equal("sqli", signal!.Category);
    }

    [Fact]
    public void Status_length_and_timing_differences_are_reported()
    {
        var status = ActiveScanService.Evaluate("SECBREFLECT9", Resp("ok", 500), 200, 2, 100, "ok", Array.Empty<string>());
        var length = ActiveScanService.Evaluate("SECBREFLECT9", Resp(new string('x', 500)), 200, 2, 100, "ok", Array.Empty<string>());
        var timing = ActiveScanService.Evaluate("SECBREFLECT9", Resp("ok", 200, 1500), 200, 2, 100, "ok", Array.Empty<string>());

        Assert.Equal("status", status!.Category);
        Assert.Equal("length", length!.Category);
        Assert.Equal("timing", timing!.Category);
    }

    [Fact]
    public void Xss_traversal_and_ssrf_signals_are_reported()
    {
        var xss = ActiveScanService.Evaluate("<secb>x</secb>", Resp("<div><secb>x</secb></div>"),
            200, 2, 100, "ok", Array.Empty<string>());
        var traversal = ActiveScanService.Evaluate("../../etc/passwd", Resp("root:x:0:0:root:/root"),
            200, 2, 100, "ok", Array.Empty<string>());
        var ssrf = ActiveScanService.Evaluate("SECBSSRF9", Resp("fetched SECBSSRF9"),
            200, 2, 100, "ok", Array.Empty<string>());

        Assert.Equal("xss", xss!.Category);
        Assert.Equal("traversal", traversal!.Category);
        Assert.Equal("ssrf", ssrf!.Category);
    }

    [Fact]
    public void Crlf_oob_redirect_and_host_signals_are_reported()
    {
        var crlf = ActiveScanService.Evaluate("%0d%0aX-Injected:%201",
            Resp("header X-Injected: 1"), 200, 2, 100, "ok", Array.Empty<string>());
        var oob = ActiveScanService.Evaluate("http://x/SECB-OOB-1",
            Resp("fetched SECB-OOB-1"), 200, 2, 100, "ok", Array.Empty<string>(), "SECB-OOB-1");
        var redirect = ActiveScanService.Evaluate("//evil.example",
            Resp("redirecting evil.example", 302), 302, 2, 100, "ok", Array.Empty<string>());
        var host = ActiveScanService.Evaluate("evil.example",
            Resp("host evil.example"), 200, 2, 100, "ok", Array.Empty<string>());

        Assert.Equal("crlf", crlf!.Category);
        Assert.Equal("oob", oob!.Category);
        Assert.Equal("redirect", redirect!.Category);
        Assert.Equal("host", host!.Category);
    }

    [Fact]
    public void Checks_filter_limits_which_signals_fire()
    {
        Assert.Null(ActiveScanService.Evaluate(
            "; echo SECBCMD", Resp("result=SECBCMD"), 200, 2, 100, "ok",
            new[] { "reflection" }));
    }

    [Fact]
    public async Task Url_without_marker_is_rejected_before_any_request()
    {
        var actions = CreateActions();

        await Assert.ThrowsAsync<RpcException>(() =>
            actions.ActiveScanSvc.ScanAsync(JsonNode.Parse("{\"url\":\"https://example.test/\"}"), CancellationToken.None));
    }
}
