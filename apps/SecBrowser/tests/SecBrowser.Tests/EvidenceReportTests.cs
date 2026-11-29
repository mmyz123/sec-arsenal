using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

public class EvidenceReportTests
{
    private static (AgentActions Actions, PacketStore Store) Create()
    {
        var store = new PacketStore();
        var automation = new AutomationController();
        var actions = new AgentActions(
            automation,
            new LoginGuard(automation),
            store,
            new InterceptController(),
            new RepeaterStore(),
            new SiteSourceStore(),
            () => null,
            _ => Task.CompletedTask,
            new MatchReplaceController());
        return (actions, store);
    }

    private static JsonObject Report(AgentActions actions, string args)
        => JsonNode.Parse(JsonSerializer.Serialize(actions.PacketSvc.EvidenceReport(JsonNode.Parse(args))))!.AsObject();

    private static PacketModel Html(long id, string url) => new()
    {
        Id = id,
        Url = url,
        Method = "GET",
        Scheme = "https",
        StatusCode = 200,
        MimeType = "text/html",
        ResponseHeaders = new System.Collections.Specialized.NameValueCollection
        {
            ["Content-Type"] = "text/html; charset=utf-8",
        },
        ResponseBody = Encoding.UTF8.GetBytes("<html>ok</html>"),
    };

    [Fact]
    public void Markdown_report_contains_findings_and_ledger()
    {
        var (actions, store) = Create();
        store.Add(Html(1, "https://example.test/page"));

        var result = Report(actions, "{\"format\":\"markdown\"}");
        string report = result["report"]!.GetValue<string>();

        Assert.Equal("markdown", result["format"]!.GetValue<string>());
        Assert.Equal(1, result["packetCount"]!.GetValue<int>());
        Assert.Contains("missing-csp", report);
        Assert.Contains("请求台账", report);
    }

    [Fact]
    public void Html_report_escapes_url_content()
    {
        var (actions, store) = Create();
        store.Add(Html(2, "https://example.test/?x=<script>alert(1)</script>"));

        string report = Report(actions, "{\"format\":\"html\"}")["report"]!.GetValue<string>();

        Assert.DoesNotContain("<script>alert(1)</script>", report);
        Assert.Contains("&lt;script&gt;", report);
    }

    [Fact]
    public void Optional_path_writes_report_to_disk()
    {
        var (actions, store) = Create();
        store.Add(Html(3, "https://example.test/"));
        string path = Path.Combine(Path.GetTempPath(), "secbrowser-report-" + Guid.NewGuid().ToString("N") + ".md");
        try
        {
            var result = Report(actions, "{\"format\":\"markdown\",\"path\":\"" + path.Replace("\\", "\\\\") + "\"}");

            Assert.Equal(path, result["writtenTo"]!.GetValue<string>());
            Assert.True(File.Exists(path));
            Assert.Contains("missing-csp", File.ReadAllText(path));
        }
        finally
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
    }

    [Fact]
    public void Sarif_report_is_valid_json_with_results()
    {
        var actions = Create().Actions;
        var report = JsonNode.Parse(JsonSerializer.Serialize(actions.PacketSvc.EvidenceReport(
            JsonNode.Parse("{\"format\":\"sarif\"}"))))!.AsObject();
        string text = report["report"]!.GetValue<string>();
        var sarif = JsonNode.Parse(text)!.AsObject();

        Assert.Equal("2.1.0", sarif["version"]!.GetValue<string>());
        Assert.True(sarif["runs"]!.AsArray().Count > 0);
    }

    [Fact]
    public void Invalid_format_is_rejected()
    {
        var (actions, _) = Create();
        Assert.Throws<RpcException>(() => actions.PacketSvc.EvidenceReport(JsonNode.Parse("{\"format\":\"pdf\"}")));
    }
}
