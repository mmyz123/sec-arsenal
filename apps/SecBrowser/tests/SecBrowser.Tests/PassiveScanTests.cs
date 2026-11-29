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

public class PassiveScanTests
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

    private static PacketModel Html(long id, string body, string query = "") => new()
    {
        Id = id,
        Url = "https://example.test/page" + (query.Length > 0 ? "?" + query : ""),
        Method = "GET",
        Scheme = "https",
        StatusCode = 200,
        MimeType = "text/html",
        Query = query,
        ResponseHeaders = new System.Collections.Specialized.NameValueCollection
        {
            ["Content-Type"] = "text/html; charset=utf-8",
        },
        ResponseBody = Encoding.UTF8.GetBytes(body),
    };

    private static JsonObject Scan(AgentActions actions, string args)
        => JsonNode.Parse(JsonSerializer.Serialize(actions.PassiveScanSvc.Scan(JsonNode.Parse(args))))!.AsObject();

    [Fact]
    public void Missing_security_headers_are_reported()
    {
        var (actions, store) = Create();
        store.Add(Html(1, "<html>ok</html>"));

        var result = Scan(actions, "{}");
        var found = result["findings"]!.AsArray();

        Assert.Equal(1, result["scanned"]!.GetValue<int>());
        Assert.Contains(found, f => f!["category"]!.GetValue<string>() == "missing-csp");
        Assert.Contains(found, f => f!["category"]!.GetValue<string>() == "missing-nosniff");
        Assert.Contains(found, f => f!["category"]!.GetValue<string>() == "hsts");
    }

    [Fact]
    public void Insecure_cookie_flags_are_reported()
    {
        var (actions, store) = Create();
        var p = Html(2, "<html>ok</html>");
        p.ResponseHeaders["Set-Cookie"] = "sid=abc123; Path=/";
        store.Add(p);

        var found = Scan(actions, "{}")["findings"]!.AsArray();

        Assert.Contains(found, f => f!["name"]!.GetValue<string>().Contains("HttpOnly"));
        Assert.Contains(found, f => f!["name"]!.GetValue<string>().Contains("Secure"));
        Assert.Contains(found, f => f!["name"]!.GetValue<string>().Contains("SameSite"));
    }

    [Fact]
    public void Wildcard_cors_with_credentials_is_high_severity()
    {
        var (actions, store) = Create();
        var p = Html(3, "<html>ok</html>");
        p.ResponseHeaders["Access-Control-Allow-Origin"] = "*";
        p.ResponseHeaders["Access-Control-Allow-Credentials"] = "true";
        store.Add(p);

        var found = Scan(actions, "{}")["findings"]!.AsArray();

        Assert.Contains(found, f => f!["category"]!.GetValue<string>() == "cors"
            && f["severity"]!.GetValue<string>() == "high");
    }

    [Fact]
    public void Reflected_query_value_is_reported()
    {
        var (actions, store) = Create();
        store.Add(Html(4, "<html><p>zzREFLECTzz</p></html>", "q=zzREFLECTzz"));

        var found = Scan(actions, "{}")["findings"]!.AsArray();

        Assert.Contains(found, f => f!["category"]!.GetValue<string>() == "reflection"
            && f["severity"]!.GetValue<string>() == "medium");
    }

    [Fact]
    public void Extended_header_checks_report_csp_cors_cache_and_jwt_in_url()
    {
        var p = new PacketModel
        {
            Id = 9,
            Url = "https://example.test/?token=eyJhbGciOiJIUzI1NiJ9.abc.def",
            Method = "GET",
            Scheme = "https",
            StatusCode = 200,
            MimeType = "text/html",
            RequestHeaders = new System.Collections.Specialized.NameValueCollection
            {
                ["Origin"] = "https://attacker.test",
            },
            ResponseHeaders = new System.Collections.Specialized.NameValueCollection
            {
                ["Content-Type"] = "text/html",
                ["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline'",
                ["Access-Control-Allow-Origin"] = "https://attacker.test",
                ["Set-Cookie"] = "sid=abc; Path=/",
            },
        };
        var findings = new List<PassiveScanService.Finding>();
        PassiveScanService.InspectHeaders(p, findings);

        Assert.Contains(findings, f => f.Category == "csp-weak" && f.Severity == "medium");
        Assert.Contains(findings, f => f.Category == "cors" && f.Severity == "low");
        Assert.Contains(findings, f => f.Category == "cache");
        Assert.Contains(findings, f => f.Category == "jwt-url");
    }

    [Fact]
    public void Min_severity_filters_and_limit_is_validated()
    {
        var (actions, store) = Create();
        store.Add(Html(5, "<html>ok</html>"));

        var all = Scan(actions, "{}")["findings"]!.AsArray();
        var highOnly = Scan(actions, "{\"minSeverity\":\"high\"}")["findings"]!.AsArray();
        Assert.True(all.Count > 0);
        Assert.Empty(highOnly);

        Assert.Throws<SecBrowser.Core.Agent.RpcException>(() => actions.PassiveScanSvc.Scan(JsonNode.Parse("{\"limit\":0}")));
    }
}
