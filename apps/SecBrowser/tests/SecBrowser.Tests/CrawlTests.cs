using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

public class CrawlTests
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
    public void Links_are_extracted_and_resolved()
    {
        var baseUri = new Uri("https://example.test/dir/page.html");
        string html = "<a href='/a'>A</a><form action='submit'></form>"
            + "<script src='../js/app.js'></script>"
            + "<a href='javascript:void(0)'>x</a>"
            + "<a href='https://other.test/x'>ext</a>";

        var links = CrawlService.ExtractLinks(html, baseUri);

        Assert.Contains("https://example.test/a", links);
        Assert.Contains("https://example.test/dir/submit", links);
        Assert.Contains("https://example.test/js/app.js", links);
        Assert.Contains("https://other.test/x", links);
        Assert.DoesNotContain(links, l => l.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Discovery_files_yield_sitemap_urls()
    {
        var baseUri = new Uri("https://example.test/");
        var robots = "User-agent: *\nSitemap: https://example.test/sitemap.xml\n";
        var sitemap = "<urlset><url><loc>https://example.test/a</loc></url><url><loc>/b</loc></url></urlset>";

        var urls = CrawlService.ParseDiscovery(robots + sitemap, baseUri);

        Assert.Contains("https://example.test/sitemap.xml", urls);
        Assert.Contains("https://example.test/a", urls);
        Assert.Contains("https://example.test/b", urls);
    }

    [Fact]
    public async Task Non_http_start_url_is_rejected()
    {
        var actions = CreateActions();
        await Assert.ThrowsAsync<RpcException>(() => actions.CrawlSvc.CrawlAsync(
            JsonNode.Parse("{\"startUrl\":\"ftp://x\"}"), CancellationToken.None));
    }

    [Fact]
    public async Task Invalid_limits_are_rejected()
    {
        var actions = CreateActions();
        await Assert.ThrowsAsync<RpcException>(() => actions.CrawlSvc.CrawlAsync(JsonNode.Parse(
            "{\"startUrl\":\"http://example.test/\",\"maxPages\":0}"), CancellationToken.None));
    }
}
