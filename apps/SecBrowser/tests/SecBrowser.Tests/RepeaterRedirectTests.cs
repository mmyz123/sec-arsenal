using System.Collections.Specialized;
using System.Text;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Replay;
using Xunit;

namespace SecBrowser.Tests;

public class RepeaterRedirectTests
{
    [Fact]
    public void Cross_host_redirect_switches_to_get_and_drops_cookie()
    {
        var headers = new NameValueCollection { ["Cookie"] = "sid=1", ["X-Trace"] = "keep" };
        var request = new ReplayRequest("http://a.test/p", "POST", headers, Encoding.UTF8.GetBytes("x"));

        var next = RepeaterService.ApplyRedirect(request, "http://b.test/q");

        Assert.Equal("http://b.test/q", next.Url);
        Assert.Equal("GET", next.Method);
        Assert.Null(next.Body);
        Assert.Null(next.Headers["Cookie"]);
        Assert.Equal("keep", next.Headers["X-Trace"]);
    }

    [Fact]
    public void Same_host_relative_redirect_keeps_cookie()
    {
        var headers = new NameValueCollection { ["Cookie"] = "sid=1" };
        var request = new ReplayRequest("http://a.test/dir/page", "GET", headers, null);

        var next = RepeaterService.ApplyRedirect(request, "/other");

        Assert.Equal("http://a.test/other", next.Url);
        Assert.Equal("sid=1", next.Headers["Cookie"]);
    }
}
