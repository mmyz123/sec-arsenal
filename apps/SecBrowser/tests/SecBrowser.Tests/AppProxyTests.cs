using SecBrowser;
using Xunit;

namespace SecBrowser.Tests;

public class AppProxyTests
{
    [Theory]
    [InlineData("127.0.0.1:8892", "http://127.0.0.1:8892")]
    [InlineData("proxy.example.com:8080", "http://proxy.example.com:8080")]
    [InlineData("http://127.0.0.1:8892", "http://127.0.0.1:8892")]
    [InlineData("https://proxy.example.com", "https://proxy.example.com")]
    [InlineData("socks5://127.0.0.1:1080", "socks5://127.0.0.1:1080")]
    public void Proxy_values_are_normalized_for_cef(string raw, string expected)
    {
        Assert.Equal(expected, App.NormalizeProxyValue(raw));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Empty_proxy_value_is_null(string? raw)
    {
        Assert.Null(App.NormalizeProxyValue(raw));
    }

    [Fact]
    public void Disable_http2_flag_is_detected()
    {
        Assert.True(App.WantsDisableHttp2(new[] { "exe", "--disable-http2", "--no-restore" }));
        Assert.False(App.WantsDisableHttp2(new[] { "exe", "--no-restore" }));
    }
}
