using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

public class RpcOriginGuardTests
{
    [Theory]
    [InlineData("127.0.0.1", null)]
    [InlineData("localhost", null)]
    [InlineData("::1", null)]
    [InlineData("[::1]", null)]
    public void Loopback_without_origin_is_trusted(string host, string? origin)
    {
        Assert.True(RpcOriginGuard.IsTrusted(host, origin));
    }

    [Fact]
    public void Loopback_with_loopback_origin_is_trusted()
    {
        Assert.True(RpcOriginGuard.IsTrusted("127.0.0.1", "http://127.0.0.1:8000"));
        Assert.True(RpcOriginGuard.IsTrusted("localhost", "https://localhost"));
    }

    [Theory]
    [InlineData("evil.example", null)]
    [InlineData("192.168.1.10", null)]
    [InlineData("", null)]
    [InlineData("127.0.0.1", "http://evil.example")]
    [InlineData("127.0.0.1", "null")]
    [InlineData("127.0.0.1", "not a uri")]
    public void Non_loopback_host_or_origin_is_rejected(string host, string? origin)
    {
        Assert.False(RpcOriginGuard.IsTrusted(host, origin));
    }

    // ===== H 阶段：可选本机令牌 =====

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Token_check_is_disabled_when_no_token_is_configured(string? expected)
    {
        Assert.True(RpcOriginGuard.IsTokenAcceptable(expected, null));
        Assert.True(RpcOriginGuard.IsTokenAcceptable(expected, "anything"));
    }

    [Fact]
    public void Token_check_requires_an_exact_match_when_configured()
    {
        Assert.True(RpcOriginGuard.IsTokenAcceptable("s3cret", "s3cret"));
        Assert.False(RpcOriginGuard.IsTokenAcceptable("s3cret", "s3cres"));
        Assert.False(RpcOriginGuard.IsTokenAcceptable("s3cret", "S3CRET"));
        Assert.False(RpcOriginGuard.IsTokenAcceptable("s3cret", "s3cret "));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("wrong")]
    public void Missing_or_wrong_token_is_rejected(string? provided)
    {
        Assert.False(RpcOriginGuard.IsTokenAcceptable("s3cret", provided));
    }
}
