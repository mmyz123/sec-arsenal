using SecBrowser.Core.Agent.Rpc;
using Xunit;

namespace SecBrowser.Tests;

public class RpcRegistryTests
{
    [Fact]
    public void Add_and_TryGet_roundtrip()
    {
        var registry = new RpcRegistry().Add("demo.echo", (_, _) => Task.FromResult<object>("ok"));

        Assert.True(registry.TryGet("demo.echo", out var handler));
        Assert.NotNull(handler);
        Assert.False(registry.TryGet("demo.missing", out _));
        Assert.Equal(1, registry.Count);
    }

    [Fact]
    public void Duplicate_registration_throws()
    {
        var registry = new RpcRegistry().Add("demo.echo", (_, _) => Task.FromResult<object>("ok"));

        Assert.Throws<InvalidOperationException>(() =>
            registry.Add("demo.echo", (_, _) => Task.FromResult<object>("again")));
    }

    [Fact]
    public void Validate_reports_missing_and_extra()
    {
        var registry = new RpcRegistry()
            .Add("a.one", (_, _) => Task.FromResult<object>(null!))
            .Add("a.extra", (_, _) => Task.FromResult<object>(null!));

        var ex = Assert.Throws<InvalidOperationException>(() =>
            registry.ValidateAgainstCatalog(new[] { "a.one", "a.two" }));

        Assert.Contains("a.two", ex.Message, StringComparison.Ordinal);
        Assert.Contains("a.extra", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Validate_allows_declared_dispatch_only_extras()
    {
        var registry = new RpcRegistry().Add("a.one", (_, _) => Task.FromResult<object>(null!));

        registry.ValidateAgainstCatalog(Array.Empty<string>(), new HashSet<string>(StringComparer.Ordinal) { "a.one" });
    }
}
