using SecBrowser.Core.Packets;
using SecBrowser.ViewModels;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// F 阶段：导航决策从窗口后台代码沉到 MainViewModel。
/// 这里覆盖「什么算一次导航」，视图侧只负责执行 NavigateRequested。
/// </summary>
public class MainViewModelTests
{
    private static MainViewModel CreateViewModel() =>
        new(new PacketInterceptorService());

    [Theory]
    [InlineData("example.com", "https://example.com")]
    [InlineData("  example.com  ", "https://example.com")]
    [InlineData("http://a.test/x", "http://a.test/x")]
    [InlineData("about:blank", "https://about:blank")]
    public void NormalizeAddress_adds_scheme_when_missing(string input, string expected)
    {
        Assert.Equal(expected, MainViewModel.NormalizeAddress(input));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void NormalizeAddress_rejects_blank_input(string? input)
    {
        Assert.Null(MainViewModel.NormalizeAddress(input));
    }

    [Fact]
    public void TryRequestNavigate_raises_the_intent_once_with_normalized_url()
    {
        var vm = CreateViewModel();
        var urls = new List<string>();
        vm.NavigateRequested += urls.Add;

        Assert.True(vm.TryRequestNavigate("example.com"));

        Assert.Equal(new[] { "https://example.com" }, urls);
    }

    [Fact]
    public void TryRequestNavigate_does_nothing_for_blank_input()
    {
        var vm = CreateViewModel();
        int calls = 0;
        vm.NavigateRequested += _ => calls++;

        Assert.False(vm.TryRequestNavigate(""));
        Assert.False(vm.TryRequestNavigate(null));
        Assert.Equal(0, calls);
    }

    [Fact]
    public void TryRequestNavigate_without_subscriber_still_reports_handled()
    {
        var vm = CreateViewModel();

        Assert.True(vm.TryRequestNavigate("a.test"));
        Assert.False(vm.TryRequestNavigate(" "));
    }

    [Fact]
    public void UpdateTabTitle_publishes_to_TabTitle()
    {
        var vm = CreateViewModel();

        vm.UpdateTabTitle("百度一下");

        Assert.Equal("百度一下", vm.TabTitle);
    }
}
