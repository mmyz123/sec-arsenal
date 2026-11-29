using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// 覆盖 DevTools 截图合成前的尺寸自校验（纯函数）：
/// 面板宽容 4px，页面宽容忍滚动条带（约 17 CSS px），高严判 4px。
/// </summary>
public class ScreenshotSizeWarningTests
{
    [Fact]
    public void Matching_sizes_produce_no_warning()
    {
        Assert.Null(DevToolsService.BuildSizeWarnings(
            pageW: 1280, pageH: 720,
            panelW: 900, panelH: 700,
            pageExp: new[] { 1280, 720 },
            dsf: 1.0,
            ctlW: 900, ctlH: 700));
    }

    [Fact]
    public void Scrollbar_band_on_page_width_is_tolerated()
    {
        // 页面宽比视口多 15 CSS px（经典滚动条宽度），高一致 → 不应报警。
        Assert.Null(DevToolsService.BuildSizeWarnings(
            pageW: 1295, pageH: 720,
            panelW: 900, panelH: 700,
            pageExp: new[] { 1280, 720 },
            dsf: 1.0,
            ctlW: 900, ctlH: 700));
    }

    [Fact]
    public void Page_width_beyond_scrollbar_band_warns()
    {
        string? warn = DevToolsService.BuildSizeWarnings(
            pageW: 1310, pageH: 720,
            panelW: 900, panelH: 700,
            pageExp: new[] { 1280, 720 },
            dsf: 1.0,
            ctlW: 900, ctlH: 700);

        Assert.NotNull(warn);
        Assert.Contains("page src=1310x720", warn!, StringComparison.Ordinal);
    }

    [Fact]
    public void Page_height_is_checked_strictly()
    {
        string? warn = DevToolsService.BuildSizeWarnings(
            pageW: 1280, pageH: 725,
            panelW: 900, panelH: 700,
            pageExp: new[] { 1280, 720 },
            dsf: 1.0,
            ctlW: 900, ctlH: 700);

        Assert.NotNull(warn);
        Assert.Contains("dy=5", warn!, StringComparison.Ordinal);
    }

    [Fact]
    public void Missing_expected_page_size_skips_page_check()
    {
        Assert.Null(DevToolsService.BuildSizeWarnings(
            pageW: 4000, pageH: 9000,
            panelW: 900, panelH: 700,
            pageExp: null,
            dsf: 1.0,
            ctlW: 900, ctlH: 700));
    }

    [Fact]
    public void Dpi_scaled_client_size_is_accepted()
    {
        // 150% 缩放：控件 ClientSize 为 DIP(600x400)，面板源图为设备像素(900x600)。
        Assert.Null(DevToolsService.BuildSizeWarnings(
            pageW: 1280, pageH: 720,
            panelW: 900, panelH: 600,
            pageExp: new[] { 1280, 720 },
            dsf: 1.5,
            ctlW: 600, ctlH: 400));
    }

    [Fact]
    public void Panel_size_mismatch_warns_with_deltas()
    {
        string? warn = DevToolsService.BuildSizeWarnings(
            pageW: 1280, pageH: 720,
            panelW: 800, panelH: 500,
            pageExp: null,
            dsf: 1.0,
            ctlW: 900, ctlH: 700);

        Assert.NotNull(warn);
        Assert.Contains("panel src=800x500", warn!, StringComparison.Ordinal);
        Assert.Contains("dx=-100", warn!, StringComparison.Ordinal);
        Assert.Contains("dy=-200", warn!, StringComparison.Ordinal);
    }

    [Fact]
    public void Both_page_and_panel_warnings_are_joined()
    {
        string? warn = DevToolsService.BuildSizeWarnings(
            pageW: 2000, pageH: 9000,
            panelW: 800, panelH: 500,
            pageExp: new[] { 1280, 720 },
            dsf: 1.0,
            ctlW: 900, ctlH: 700);

        Assert.NotNull(warn);
        Assert.Contains("panel src=", warn!, StringComparison.Ordinal);
        Assert.Contains("page src=", warn!, StringComparison.Ordinal);
        Assert.Contains("; ", warn!, StringComparison.Ordinal);
    }
}
