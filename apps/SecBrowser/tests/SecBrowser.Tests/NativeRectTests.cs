using SecBrowser.Core.Interop;
using Xunit;

namespace SecBrowser.Tests;

public class NativeRectTests
{
    [Fact]
    public void Width_and_height_are_derived_from_edges()
    {
        var rect = new NativeMethods.RECT
        {
            Left = 10,
            Top = 20,
            Right = 138,
            Bottom = 108,
        };

        Assert.Equal(128, rect.Width);
        Assert.Equal(88, rect.Height);
    }

    [Fact]
    public void Negative_origin_is_supported_multi_monitor()
    {
        var rect = new NativeMethods.RECT
        {
            Left = -1920,
            Top = -100,
            Right = 0,
            Bottom = 980,
        };

        Assert.Equal(1920, rect.Width);
        Assert.Equal(1080, rect.Height);
    }
}
