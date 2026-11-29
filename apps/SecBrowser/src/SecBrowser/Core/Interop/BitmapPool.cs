using System.Collections.Concurrent;

namespace SecBrowser.Core.Interop;

/// <summary>
/// plan §3.4 / O15-残：大尺寸截图 Bitmap 池化——按 (w,h) 精确分桶复用，降低 LOH churn。
/// 复用前提：所有使用点均为「全幅覆写」（CopyFromScreen 全窗 / Graphics.Clear 全幅）；
/// 失败路径必须 useable=false 归还，防止半途内容被复用。并发上限与 ScreenshotGate(3) 对齐。
/// </summary>
internal static class BitmapPool
{
    private static readonly ConcurrentDictionary<(int W, int H), ConcurrentBag<System.Drawing.Bitmap>> _pools = new();
    private const int MaxPerSize = 3;

    public static System.Drawing.Bitmap Rent(int w, int h)
    {
        if (_pools.TryGetValue((w, h), out var bag) && bag.TryTake(out var bmp))
        {
            return bmp;
        }

        return new System.Drawing.Bitmap(w, h);
    }

    public static void Return(System.Drawing.Bitmap bmp, bool useable)
    {
        if (!useable)
        {
            bmp.Dispose();
            return;
        }

        var bag = _pools.GetOrAdd((bmp.Width, bmp.Height), _ => new ConcurrentBag<System.Drawing.Bitmap>());
        if (bag.Count < MaxPerSize)
        {
            bag.Add(bmp);
        }
        else
        {
            bmp.Dispose();
        }
    }
}
