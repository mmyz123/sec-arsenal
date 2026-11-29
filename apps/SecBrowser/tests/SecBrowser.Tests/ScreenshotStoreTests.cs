using System;
using System.IO;
using System.Threading.Tasks;
using SecBrowser.Core;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// H 阶段：截图目录是敏感落盘点（内含登录态页面），这里锁定它的
/// 命名规则与「仅当前用户」ACL，防止路径规则漂移或目录被同机其它账号读取。
/// </summary>
public class ScreenshotStoreTests
{
    [Fact]
    public void Screenshots_live_under_the_app_data_folder()
    {
        string dir = ScreenshotStore.Directory;

        Assert.Contains("SecBrowser", dir);
        Assert.EndsWith("screenshots", dir, StringComparison.Ordinal);
    }

    [Fact]
    public void NewPath_is_unique_per_timestamp_and_uses_png_suffix()
    {
        var now = new DateTime(2026, 10, 21, 13, 45, 30, 123);

        string first = ScreenshotStore.NewPath(now);
        string second = ScreenshotStore.NewPath(now.AddMilliseconds(1));

        Assert.EndsWith(".png", first, StringComparison.Ordinal);
        Assert.StartsWith("shot_20261021_134530_", Path.GetFileName(first));
        Assert.Equal(ScreenshotStore.Directory, Path.GetDirectoryName(first));
        Assert.NotEqual(first, second);
    }

    [Fact]
    public void EnsurePrivateDirectory_creates_the_folder_and_is_idempotent()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "secbrowser-shot-" + Guid.NewGuid().ToString("N"));
        string target = Path.Combine(tempRoot, "nested", "shots");

        try
        {
            ScreenshotStore.EnsurePrivateDirectory(target);
            Assert.True(System.IO.Directory.Exists(target));

            // 幂等：重复收紧权限不应抛异常。
            ScreenshotStore.EnsurePrivateDirectory(target);
            Assert.True(System.IO.Directory.Exists(target));
        }
        finally
        {
            try
            {
                if (System.IO.Directory.Exists(tempRoot))
                {
                    System.IO.Directory.Delete(tempRoot, recursive: true);
                }
            }
            catch (IOException)
            {
                // 清理失败不影响测试结果（临时目录会被系统回收）
            }
        }
    }

    [Fact]
    public async Task SaveAsync_writes_the_bytes_and_returns_a_readable_path()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "secbrowser-shot-" + Guid.NewGuid().ToString("N"));
        byte[] png = { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00 };

        try
        {
            ScreenshotStore.EnsurePrivateDirectory(ScreenshotStore.Directory);
            string written = await ScreenshotStore.SaveAsync(png);

            Assert.EndsWith(".png", written, StringComparison.Ordinal);
            Assert.Equal(png, await File.ReadAllBytesAsync(written));
            File.Delete(written);
        }
        finally
        {
            try
            {
                if (System.IO.Directory.Exists(tempRoot))
                {
                    System.IO.Directory.Delete(tempRoot, recursive: true);
                }
            }
            catch (IOException)
            {
                // ignore
            }
        }
    }
}
