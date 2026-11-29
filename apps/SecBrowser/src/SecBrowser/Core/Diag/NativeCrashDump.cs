using SecBrowser.Core.Logging;
using System;
using System.IO;
using System.Runtime.InteropServices;

namespace SecBrowser.Core.Diag;

/// <summary>
/// Registers a NATIVE vectored exception handler (crashdump.dll) that writes a
/// full minidump when the process hits a native access violation (0xc0000005) —
/// e.g. a libcef crash that otherwise terminates silently. A native handler is
/// required because a managed VEH handler cannot safely execute CLR code at the
/// moment of an unhandled native AV. Register this AFTER Cef.Initialize so it
/// sits ahead of Chromium's own crashpad handler in the vectored chain and gets
/// to write the dump first.
/// </summary>
internal static class NativeCrashDump
{
    [DllImport("crashdump.dll")]
    private static extern void RegisterCrashDump([MarshalAs(UnmanagedType.LPStr)] string path);

    // O21(2026-10-15): 幂等守卫——Install() 在 CefHost.cs 中被两处调用
    // （Cef.Initialize 之后 + 每个 CreateBrowser），原先每次都会带时间戳新路径
    // 再 RegisterCrashDump 一次，handler 链随开标签数叠加且 dump 路径抖动。
    // 0=未装，1=已装；失败时回退为 0 允许下次调用重试。
    private static int _installed;

    public static void Install()
    {
        if (System.Threading.Interlocked.Exchange(ref _installed, 1) == 1)
        {
            return; // O21: 已安装——保持首次「Cef.Initialize 之后」注册的链顺序，不重复注册
        }

        try
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SecBrowser", "crashdumps");
            Directory.CreateDirectory(dir);
            string dmp = Path.Combine(dir, "crash-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".dmp");
            RegisterCrashDump(dmp);
            LogService.Info("Native crash-dump handler installed -> " + dmp);
        }
        catch (Exception ex)
        {
            System.Threading.Interlocked.Exchange(ref _installed, 0); // 注册失败→允许重试
            LogService.Error("NativeCrashDump install failed", ex);
        }
    }
}
