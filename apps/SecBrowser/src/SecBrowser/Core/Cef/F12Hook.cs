using System.Runtime.InteropServices;
using SecBrowser.Core.Logging;

namespace SecBrowser.Core.Cef;

/// <summary>
/// WH_KEYBOARD_LL 低级键盘钩子，安装在 CEF 泵线程上（该线程有消息循环）。
/// 当前台窗口属于本进程时拦截 F12 并调用 <see cref="ToggleHandler"/> 切换
/// 活动标签页的 DevTools 停靠面板，与 F12 无关的按键一律放行。
/// 拦截成功时 F12 不会到达任何窗口，因此 <see cref="DevToolsKeyHandler"/>
/// 中的 F12 分支不会重复触发；钩子安装失败时回落到该 handler。
/// </summary>
internal static class F12Hook
{
    private const int WH_KEYBOARD_LL = 13;
    private const int WM_KEYDOWN = 0x0100;
    private const int WM_KEYUP = 0x0101;
    private const int WM_SYSKEYDOWN = 0x0104;
    private const int WM_SYSKEYUP = 0x0105;
    private const int VK_F12 = 0x7B;

    private static IntPtr _hookId = IntPtr.Zero;
    private static LowLevelKeyboardProc? _proc;

    /// <summary>F12 按下时执行的回调（运行在 CEF 泵线程）。由 MainWindow 设置。</summary>
    public static Action? ToggleHandler { get; set; }

    public static void Install()
    {
        if (_hookId != IntPtr.Zero) return;
        try
        {
            _proc ??= HookCallback;
            _hookId = SetWindowsHookEx(WH_KEYBOARD_LL, _proc, GetModuleHandle(null), 0);
            if (_hookId == IntPtr.Zero)
            {
                LogService.Error($"[F12] SetWindowsHookEx 失败，win32={Marshal.GetLastWin32Error()}（回退到 KeyboardHandler）");
            }
        }
        catch (Exception ex)
        {
            _hookId = IntPtr.Zero;
            LogService.Error("[F12] 钩子安装异常，回退到 KeyboardHandler", ex);
        }
    }

    public static void Uninstall()
    {
        if (_hookId == IntPtr.Zero) return;
        try { UnhookWindowsHookEx(_hookId); } catch { /* unhook during shutdown is best-effort */ }
        _hookId = IntPtr.Zero;
    }

    private static IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        try
        {
            if (nCode >= 0)
            {
                int msg = (int)wParam;
                if (msg == WM_KEYDOWN || msg == WM_KEYUP || msg == WM_SYSKEYDOWN || msg == WM_SYSKEYUP)
                {
                    var kbd = Marshal.PtrToStructure<KBDLLHOOKSTRUCT>(lParam);
                    if (kbd.vkCode == VK_F12 && IsForegroundThisProcess())
                        {
                            if (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN)
                            {
                                var handler = ToggleHandler;
                                if (handler != null)
                                {
                                    // 不在钩子回调里同步执行：LL 钩子回调超过
                                    // LowLevelHooksTimeout(约300ms) 会被系统静默摘除，
                                    // ShowDevToolsDocked 可能阻塞，所以丢线程池执行。
                                    ThreadPool.UnsafeQueueUserWorkItem(_ =>
                                    {
                                        try { handler(); }
                                        catch (Exception ex) { LogService.Error("[F12] toggle 异常", ex); }
                                    }, null);
                                }
                            }
                            return (IntPtr)1;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            LogService.Error("[F12] 钩子回调异常", ex);
        }

        return CallNextHookEx(_hookId, nCode, wParam, lParam);
    }

    private static bool IsForegroundThisProcess()
    {
        var fg = GetForegroundWindow();
        if (fg == IntPtr.Zero) return false;
        GetWindowThreadProcessId(fg, out uint pid);
        return pid == (uint)Environment.ProcessId;
    }

    private delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct KBDLLHOOKSTRUCT
    {
        public uint vkCode;
        public uint scanCode;
        public uint flags;
        public uint time;
        public IntPtr dwExtraInfo;
    }

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern IntPtr SetWindowsHookEx(int idHook, LowLevelKeyboardProc lpfn, IntPtr hMod, uint dwThreadId);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnhookWindowsHookEx(IntPtr hhk);

    [DllImport("user32.dll")]
    private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr GetModuleHandle(string? lpModuleName);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
}