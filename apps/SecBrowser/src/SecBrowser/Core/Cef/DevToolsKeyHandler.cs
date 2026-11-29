using CefSharp;
using CefSharp.WinForms;
using SecBrowser.Core.Logging;

namespace SecBrowser.Core.Cef;

public sealed class DevToolsKeyHandler : IKeyboardHandler
{
    private readonly CefHostForm _form;

    public DevToolsKeyHandler(CefHostForm form) => _form = form;

    public bool OnPreKeyEvent(IWebBrowser chromiumWebBrowser, IBrowser browser, KeyType type,
        int windowsKeyCode, int nativeKeyCode, CefEventFlags modifiers, bool isSystemKey,
        ref bool skipDelay)
    {
        if (windowsKeyCode == 123 && type == KeyType.KeyUp)
        {
            try
            {
                if (chromiumWebBrowser is ChromiumWebBrowser b)
                {
                    // OnPreKeyEvent 跑在 CEF UI 线程（MultiThreadedMessageLoop），
                    // 而 DevToolsPanel 创建于泵线程，必须 marshal 回去否则
                    // Controls.Add 抛跨线程 ArgumentException。
                    var form = _form;
                    if (form.IsDisposed) return true;
                    if (form.InvokeRequired)
                    {
                        form.BeginInvoke((Action)(() => form.ToggleDevTools(b)));
                    }
                    else
                    {
                        form.ToggleDevTools(b);
                    }
                }
            }
            catch (Exception ex)
            {
                LogService.Error("[DT] F12 handler 异常", ex);
            }
            return true;
        }
        return false;
    }

    public bool OnKeyEvent(IWebBrowser chromiumWebBrowser, IBrowser browser, KeyType type,
        int windowsKeyCode, int nativeKeyCode, CefEventFlags modifiers, bool isSystemKey)
    {
        return false;
    }
}
