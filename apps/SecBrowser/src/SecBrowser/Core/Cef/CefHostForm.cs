using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using CefSharp;
using CefSharp.WinForms;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Logging;
using SecBrowser.Core.Interop;

namespace SecBrowser.Core.Cef;

/// <summary>
/// Hidden WinForms host that owns the CEF message pump thread. The
/// ChromiumWebBrowser controls are created as children of this form
/// (Dock=Fill). The form is hosted by <see cref="HwndEmbedder"/> as a
/// TOP-LEVEL window owned by the WinUI main window, positioned over the browser
/// panel. Because it is a real top-level window, CEF receives real OS
/// mouse/keyboard input natively (no transparency or WndProc forwarding needed).
/// </summary>
public sealed class CefHostForm : Form
{
    public Panel? DevToolsPanel { get; private set; }
    private Splitter? _splitter;
    private DockStyle _lastDock = DockStyle.Right;
    private double _lastRatio = 0.35;
    private Control? _devtoolsControl;
    public DockStyle LastDock => _lastDock;
    public double LastRatio => _lastRatio;

    /// <summary>打开了 dock DevTools 的标签页浏览器（归属校验用，Hide 时清空）。</summary>
    public ChromiumWebBrowser? DevToolsOwner { get; private set; }

    /// <summary>
    /// 面板中承载 devtools:// 前端页的宿主控件
    /// （CefSharp 151 为 ChromiumHostControl，旧版为 ChromiumWebBrowser；对其可走 CDP 截图通道）。
    /// </summary>
    public Control? DevToolsHostControl
    {
        get
        {
            var panel = DevToolsPanel;
            if (panel != null && panel.Controls.Count > 0)
            {
                return panel.Controls[0];
            }
            return null;
        }
    }

    public CefHostForm()
    {
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        Opacity = 0;
        Size = new Size(1024, 768);
        StartPosition = FormStartPosition.Manual;
        Location = new Point(-2000, -2000);
        Padding = Padding.Empty;

        // 构造时创建并挂载（同线程，避免跨线程 Controls.Add 失败）
        _splitter = new Splitter
        {
            Dock = DockStyle.Right,
            Width = 4,
            BorderStyle = BorderStyle.None,
            BackColor = Color.White,
            Visible = false,
            Margin = Padding.Empty,
        };

        DevToolsPanel = new Panel
        {
            Dock = DockStyle.Right,
            Width = 0,
            Visible = false,
            BackColor = Color.White,
            Margin = Padding.Empty,
            Padding = Padding.Empty,
        };

        Controls.Add(_splitter);
        Controls.Add(DevToolsPanel);

        DevToolsPanel.ControlAdded += (_, e) =>
        {
            AttachDevToolsControl(e.Control);
            ScheduleDevToolsFix();
        };
        DevToolsPanel.ControlRemoved += (_, e) =>
        {
            if (ReferenceEquals(_devtoolsControl, e.Control))
            {
                DetachDevToolsControl();
            }
        };

        _splitter.SplitterMoved += (_, _) =>
        {
            if (DevToolsPanel == null) return;
            _lastRatio = _lastDock == DockStyle.Right
                ? (double)DevToolsPanel.Width / Math.Max(ClientSize.Width, 1)
                : (double)DevToolsPanel.Height / Math.Max(ClientSize.Height, 1);
        };
    }

    public void ShowDevToolsDockedPanel(ChromiumWebBrowser browser, DockStyle dock, double ratio)
    {
        _lastDock = dock;
        ratio = Math.Clamp(ratio, 0.1, 0.9);
        _lastRatio = ratio;
        DevToolsOwner = browser;

        try
        {
            var panel = DevToolsPanel!;
            bool alreadyOpen = panel.Visible && panel.Controls.Count > 0;
            panel.Dock = dock;
            int size = dock == DockStyle.Right
                ? (int)(ClientSize.Width * ratio)
                : (int)(ClientSize.Height * ratio);
            panel.Width = dock == DockStyle.Right ? Math.Max(size, 100) : 0;
            panel.Height = dock == DockStyle.Bottom ? Math.Max(size, 100) : 0;
            panel.Visible = true;
            if (_splitter != null)
            {
                _splitter.Dock = dock;
                _splitter.Width = 4;
                _splitter.Visible = true;
            }
            PerformLayout();

            if (panel.Parent == null)
            {
                LogService.Error("[DT] panel.Parent 为 null，无法显示 DevTools");
                return;
            }

            if (alreadyOpen)
            {
                return;
            }

            ClearDevToolsChildren(panel);
            browser.ShowDevToolsDocked(panel, "DevTools", DockStyle.Fill, -1, -1);
            ScheduleDevToolsFix();
            ForceRepaint();
        }
        catch (Exception ex)
        {
            LogService.Error("[DT] ShowDevToolsDockedPanel 异常", ex);
        }
    }

    public void HideDevToolsPanel()
    {
        DevToolsOwner = null;
        try
        {
            if (DevToolsPanel != null)
            {
                DevToolsPanel.Visible = false;
                DevToolsPanel.Width = 0;
                DevToolsPanel.Height = 0;
                ClearDevToolsChildren(DevToolsPanel);
            }
            if (_splitter != null)
            {
                _splitter.Visible = false;
                _splitter.Width = 0;
            }
            ForceRepaint();
        }
        catch { /* WinForms teardown is best-effort */ }
    }

    private void ForceRepaint()
    {
        try
        {
            RedrawWindow(Handle, IntPtr.Zero, IntPtr.Zero,
                RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
            DwmFlush();
        }
        catch { /* WinForms teardown is best-effort */ }
    }

    private const uint RDW_INVALIDATE = 0x0001;
    private const uint RDW_ERASE = 0x0004;
    private const uint RDW_ALLCHILDREN = 0x0080;
    private const uint RDW_UPDATENOW = 0x0100;

    [DllImport("user32.dll")]
    private static extern bool RedrawWindow(IntPtr hWnd, IntPtr lprcUpdate, IntPtr hrgnUpdate, uint flags);

    [DllImport("dwmapi.dll")]
    private static extern int DwmFlush();

    private static void ClearDevToolsChildren(Panel panel)
    {
        for (int i = panel.Controls.Count - 1; i >= 0; i--)
        {
            var c = panel.Controls[i];
            try { panel.Controls.RemoveAt(i); } catch { /* WinForms teardown is best-effort */ }
            try { if (!c.IsDisposed) c.Dispose(); } catch { /* WinForms teardown is best-effort */ }
        }
        try { panel.PerformLayout(); panel.Invalidate(); } catch { /* WinForms teardown is best-effort */ }
    }

    private void AttachDevToolsControl(Control? ctl)
    {
        if (ctl == null)
        {
            return;
        }

        if (ReferenceEquals(_devtoolsControl, ctl)) return;

        DetachDevToolsControl();
        _devtoolsControl = ctl;
        ctl.Resize += OnDevtoolsControlResize;
    }

    private void DetachDevToolsControl()
    {
        var c = _devtoolsControl;
        _devtoolsControl = null;
        if (c == null) return;
        try { c.Resize -= OnDevtoolsControlResize; } catch { /* event unhook is best-effort */ }
    }

    private void OnDevtoolsControlResize(object? sender, EventArgs e) => FixDevToolsNativeSize();

    private void ScheduleDevToolsFix()
    {
        PostDevToolsFix();
        BackgroundWork.Run("devtools-native-fix", async () =>
        {
            await Task.Delay(250).ConfigureAwait(false);
            PostDevToolsFix();
            await Task.Delay(750).ConfigureAwait(false);
            PostDevToolsFix();
        });
    }

    private void PostDevToolsFix()
    {
        try
        {
            if (IsHandleCreated)
            {
                BeginInvoke(new Action(FixDevToolsNativeSize));
            }
            else
            {
                FixDevToolsNativeSize();
            }
        }
        catch
        {
            // 窗口已销毁时忽略
        }
    }

    /// <summary>
    /// CefSharp 托管 DevTools 时原生 Chrome 窗口按 DPI 多缩放了 1.25 倍
    /// （逻辑尺寸被显式乘过一次、SetWindowPos 又被系统乘一次），导致内容
    /// 超出面板被裁切。此处把原生子窗口强制对齐到宿主控件的客户区。
    /// </summary>
    private void FixDevToolsNativeSize()
    {
        try
        {
            var panel = DevToolsPanel;
            if (panel == null || !panel.Visible || panel.Controls.Count == 0)
            {
                return;
            }

            var ctl = panel.Controls[0];
            if (!ReferenceEquals(ctl, _devtoolsControl))
            {
                AttachDevToolsControl(ctl);
            }
            if (!ctl.IsHandleCreated)
            {
                return;
            }

            var native = NativeMethods.GetWindow(ctl.Handle, NativeMethods.GW_CHILD);
            if (native == IntPtr.Zero)
            {
                return;
            }

            var size = ctl.ClientSize;
            if (size.Width < 1 || size.Height < 1)
            {
                return;
            }

            NativeMethods.SetWindowPos(
                native, IntPtr.Zero, 0, 0, size.Width, size.Height,
                NativeMethods.SWP_NOZORDER | NativeMethods.SWP_NOACTIVATE);
        }
        catch
        {
            // 修正失败不影响功能，DevTools 仅按原尺寸显示
        }
    }

    public void ToggleDevTools(ChromiumWebBrowser browser)
    {
        try
        {
            bool isOpen = DevToolsPanel != null && DevToolsPanel.Visible;
            if (isOpen)
            {
                try { browser.CloseDevTools(); } catch { /* browser close is best-effort */ }
                HideDevToolsPanel();
                try { browser.Focus(); } catch { /* focus is best-effort */ }
            }
            else
            {
                ShowDevToolsDockedPanel(browser, _lastDock, _lastRatio);
            }
        }
        catch (Exception ex)
        {
            LogService.Error("[DT] ToggleDevTools 异常", ex);
        }
    }

    /// <summary>DevTools 面板是否真实可见（open 后 sanity 检查用）。</summary>
    public bool IsDevToolsShown()
    {
        try
        {
            return DevToolsPanel != null && DevToolsPanel.Visible && DevToolsPanel.Parent != null && DevToolsPanel.Controls.Count > 0;
        }
        catch
        {
            return false;
        }
    }

    public void ResizeDevToolsPanel(double ratio, DockStyle? dock = null)
    {
        if (DevToolsPanel == null || !DevToolsPanel.Visible)
        {
            throw new InvalidOperationException("DevTools 未打开，请先 openDevTools");
        }
        ratio = Math.Clamp(ratio, 0.1, 0.9);
        var d = dock ?? _lastDock;
        _lastDock = d;
        _lastRatio = ratio;

        try
        {
            var panel = DevToolsPanel!;
            panel.Dock = d;
            int size = d == DockStyle.Right
                ? (int)(ClientSize.Width * ratio)
                : (int)(ClientSize.Height * ratio);
            panel.Width = d == DockStyle.Right ? Math.Max(size, 100) : 0;
            panel.Height = d == DockStyle.Bottom ? Math.Max(size, 100) : 0;
            if (_splitter != null) _splitter.Dock = d;
            PerformLayout();
            ScheduleDevToolsFix();
            ForceRepaint();
        }
        catch (Exception ex) { LogService.Error("[DT] ResizeDevToolsPanel 异常", ex); }
    }
}