using CefSharp;
using CefSharp.WinForms;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;
using SecBrowser.Core.Interop;
using SecBrowser.Core.Logging;
using System.Windows.Forms;

namespace SecBrowser.Core.Cef;

/// <summary>
/// Embeds the CEF browser by hosting the WinForms <c>CefHostForm</c> (which owns
/// the <c>ChromiumWebBrowser</c> control via Dock=Fill) as a TOP-LEVEL window
/// OWNED by the WinUI main window, positioned exactly over the browser panel.
///
/// This is what makes manual mouse/keyboard input work: a top-level window
/// receives real OS focus and activation, so CEF processes clicks and keystrokes
/// natively — no input hooks, hit-test transparency, or WndProc forwarding needed.
/// The form is owned (not parented) by the WinUI window so it stays above the
/// panel and is grouped with the app (no separate taskbar/Alt-Tab entry).
///
    /// </summary>
internal sealed class HwndEmbedder : IDisposable
{
    private readonly FrameworkElement _hostElement;
    private readonly FrameworkElement _rootElement;
    private readonly IntPtr _parentWindow;
    private readonly Microsoft.UI.Dispatching.DispatcherQueue _uiQueue;
    private readonly BrowserTab _tab;
    private IntPtr _childHwnd;
    private bool _disposed;
    private bool _attached;
    private int _lastX = -1, _lastY = -1, _lastW = -1, _lastH = -1;
    private double _zoomLevel;

    public HwndEmbedder(BrowserTab tab, FrameworkElement hostElement, FrameworkElement rootElement, IntPtr parentWindow)
    {
        _tab = tab;
        _hostElement = hostElement;
        _rootElement = rootElement;
        _parentWindow = parentWindow;
        _uiQueue = Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread();

        _hostElement.LayoutUpdated += OnLayoutUpdated;
        _hostElement.SizeChanged += OnSizeChanged;
    }

    public IntPtr ChildHwnd => _childHwnd;

    public void AttachChild(IntPtr formHwnd)
    {
        if (_attached || formHwnd == IntPtr.Zero)
        {
            return;
        }

        _attached = true;
        _childHwnd = formHwnd;

        CefHost.Instance.RunOnCefThread(() =>
        {
            try
            {
                var form = _tab.HostForm;
                if (form != null)
                {
                    // Host the CEF host FORM as a TOP-LEVEL window OWNED by the WinUI
                    // main window (NOT parented as a child of the XAML island). An owned
                    // top-level window keeps CEF above the panel and grouped with the
                    // app, and — crucially — lets CEF receive real mouse/keyboard input
                    // natively. Reparenting it as a child (SetParent) breaks activation,
                    // and WinUI's DesktopChildSiteBridge would otherwise swallow the input.
                    NativeMethods.SetWindowLongPtr(form.Handle, NativeMethods.GWL_HWNDPARENT, _parentWindow);

                    form.Opacity = 1;
                    form.Visible = true;
                    _tab.Browser.Visible = true;
                }
            }
            catch (Exception ex)
            {
                LogService.Error("Embedder attach failed: " + ex.Message);
            }
        });

        UpdatePosition();
    }

    public void ZoomIn() => ApplyZoom(1);
    public void ZoomOut() => ApplyZoom(-1);

    private void ApplyZoom(double step)
    {
        CefHost.Instance.RunOnCefThread(() =>
        {
            try
            {
                var host = _tab.Browser.GetBrowserHost();
                if (host == null)
                {
                    return;
                }

                _zoomLevel = Math.Clamp(_zoomLevel + step, -5, 5);
                host.SetZoomLevel(_zoomLevel);
            }
            catch
            {
                // ignore
            }
        });
    }

    public void Reposition() => UpdatePosition();

    private void UpdatePosition()
    {
        if (!_attached || _childHwnd == IntPtr.Zero || _disposed)
        {
            return;
        }

        if (double.IsNaN(_hostElement.ActualWidth) || double.IsNaN(_hostElement.ActualHeight) ||
            _hostElement.ActualWidth < 1 || _hostElement.ActualHeight < 1)
        {
            return;
        }

        var transform = _hostElement.TransformToVisual(_rootElement);
        var topLeft = transform.TransformPoint(new Windows.Foundation.Point(0, 0));

        double scale = _hostElement.XamlRoot?.RasterizationScale ?? 1.0;
        int dx = (int)Math.Round(topLeft.X * scale);
        int dy = (int)Math.Round(topLeft.Y * scale);
        int w = (int)Math.Round(_hostElement.ActualWidth * scale);
        int h = (int)Math.Round(_hostElement.ActualHeight * scale);

        // The browser FORM is a top-level window, so it is positioned using
        // absolute screen coordinates. Compute the screen point of the panel's
        // top-left.
        var clientOrigin = new NativeMethods.POINT { X = 0, Y = 0 };
        NativeMethods.ClientToScreen(_parentWindow, ref clientOrigin);
        int x = clientOrigin.X + dx;
        int y = clientOrigin.Y + dy;

        if (x == _lastX && y == _lastY && w == _lastW && h == _lastH)
        {
            return;
        }

        _lastX = x; _lastY = y; _lastW = w; _lastH = h;

        NativeMethods.MoveWindow(_childHwnd, x, y, w, h, true);

        // Tell CEF the viewport changed so it re-renders at the new size.
        CefHost.Instance.RunOnCefThread(() =>
        {
            try
            {
                _tab.Browser.GetBrowserHost()?.NotifyMoveOrResizeStarted();
            }
            catch
            {
                // ignore
            }
        });
    }

        private void OnLayoutUpdated(object? sender, object? e) => UpdatePosition();
    private void OnSizeChanged(object sender, SizeChangedEventArgs e) => UpdatePosition();

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _hostElement.LayoutUpdated -= OnLayoutUpdated;
        _hostElement.SizeChanged -= OnSizeChanged;

        if (_childHwnd != IntPtr.Zero)
        {
            NativeMethods.SetWindowLongPtr(_childHwnd, NativeMethods.GWL_HWNDPARENT, IntPtr.Zero);
            _childHwnd = IntPtr.Zero;
        }
    }
}
