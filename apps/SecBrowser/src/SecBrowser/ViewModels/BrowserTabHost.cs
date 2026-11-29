using SecBrowser.Core.Cef;
using SecBrowser.Core.Packets;

namespace SecBrowser.ViewModels;

/// <summary>
/// Owns a single browser tab: its CEF browser + its request handler.
/// 从 MainWindow.xaml.cs 抽出（F 阶段），窗口后台代码只保留窗口生命周期与原生句柄。
/// </summary>
internal sealed class BrowserTabHost : IDisposable
{
    private readonly PacketInterceptorService _capture;

    public BrowserTabHost(string url, PacketInterceptorService capture, Action<string>? onPopup = null)    {
        _capture = capture;
        Id = Guid.NewGuid();
        var handler = capture.CreateCaptureHandler(1);
        Tab = CefHost.Instance.CreateBrowser(url, handler, onPopup);
        Tab.TitleChanged += OnTitleChanged;
        Tab.AddressChanged += OnAddressChanged;
        Tab.LoadingStateChanged += OnLoadingChanged;
    }

    public Guid Id { get; }
    public BrowserTab Tab { get; }
    public string Title => Tab.Title;
    public string Address => Tab.Address;
    public bool IsLoading => Tab.IsLoading;
    public bool IsEmbedded { get; set; }

    public event EventHandler? TitleChanged;
    public event EventHandler? AddressChanged;
    public event EventHandler? LoadingChanged;

    private void OnTitleChanged(object? sender, EventArgs e) => TitleChanged?.Invoke(this, e);
    private void OnAddressChanged(object? sender, EventArgs e) => AddressChanged?.Invoke(this, e);
    private void OnLoadingChanged(object? sender, EventArgs e) => LoadingChanged?.Invoke(this, e);

    public void LoadUrl(string url) => Tab.LoadUrl(url);
    public void GoBack() => Tab.GoBack();
    public void GoForward() => Tab.GoForward();
    public void Reload() => Tab.Reload();

    public void Dispose()
    {
        Tab.TitleChanged -= OnTitleChanged;
        Tab.AddressChanged -= OnAddressChanged;
        Tab.LoadingStateChanged -= OnLoadingChanged;

        // O3: 尝试入池复用（headless TabPoolMax>0 时），失败才真 Dispose
        try
        {
            if (CefHost.Instance.TryReturnToPool(Tab.Browser, Tab.HostForm))
            {
                return;
            }
        }
        catch
        {
            // fall through to Dispose
        }

        Tab.Dispose();
    }
}
