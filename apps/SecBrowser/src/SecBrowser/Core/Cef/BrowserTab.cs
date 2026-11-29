using CefSharp;
using CefSharp.WinForms;
using System.Drawing;
using System.Windows.Forms;

namespace SecBrowser.Core.Cef;

public sealed class BrowserTab : IDisposable
{
    private readonly ChromiumWebBrowser _browser;
    private readonly CefHostForm _hostForm;
    private readonly object _gate = new();
    private IntPtr _handle;

    public BrowserTab(int id, ChromiumWebBrowser browser, CefHostForm hostForm)
    {
        Id = id;
        _browser = browser;
        _hostForm = hostForm;
        _browser.TitleChanged += OnTitleChanged;
        _browser.AddressChanged += OnAddressChanged;
        _browser.LoadingStateChanged += OnLoadingStateChanged;
    }

    public int Id { get; }
    public ChromiumWebBrowser Browser => _browser;

    /// <summary>The per-tab WinForms host form that owns this browser's native window.</summary>
    public CefHostForm HostForm => _hostForm;

    /// <summary>The HWND of the per-tab host form (valid on the CEF pump thread).</summary>
    public IntPtr HostFormHandle => _hostForm.Handle;
    public string Title { get; private set; } = "";
    public string Address { get; private set; } = "";
    public bool IsLoading { get; private set; }

    // ===== v10 tab metadata =====
    public bool Pinned { get; set; }
    public bool Muted { get; set; }
    public string? GroupId { get; set; }
    public string? CustomTitle { get; set; }
    public DateTime CreatedAt { get; } = DateTime.Now;
    public string EffectiveTitle => !string.IsNullOrWhiteSpace(CustomTitle) ? CustomTitle! : Title;

    /// <summary>The top-level HWND of the Chromium browser window.</summary>
    public IntPtr Handle
    {
        get
        {
            lock (_gate)
            {
                if (_handle == IntPtr.Zero)
                {
                    _handle = _browser.Handle;
                }

                return _handle;
            }
        }
    }

    public event EventHandler? TitleChanged;
    public event EventHandler? AddressChanged;
    public event EventHandler? LoadingStateChanged;

    private void OnTitleChanged(object? sender, TitleChangedEventArgs e)
    {
        Title = e.Title ?? "";
        TitleChanged?.Invoke(this, EventArgs.Empty);
    }

    private void OnAddressChanged(object? sender, AddressChangedEventArgs e)
    {
        Address = e.Address ?? "";
        AddressChanged?.Invoke(this, EventArgs.Empty);
    }

    private void OnLoadingStateChanged(object? sender, LoadingStateChangedEventArgs e)
    {
        IsLoading = e.IsLoading;
        LoadingStateChanged?.Invoke(this, EventArgs.Empty);
    }

    public void LoadUrl(string url)
    {
        _browser.BeginInvoke((Action)(() =>
        {
            _browser.Load(url);
        }));
    }

    public void GoBack() => _browser.Back();

    public void GoForward() => _browser.Forward();

    public void Reload() => _browser.Reload();

    public void Stop() => _browser.Stop();

    public void SetSize(int width, int height)
    {
        if (width > 0 && height > 0)
        {
            _browser.Size = new Size(width, height);
        }
    }

    public void Dispose()
    {
        _browser.TitleChanged -= OnTitleChanged;
        _browser.AddressChanged -= OnAddressChanged;
        _browser.LoadingStateChanged -= OnLoadingStateChanged;
        _browser.Dispose();

        try
        {
            CefHost.Instance.RunOnCefThread(() =>
            {
                try
                {
                    _hostForm?.Close();
                    _hostForm?.Dispose();
                }
                catch
                {
                    // ignore
                }
            });
        }
        catch
        {
            // ignore
        }
    }
}
