using CefSharp;
using CefSharp.Handler;

namespace SecBrowser.Core.Cef;

/// <summary>
/// Routes browser popups (target="_blank" / window.open) into a new in-app tab
/// instead of letting CefSharp create an unhosted native window, which would crash
/// the process. The default popup behaviour has no host in our embedded model.
/// </summary>
internal sealed class PopupLifeSpanHandler : LifeSpanHandler
{
    private readonly Action<string> _openTab;

    public PopupLifeSpanHandler(Action<string> openTab) => _openTab = openTab;

    protected override bool OnBeforePopup(IWebBrowser chromiumWebBrowser, IBrowser browser, IFrame frame,
        string targetUrl, string targetFrameName, WindowOpenDisposition targetDisposition,
        bool userGesture, IPopupFeatures popupFeatures, IWindowInfo windowInfo,
        IBrowserSettings browserSettings, ref bool noJavascriptAccess, out IWebBrowser? newBrowser)
    {
        newBrowser = null;
        if (!string.IsNullOrEmpty(targetUrl))
        {
            _openTab(targetUrl);
        }

        return true;
    }
}
