using CefSharp;
using CefSharp.Handler;
using SecBrowser.Core.Intercept;

namespace SecBrowser.Core.Packets;

/// <summary>
/// Captures every network request/response pair at the CEF level. HTTPS is
/// already decrypted inside CEF, so no MITM proxy/certificate is needed.
/// </summary>
public sealed class RequestCaptureHandler : RequestHandler
{
    private readonly PacketStore _store;
    private readonly InterceptRouter _intercept;
    private readonly MatchReplaceController _matchReplace;
    private readonly int _tabId;

    /// <summary>
    /// When true, certificate errors (e.g. an upstream MITM proxy's self-signed
    /// CA) are ignored so traffic can be chained to external Burp/Caido. Off by
    /// default for safety.
    /// </summary>
    public static bool IgnoreCertErrors { get; set; }

    public RequestCaptureHandler(PacketStore store, InterceptRouter intercept, MatchReplaceController matchReplace, int tabId)
    {
        _store = store;
        _intercept = intercept;
        _matchReplace = matchReplace;
        _tabId = tabId;
    }

    protected override IResourceRequestHandler GetResourceRequestHandler(IWebBrowser chromiumWebBrowser,
        IBrowser browser, IFrame frame, IRequest request, bool isNavigation, bool isDownload,
        string requestInitiator, ref bool disableDefaultHandling)
    {
        disableDefaultHandling = false;
        return new ResourceRequestHandlerCapture(_store, _intercept, _matchReplace, _tabId);
    }

    protected override bool OnCertificateError(IWebBrowser browserControl, IBrowser browser,
        CefErrorCode errorCode, string requestUrl, ISslInfo sslInfo, IRequestCallback callback)
    {
        if (IgnoreCertErrors)
        {
            callback.Continue(true);
            return true;
        }

        return false;
    }
}