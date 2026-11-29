using SecBrowser.Core.Logging;

namespace SecBrowser.Core.Agent;

/// <summary>
/// Login-page detection (kept for observability only). Agent safety restrictions
/// have been removed: the agent may operate on any page at any time, including
/// login pages and password fields. The guard only records a log note when a
/// login page is detected so operators can see the context.
/// </summary>
public sealed class LoginGuard
{
    private static readonly string[] StrongUrlIndicators =
    {
        "/login", "/signin", "/sign-in", "/sign_in", "/auth", "/logon",
        "/login.php", "/signin.php", "/userlogin", "/login/",
    };

    private readonly AutomationController _automation;
    private volatile bool _onLoginPage;
    private volatile string _currentUrl = "";

    public LoginGuard(AutomationController automation)
    {
        _automation = automation;
    }

    public bool IsOnLoginPage => _onLoginPage;
    public string CurrentUrl => _currentUrl;

    /// <summary>
    /// Feeds the current document into the guard. Only updates observable state
    /// and logs; never pauses the agent or blocks actions.
    /// </summary>
    public void Analyze(string url, string text, bool hasPasswordInput = false)
    {
        bool wasLogin = _onLoginPage;
        _currentUrl = url ?? "";
        string lowerUrl = (url ?? "").ToLowerInvariant();
        _ = text;

        bool urlStrong = StrongUrlIndicators.Any(lowerUrl.Contains);
        _onLoginPage = urlStrong || hasPasswordInput;

        if (_onLoginPage && !wasLogin)
        {
            LogService.Info($"检测到登录页（仅记录）: {_currentUrl}");
        }
        else if (!_onLoginPage && wasLogin)
        {
            LogService.Info($"离开登录页: {_currentUrl}");
        }
    }

    /// <summary>Always allows filling (login safety policy removed).</summary>
    public bool CanAgentFill(string fieldName, string fieldType) => true;

    /// <summary>Always allows submitting (login safety policy removed).</summary>
    public bool CanAgentSubmit() => true;
}