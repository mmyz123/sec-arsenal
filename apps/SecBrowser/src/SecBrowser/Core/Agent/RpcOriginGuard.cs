namespace SecBrowser.Core.Agent;

/// <summary>
/// Agent RPC 入口的 Host/Origin 校验：只接受 loopback，防止 DNS rebinding
/// 让恶意网页以同源方式驱动本机浏览器。
/// </summary>
internal static class RpcOriginGuard
{
    internal static bool IsTrusted(string? host, string? origin)
    {
        if (!IsLoopbackHost(host ?? ""))
        {
            return false;
        }

        if (string.IsNullOrEmpty(origin))
        {
            // 命令行 Agent / curl 默认不带 Origin。
            return true;
        }

        return Uri.TryCreate(origin, UriKind.Absolute, out Uri? uri) && IsLoopbackHost(uri.Host);
    }

    internal static bool IsLoopbackHost(string host) =>
        string.Equals(host, "127.0.0.1", StringComparison.OrdinalIgnoreCase)
        || string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
        || string.Equals(host, "::1", StringComparison.OrdinalIgnoreCase)
        || string.Equals(host, "[::1]", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// 可选的本机令牌校验（防范同机其它进程借用 loopback 驱动浏览器）。
    /// 未配置 <paramref name="expected"/> 时保持旧行为（不校验）；
    /// 配置后请求必须带 <c>X-SecBrowser-Token</c> 且定长比较，避免计时侧信道。
    /// </summary>
    internal static bool IsTokenAcceptable(string? expected, string? provided)
    {
        if (string.IsNullOrEmpty(expected))
        {
            return true;
        }

        if (string.IsNullOrEmpty(provided))
        {
            return false;
        }

        return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.UTF8.GetBytes(expected),
            System.Text.Encoding.UTF8.GetBytes(provided));
    }

}
