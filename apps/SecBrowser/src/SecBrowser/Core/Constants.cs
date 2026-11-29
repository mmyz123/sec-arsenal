namespace SecBrowser.Core;

/// <summary>
/// 集中管理的全局常量。所有硬编码的魔法数字、固定文本、端口、地址、缓冲区大小等统一在此定义，
/// 消除散落在业务代码中的字面量，便于维护和修改。
/// </summary>
public static class Constants
{
    /// <summary>本地回环地址，所有服务绑定均使用此地址。</summary>
    public const string LocalHost = "127.0.0.1";

    /// <summary>Agent JSON-RPC 服务默认端口。</summary>
    public const int DefaultAgentPort = 8890;

    /// <summary>WebSocket / HTTP 读取缓冲区大小（16 KB）。</summary>
    public const int ReadBufferSize = 16384;

    /// <summary>Agent HTTP 请求读取缓冲区大小（8 KB）。</summary>
    public const int AgentBufferSize = 8192;

    /// <summary>WebSocket 掩码长度（固定 4 字节）。</summary>
    public const int WsMaskLength = 4;

    /// <summary>HTTP 200 OK。</summary>
    public const int HttpOk = 200;

    /// <summary>HTTP 101 Switching Protocols（WebSocket 握手）。</summary>
    public const int HttpSwitchingProtocols = 101;

    /// <summary>HTTP 400 Bad Request。</summary>
    public const int HttpBadRequest = 400;

    /// <summary>HTTP 405 Method Not Allowed。</summary>
    public const int HttpMethodNotAllowed = 405;

    // HTTP 403 Forbidden: non-local Host/Origin (DNS rebinding protection).
    public const int HttpForbidden = 403;

    /// <summary>HTTP 500 Internal Server Error。</summary>
    public const int HttpServerError = 500;

    /// <summary>Agent 服务关闭等待超时（2 秒）。</summary>
    public static readonly TimeSpan AgentShutdownTimeout = TimeSpan.FromSeconds(2);

    /// <summary>CEF 初始化等待超时（15 秒）。</summary>
    public static readonly TimeSpan CefInitTimeout = TimeSpan.FromSeconds(15);

    /// <summary>HttpClient 默认超时（30 秒）。</summary>
    public static readonly TimeSpan HttpClientTimeout = TimeSpan.FromSeconds(30);

    /// <summary>WebSocket 代理等待决策超时（15 秒）。</summary>
    public static readonly TimeSpan WsDecisionTimeout = TimeSpan.FromSeconds(15);

    /// <summary>解压后正文最多保留字节数（gzip/deflate/br bomb 防护，默认 16 MB）。</summary>
    public const int MaxDecompressedBytes = 16 * 1024 * 1024;

    /// <summary>单请求体捕获上限（与响应体 512 KB 对齐）。</summary>
    public const int MaxRequestBodyBytes = 512 * 1024;

    /// <summary>单条 WebSocket 帧上限（防对端声明超大长度撑爆内存，默认 8 MB）。</summary>
    public const int MaxWsFrameBytes = 8 * 1024 * 1024;

    /// <summary>WS 挂起帧总数上限（超出按最旧优先自动放行并回显）。</summary>
    public const int MaxHeldFrames = 500;

    /// <summary>WS 连接记录总数上限（超出优先淘汰最早关闭的连接）。</summary>
    public const int MaxWsConnections = 500;
}
