using SecBrowser.Core.Intercept;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;

namespace SecBrowser.Core.Packets;

/// <summary>
/// Central service exposing the interception state machine, the packet store,
/// the repeater store, and the site-source store to both the UI and the Agent.
/// </summary>
public sealed class PacketInterceptorService
{
    /// <summary>按 tabId 路由的拦截通道表（多任务并发核心）。旧的全局拦截即其 Global 通道。</summary>
    public InterceptRouter InterceptRouter { get; } = new();

    /// <summary>兼容旧引用：全局通道（不带 tabId 的调用作用于此，拦所有标签页）。</summary>
    public InterceptController Intercept => InterceptRouter.Global;

    public PacketStore Store { get; } = new();
    public RepeaterStore Repeater { get; } = new();
    public SiteSourceStore Sources { get; } = new();
    public MatchReplaceController MatchReplace { get; } = new();

    public RequestCaptureHandler CreateCaptureHandler(int tabId) => new(Store, InterceptRouter, MatchReplace, tabId);
}
