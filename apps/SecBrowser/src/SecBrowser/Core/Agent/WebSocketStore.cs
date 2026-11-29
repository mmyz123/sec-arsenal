using System.Collections.Concurrent;

namespace SecBrowser.Core.Agent;

/// <summary>
/// In-memory store of observed WebSocket connections and their frames, captured
/// via the CEF DevTools Network domain. CEF does not expose an API to modify or
/// hold WS frames, so this is observation/analysis only (no tampering).
/// </summary>
public sealed class WebSocketStore
{
    private readonly object _gate = new();
    private readonly Dictionary<string, WsConnection> _conns = new();

    /// <summary>O70: 连接记录总量上限（超出优先淘汰最早关闭的连接，再淘汰最旧创建的）。</summary>
    public const int MaxConns = 500;

    /// <summary>O70: 是否发生过连接记录淘汰（ws.list 回显 connectionsTruncated）。</summary>
    public bool ConnectionsTruncated { get; private set; }

    public void Created(int tabId, string requestId, string url)
    {
        lock (_gate)
        {
            var c = GetOrAdd(requestId);
            c.TabId = tabId;
            if (string.IsNullOrEmpty(c.Url))
            {
                c.Url = url;
            }
        }
    }

    public void Frame(string requestId, string direction, int opcode, bool masked, string payload)
    {
        lock (_gate)
        {
            var c = GetOrAdd(requestId);
            c.Frames.Add(new WsFrame
            {
                Ts = DateTimeOffset.Now,
                Direction = direction,
                Opcode = opcode,
                Masked = masked,
                Payload = payload,
            });

            // O52(2026-10-16): 单连接帧数环形上限——高频实时 WS 原为无界 List，可累积数十万帧。
            // 超界丢最早帧（内存安全优先），置 FramesTruncated 供 RPC/UI 注明"最早帧已被限长丢弃"。
            while (c.Frames.Count > WsConnection.MaxFramesPerConn)
            {
                c.Frames.RemoveAt(0);
                c.FramesTruncated = true;
            }
        }
    }

    // 抽取 get-or-add 公共逻辑：Created 与 Frame 都需要“若不存在则新建连接”，避免重复分支。
    private WsConnection GetOrAdd(string requestId)
    {
        if (!_conns.TryGetValue(requestId, out var c))
        {
            c = new WsConnection { RequestId = requestId, CreatedAt = DateTimeOffset.Now };
            _conns[requestId] = c;
            EnforceConnLimitLocked();
        }

        return c;
    }

    /// <summary>O70: 须在 _gate 内调用——超上限时淘汰一条（先已关闭中最早关闭的，否则最旧创建）。</summary>
    private void EnforceConnLimitLocked()
    {
        while (_conns.Count > MaxConns)
        {
            WsConnection? victim = null;
            foreach (var c in _conns.Values)
            {
                if (c.ClosedAt == null)
                {
                    continue;
                }

                if (victim == null || victim.ClosedAt == null || c.ClosedAt < victim.ClosedAt)
                {
                    victim = c;
                }
            }

            if (victim == null)
            {
                foreach (var c in _conns.Values)
                {
                    if (victim == null || c.CreatedAt < victim.CreatedAt)
                    {
                        victim = c;
                    }
                }
            }

            if (victim == null)
            {
                return;
            }

            _conns.Remove(victim.RequestId);
            ConnectionsTruncated = true;
        }
    }

    public void Closed(string requestId, string? status)
    {
        lock (_gate)
        {
            if (_conns.TryGetValue(requestId, out var c))
            {
                c.ClosedAt = DateTimeOffset.Now;
                c.CloseStatus = status;
            }
        }
    }

    public List<WsConnection> Snapshot()
    {
        lock (_gate)
        {
            return _conns.Values.OrderBy(c => c.CreatedAt).ToList();
        }
    }

    public WsConnection? Get(string requestId)
    {
        lock (_gate)
        {
            return _conns.TryGetValue(requestId, out var c) ? c : null;
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _conns.Clear();
        }
    }
}

public sealed class WsConnection
{
    /// <summary>O52: 单连接保留帧数上限，超出丢最早帧（实时帧流可极高频，无上限=逐连接内存泄漏）。</summary>
    public const int MaxFramesPerConn = 2000;

    public string RequestId { get; set; } = "";
    public int TabId { get; set; }
    public string Url { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? ClosedAt { get; set; }
    public string? CloseStatus { get; set; }
    public List<WsFrame> Frames { get; } = new();

    /// <summary>true=曾触达上限、最早帧已被限长丢弃（RPC 回显，UI 据此注明）。</summary>
    public bool FramesTruncated { get; set; }

    public int SentCount => Frames.Count(f => f.Direction == "sent");
    public int ReceivedCount => Frames.Count(f => f.Direction == "received");
}

public sealed class WsFrame
{
    public DateTimeOffset Ts { get; set; }
    public string Direction { get; set; } = "";
    public int Opcode { get; set; }
    public bool Masked { get; set; }
    public string Payload { get; set; } = "";
}
