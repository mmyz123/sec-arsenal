using CefSharp;

namespace SecBrowser.Core.Intercept;

public enum InterceptLookup
{
    Found,
    WrongOwner,
    NotFound,
}

/// <summary>
/// 按 tabId 路由的拦截通道表：每个标签页可有独立的挂起队列与断点规则，
/// 两个并发 Agent 各绑一个 tab 时互不干扰。未指定 tabId 的调用走
/// <see cref="Global"/> 全局通道，行为与旧版（单全局拦截）完全一致。
/// 所有通道共用同一 id 分配器，保证挂起项 id 跨通道全局唯一。
/// </summary>
public sealed class InterceptRouter
{
    private readonly object _gate = new();
    private readonly Dictionary<int, InterceptController> _channels = new();
    private readonly InterceptController _global;
    private long _idSeed;

    public InterceptRouter(InterceptController? global = null)
    {
        _global = global ?? new InterceptController();
        _global.IdAllocator = NextId;
    }

    private long NextId() => Interlocked.Increment(ref _idSeed);

    /// <summary>全局通道：不带 tabId 的旧调用作用于此（拦所有标签页）。</summary>
    public InterceptController Global => _global;

    /// <summary>取（或惰性创建）指定标签页的独立通道。</summary>
    public InterceptController Channel(int tabId)
    {
        lock (_gate)
        {
            if (!_channels.TryGetValue(tabId, out var ch))
            {
                ch = new InterceptController { IdAllocator = NextId };
                _channels[tabId] = ch;
            }

            return ch;
        }
    }

    /// <summary>只读查找已存在的通道，不创建（用于状态汇总）。</summary>
    public InterceptController? FindChannel(int tabId)
    {
        lock (_gate)
        {
            return _channels.TryGetValue(tabId, out var ch) ? ch : null;
        }
    }

    /// <summary>
    /// TryHold 路由：tab 通道开着 → 走该通道；否则全局通道开着 → 走全局；都没开 → 放行。
    /// 由 CEF IO 线程（OnBeforeResourceLoad）调用，非阻塞。
    /// </summary>
    public InterceptItem? TryHold(int tabId, ulong requestIdentifier, IRequest request, IRequestCallback callback)
    {
        var tab = Channel(tabId);
        if (tab.Enabled)
        {
            return tab.TryHold(tabId, requestIdentifier, request, callback);
        }

        if (_global.Enabled)
        {
            return _global.TryHold(tabId, requestIdentifier, request, callback);
        }

        return null;
    }

    /// <summary>挂起项定位：不带 tabId 只查全局通道（旧行为）；带 tabId 查该通道+全局中属于该 tab 的项。</summary>
    public InterceptLookup Lookup(long id, int? tabId, out InterceptItem? item, out InterceptController? owner)
    {
        item = null;
        owner = null;

        if (!tabId.HasValue)
        {
            var hit = _global.GetById(id);
            if (hit == null)
            {
                return InterceptLookup.NotFound;
            }

            item = hit;
            owner = _global;
            return InterceptLookup.Found;
        }

        var ch = Channel(tabId.Value);
        var own = ch.GetById(id);
        if (own != null)
        {
            item = own;
            owner = ch;
            return InterceptLookup.Found;
        }

        var inGlobal = _global.GetById(id);
        if (inGlobal != null)
        {
            if (inGlobal.TabId == tabId.Value)
            {
                item = inGlobal;
                owner = _global;
                return InterceptLookup.Found;
            }

            return InterceptLookup.WrongOwner;
        }

        lock (_gate)
        {
            foreach (var kv in _channels)
            {
                if (kv.Value.GetById(id) != null)
                {
                    return InterceptLookup.WrongOwner;
                }
            }
        }

        return InterceptLookup.NotFound;
    }

    /// <summary>列挂起项：不带 tabId 返回全局通道项（旧行为）；带 tabId 返回该通道项 ∪ 全局中属于该 tab 的项。</summary>
    public List<InterceptItem> SnapshotFor(int? tabId)
    {
        if (!tabId.HasValue)
        {
            return _global.Snapshot();
        }

        var own = Channel(tabId.Value).Snapshot();
        var fromGlobal = _global.SnapshotByTab(tabId.Value);
        return own.Concat(fromGlobal).OrderBy(i => i.Id).ToList();
    }

    /// <summary>tab 关闭时清理：先 DropAll 该通道挂起项（释放 CEF callback）再移除。
    /// §3.4 补全局通道同 tab 挂起项（原只清通道，全局项随 tab 泄漏）。</summary>
    public void RemoveChannel(int tabId)
    {
        InterceptController? ch;
        lock (_gate)
        {
            if (!_channels.TryGetValue(tabId, out ch))
            {
                ch = null;
            }
            else
            {
                _channels.Remove(tabId);
            }
        }

        ch?.DropAll();
        _global.DropByTab(tabId);
    }

    /// <summary>全部通道快照（key 0 = 全局通道），供状态全景汇总。</summary>
    public IReadOnlyList<(int tabId, InterceptController ch)> Snapshot()
    {
        lock (_gate)
        {
            return _channels
                .Select(kv => (kv.Key, kv.Value))
                .Append((0, _global))
                .OrderBy(x => x.Item1)
                .ToList();
        }
    }
}
