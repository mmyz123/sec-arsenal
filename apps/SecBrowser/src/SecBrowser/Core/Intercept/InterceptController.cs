using CefSharp;
using System.Collections.Concurrent;
using System.Collections.Specialized;
using System.Text;

namespace SecBrowser.Core.Intercept;

public enum InterceptItemState
{
    Held,
    Forwarded,
    Dropped,
}

/// <summary>
/// A conditional-breakpoint rule. When interception is enabled, a request is
/// only held if it matches at least one rule. All non-empty fields of a rule must
/// be satisfied (AND within a rule, OR across rules). With no rules configured,
/// every request is held (original behaviour).
/// </summary>
public sealed class BreakpointRule
{
    public string? UrlContains { get; set; }
    public string? Method { get; set; }
    public string? HeaderContains { get; set; }
    public string? BodyContains { get; set; }
    private long _hits;

    /// <summary>任务4：本规则实际命中并挂起请求的次数（注册后 0 = 注册成功但未命中）。</summary>
    public long Hits => Interlocked.Read(ref _hits);

    /// <summary>O72: 多线程（CEF IO 线程）并发命中时原子自增，避免丢更新低估 applied。</summary>
    internal void RecordHit() => Interlocked.Increment(ref _hits);
}

/// <summary>
/// A request currently being held for interception. Keeps the CEF request and
/// callback so it can be modified and forwarded or dropped later.
/// </summary>
public sealed class InterceptItem
{
    private readonly IRequest _request;
    private readonly IRequestCallback _callback;

    public long Id { get; init; }
    /// <summary>请求来源标签页：归属校验用（防 A 任务误动 B 任务的挂起请求）。</summary>
    public int TabId { get; init; }
    public string Method { get; private set; }
    public string Url { get; private set; }
    public NameValueCollection Headers { get; }
    public byte[]? Body { get; }
    /// <summary>UTF-8 解码后的请求体（懒解码并缓存）：避免在多 breakpoint 的 BodyContains 匹配时重复解码同一份 body。</summary>
    internal string BodyText => _bodyText ??= (Body == null ? "" : Encoding.UTF8.GetString(Body));
    private string? _bodyText;
    public DateTimeOffset HeldAt { get; init; }
    public InterceptItemState State { get; set; } = InterceptItemState.Held;
    public string? ForwardedUrl { get; private set; }

    internal InterceptItem(int tabId, long id, IRequest request, IRequestCallback callback)
    {
        Id = id;
        TabId = tabId;
        _request = request;
        _callback = callback;
        Method = request.Method ?? "";
        Url = request.Url ?? "";
        Headers = CopyHeaders(request.Headers);
        Body = SecBrowser.Core.Packets.PostBodyReader.Read(request.PostData);
        HeldAt = DateTimeOffset.Now;
    }

    /// <summary>
    /// Applies the given modifications to the held CEF request and forwards it.
    /// Called on the CEF pump thread via the resource handler.
    /// </summary>
    public void ApplyModifications(string? newUrl, string? newMethod, NameValueCollection? newHeaders, byte[]? newBody)
    {
        try
        {
            if (!string.IsNullOrEmpty(newUrl) && newUrl != Url)
            {
                _request.Url = newUrl;
                ForwardedUrl = newUrl;
                Url = newUrl;
            }

            if (!string.IsNullOrEmpty(newMethod) && newMethod != Method)
            {
                _request.Method = newMethod;
                Method = newMethod;
            }

            if (newHeaders != null)
            {
                foreach (string? key in newHeaders.AllKeys)
                {
                    if (key != null)
                    {
                        _request.SetHeaderByName(key, newHeaders[key] ?? "", overwrite: true);
                    }
                }
            }

            if (newBody != null)
            {
                var postData = _request.PostData ?? CreatePostData();
                postData.RemoveElements();
                var element = postData.CreatePostDataElement();
                element.Bytes = newBody;
                postData.AddElement(element);
                _request.PostData = postData;
            }
        }
        catch
        {
            // request may be read-only; forwarding without changes still works
        }
    }

    private IPostData CreatePostData()
    {
        _request.InitializePostData();
        return _request.PostData!;
    }

    public void Forward() => SafeContinue(_callback, true);

    public void Drop() => SafeContinue(_callback, false);

    private static void SafeContinue(IRequestCallback callback, bool allow)
    {
        try
        {
            if (!callback.IsDisposed)
            {
                callback.Continue(allow);
            }
        }
        catch
        {
            // ignore
        }
    }

    private static NameValueCollection CopyHeaders(NameValueCollection? headers)
    {
        var copy = new NameValueCollection();
        if (headers != null)
        {
            foreach (string? key in headers.AllKeys)
            {
                if (key != null)
                {
                    copy[key] = headers[key];
                }
            }
        }

        return copy;
    }

    // O67: 请求体读取与长度闸统一收敛到 PostBodyReader（超上限只保留前缀，
    // 因此 BodyContains 断点只匹配已捕获部分——语义与包详情一致）。
}

/// <summary>
/// Global interception controller. When enabled, resource requests are held and
/// surfaced to the UI / Agent; they are only sent after an explicit forward.
/// </summary>
public sealed class InterceptController
{
    private readonly object _gate = new();
    private readonly Dictionary<long, InterceptItem> _held = new();
    private readonly Dictionary<int, List<InterceptItem>> _heldByTab = new();
    private readonly List<BreakpointRule> _breakpoints = new();

    /// <summary>O72: 断点只读快照——SetBreakpoints 原子替换，挂起热路径无锁读取、零分配。</summary>
    private volatile BreakpointRule[] _breakpointSnapshot = System.Array.Empty<BreakpointRule>();
    private long _nextId = 1;
    private volatile bool _enabled;

    /// <summary>
    /// 跨通道共享的 id 分配器（由 InterceptRouter 注入），保证挂起项 id 全局唯一，
    /// forward/drop 按 id 操作时不会在不同通道间撞号。未注入时退回本地自增。
    /// </summary>
    internal Func<long>? IdAllocator { get; set; }

    public event Action<InterceptItem>? ItemHeld;
    public event Action<InterceptItem>? ItemResolved;
    public event Action<bool>? EnabledChanged;

    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (_enabled == value)
            {
                return;
            }

            _enabled = value;
            EnabledChanged?.Invoke(value);
        }
    }

    public int HeldCount
    {
        get
        {
            lock (_gate)
            {
                return _held.Count;
            }
        }
    }

    /// <summary>Called on the CEF IO thread from OnBeforeResourceLoad. tabId 记录请求来源标签页。</summary>
    public InterceptItem? TryHold(int tabId, ulong requestIdentifier, IRequest request, IRequestCallback callback)
    {
        if (!_enabled)
        {
            return null;
        }

        // O71: 断点预匹配前移——先用 CEF 原生 url/method/headers 判断"是否可能命中"，
        // 不可能命中的请求不再构造 InterceptItem（避免全头拷贝 + 全请求体读取后丢弃）。
        var bps = _breakpointSnapshot;
        if (bps.Length > 0)
        {
            bool possible = false;
            foreach (var rule in bps)
            {
                if (!NonBodyRuleMatches(request, rule))
                {
                    continue;
                }

                // 无 BodyContains 的规则在此刻已确定命中；有则需要读体后再判。
                possible = true;
                break;
            }

            if (!possible)
            {
                return null;
            }
        }

        long id;
        InterceptItem item;
        lock (_gate)
        {
            id = IdAllocator != null ? IdAllocator() : _nextId++;
            item = new InterceptItem(tabId, id, request, callback);
            _held[id] = item;
            AddToTabIndex(item);
        }

        if (!MatchesAnyBreakpoint(item))
        {
            // Interception is on but this request does not match any breakpoint:
            // let it proceed without holding.
            lock (_gate)
            {
                _held.Remove(id);
                RemoveFromTabIndex(item);
            }

            return null;
        }

        ItemHeld?.Invoke(item);
        return item;
    }

    public void SetBreakpoints(IEnumerable<BreakpointRule> rules)
    {
        lock (_gate)
        {
            _breakpoints.Clear();
            if (rules != null)
            {
                _breakpoints.AddRange(rules);
            }

            // O72: 原子发布不可变快照；读取侧不再加锁/ToList
            _breakpointSnapshot = _breakpoints.ToArray();
        }
    }

    public IReadOnlyList<BreakpointRule> ListBreakpoints()
    {
        return _breakpointSnapshot;
    }

    private bool MatchesAnyBreakpoint(InterceptItem item)
    {
        var bps = _breakpointSnapshot;
        if (bps.Length == 0)
        {
            return true;
        }

        foreach (var rule in bps)
        {
            if (RuleMatches(item, rule))
            {
                // 任务4：记实际命中，供 listBreakpoints 回 registered/applied，消灭"注册成功=已生效"错觉。
                // O72: 原子自增，多 CEF IO 线程并发命中不丢计数。
                rule.RecordHit();
                return true;
            }
        }

        return false;
    }

    /// <summary>O71: 只用 CEF 原生 url/method/headers 做规则预判（零拷贝、不读体）。
    /// 与 RuleMatches 的对应分支逐条等价；BodyContains 分支留给完整匹配。</summary>
    private static bool NonBodyRuleMatches(IRequest request, BreakpointRule rule)
    {
        if (!string.IsNullOrEmpty(rule.UrlContains) &&
            !(request.Url ?? "").Contains(rule.UrlContains, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(rule.Method) &&
            !string.Equals(request.Method ?? "", rule.Method, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(rule.HeaderContains))
        {
            var headers = request.Headers;
            if (headers == null)
            {
                return false;
            }

            bool found = false;
            foreach (string? key in headers.AllKeys)
            {
                if ((headers[key] ?? "").Contains(rule.HeaderContains, StringComparison.OrdinalIgnoreCase))
                {
                    found = true;
                    break;
                }
            }

            if (!found)
            {
                return false;
            }
        }

        return true;
    }

    private static bool RuleMatches(InterceptItem item, BreakpointRule rule)
    {
        if (!string.IsNullOrEmpty(rule.UrlContains) &&
            !item.Url.Contains(rule.UrlContains, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(rule.Method) &&
            !string.Equals(item.Method, rule.Method, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(rule.HeaderContains))
        {
            bool found = false;
            foreach (string? key in item.Headers.AllKeys)
            {
                if ((item.Headers[key] ?? "").Contains(rule.HeaderContains, StringComparison.OrdinalIgnoreCase))
                {
                    found = true;
                    break;
                }
            }

            if (!found)
            {
                return false;
            }
        }

        if (!string.IsNullOrEmpty(rule.BodyContains))
        {
            var body = item.BodyText;
            if (!body.Contains(rule.BodyContains, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    public List<InterceptItem> Snapshot()
    {
        lock (_gate)
        {
            return _held.Values.OrderBy(i => i.Id).ToList();
        }
    }

    /// <summary>O36：按 tab 分组快照——直接取 _heldByTab 分组，免全量 Where 扫描。</summary>
    public List<InterceptItem> SnapshotByTab(int tabId)
    {
        lock (_gate)
        {
            return _heldByTab.TryGetValue(tabId, out var list)
                ? list.OrderBy(i => i.Id).ToList()
                : new List<InterceptItem>();
        }
    }

    private void AddToTabIndex(InterceptItem item)
    {
        if (!_heldByTab.TryGetValue(item.TabId, out var list))
        {
            list = new List<InterceptItem>();
            _heldByTab[item.TabId] = list;
        }

        list.Add(item);
    }

    private void RemoveFromTabIndex(InterceptItem item)
    {
        if (_heldByTab.TryGetValue(item.TabId, out var list))
        {
            list.Remove(item);
            if (list.Count == 0)
            {
                _heldByTab.Remove(item.TabId);
            }
        }
    }

    public InterceptItem? GetById(long id)
    {
        lock (_gate)
        {
            return _held.TryGetValue(id, out var item) ? item : null;
        }
    }

    /// <summary>Applies modifications and forwards the held request.</summary>
    public bool Forward(long id, string? newUrl = null, string? newMethod = null,
        NameValueCollection? newHeaders = null, byte[]? newBody = null)
    {
        InterceptItem? item;
        lock (_gate)
        {
            if (!_held.TryGetValue(id, out item))
            {
                return false;
            }

            _held.Remove(id);
            RemoveFromTabIndex(item);
        }

        item.State = InterceptItemState.Forwarded;
        item.ApplyModifications(newUrl, newMethod, newHeaders, newBody);
        item.Forward();
        ItemResolved?.Invoke(item);
        return true;
    }

    public bool Drop(long id)
    {
        InterceptItem? item;
        lock (_gate)
        {
            if (!_held.TryGetValue(id, out item))
            {
                return false;
            }

            _held.Remove(id);
            RemoveFromTabIndex(item);
        }

        item.State = InterceptItemState.Dropped;
        item.Drop();
        ItemResolved?.Invoke(item);
        return true;
    }

    /// <summary>Drops every held request (e.g. when interception is turned off).</summary>
    public void DropAll()
    {
        List<InterceptItem> all;
        lock (_gate)
        {
            all = _held.Values.ToList();
            _held.Clear();
            _heldByTab.Clear();
        }

        foreach (var item in all)
        {
            item.State = InterceptItemState.Dropped;
            item.Drop();
            ItemResolved?.Invoke(item);
        }
    }

    /// <summary>§3.4：丢弃指定 tab 的全部挂起项（tab 关闭时释放其 CEF callback，防全局通道泄漏）。</summary>
    public void DropByTab(int tabId)
    {
        List<InterceptItem> mine;
        lock (_gate)
        {
            mine = _held.Values.Where(i => i.TabId == tabId).ToList();
            if (mine.Count == 0)
            {
                return;
            }

            foreach (var item in mine)
            {
                _held.Remove(item.Id);
            }

            _heldByTab.Remove(tabId);
        }

        foreach (var item in mine)
        {
            item.State = InterceptItemState.Dropped;
            item.Drop();
            ItemResolved?.Invoke(item);
        }
    }
}