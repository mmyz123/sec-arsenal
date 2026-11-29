using CefSharp;
using SecBrowser.Core.Replay;
using System.Collections.Specialized;
using System.Text;
using System.Text.RegularExpressions;

namespace SecBrowser.Core.Intercept;

public enum MatchReplaceScope
{
    Request,
    Response,
}

public enum MatchReplaceTarget
{
    Url,
    Header,
    Body,
}

/// <summary>
/// A single match-and-replace rule applied to outgoing requests (and optionally
/// responses). Mirrors the classic proxy "match and replace" feature: find a
/// literal or regex in the URL / a header / the body and rewrite it on the fly.
/// </summary>
public sealed class MatchReplaceRule
{
    public long Id { get; set; }
    public bool Enabled { get; set; } = true;
    public MatchReplaceScope Scope { get; set; } = MatchReplaceScope.Request;
    public MatchReplaceTarget Target { get; set; } = MatchReplaceTarget.Url;
    public string Find { get; set; } = "";
    public string Replace { get; set; } = "";
    public bool IsRegex { get; set; }
    public bool CaseSensitive { get; set; }
    /// <summary>null = 全局规则（对所有标签页生效，旧行为）；非 null 时只作用于该标签页。</summary>
    public int? TabId { get; set; }
}

/// <summary>
/// Holds the set of match-and-replace rules and applies the request-scoped ones
/// to an <see cref="IRequest"/> before it is sent.
/// </summary>
public sealed class MatchReplaceController
{
    private readonly object _gate = new();
    private readonly List<MatchReplaceRule> _rules = new();
    private long _nextId = 1;
    private volatile bool _enabled = true;

    // O46(2026-10-16): "启用且 Scope==Request" 的共享快照——规则增删/清空时在 _gate 内整体重建，
    // 出站请求热路径只读引用、不再每请求 lock+Where+ToList 分配。规则属性无原地变更入口
    // （仅 add/remove/clear 四点改集合），快照与集合始终一致。
    private volatile List<MatchReplaceRule> _requestRules = new();

    // 响应作用域规则快照：响应体在 CEF 的 IResponseFilter 里才拿得到，故单独维护一份，
    // 与请求快照同点重建（add/remove/clear/clearTab）。
    private volatile List<MatchReplaceRule> _responseRules = new();

    // 任务4：近 60 秒命中窗口（ruleId → 命中时刻 tick 列表）。
    // "注册成功" ≠ "已生效"——match.replace.list 回 appliedCount，未命中显式 0，消灭静默错觉。
    private readonly Dictionary<long, List<long>> _hits = new();
    private static readonly long HitWindowTicks = TimeSpan.FromSeconds(60).Ticks;

    public bool Enabled
    {
        get => _enabled;
        set => _enabled = value;
    }

    public void AddRule(MatchReplaceRule rule)
    {
        lock (_gate)
        {
            rule.Id = _nextId++;
            _rules.Add(rule);
            RebuildRuleSnapshots();
        }
    }

    public bool RemoveRule(long id)
    {
        lock (_gate)
        {
            _hits.Remove(id);
            bool removed = _rules.RemoveAll(r => r.Id == id) > 0;
            if (removed)
            {
                RebuildRuleSnapshots();
            }

            return removed;
        }
    }

    /// <summary>清除全部规则，返回移除条数。</summary>
    public int Clear()
    {
        lock (_gate)
        {
            _hits.Clear();
            int removed = _rules.RemoveAll(r => true);
            RebuildRuleSnapshots();
            return removed;
        }
    }

    /// <summary>只清除指定标签页的规则（全局规则不动），用于任务结束/标签页关闭清理。</summary>
    public int ClearTab(int tabId)
    {
        lock (_gate)
        {
            var removed = _rules.Where(r => r.TabId == tabId).Select(r => r.Id).ToList();
            foreach (var id in removed)
            {
                _hits.Remove(id);
            }

            int count = _rules.RemoveAll(r => r.TabId == tabId);
            if (count > 0)
            {
                RebuildRuleSnapshots();
            }

            return count;
        }
    }

    /// <summary>须在 _gate 内调用：重建启用规则共享快照（请求 / 响应各一份）。</summary>
    private void RebuildRuleSnapshots()
    {
        _requestRules = _rules.Where(r => r.Enabled && r.Scope == MatchReplaceScope.Request).ToList();
        _responseRules = _rules.Where(r => r.Enabled && r.Scope == MatchReplaceScope.Response).ToList();
    }

    /// <summary>是否存在对该标签页生效的响应作用域规则（供 IResponseFilter 决定是否接管响应体）。</summary>
    public bool HasEnabledResponseRules(int tabId)
    {
        if (!_enabled)
        {
            return false;
        }

        var rules = _responseRules;
        if (rules.Count == 0)
        {
            return false;
        }

        foreach (var r in rules)
        {
            if (r.TabId == null || r.TabId == tabId)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// 把响应作用域规则应用到响应正文。响应阶段只有正文可改（URL 已发出、响应头已定），
    /// 故仅 target=body 生效；改写命中计入 appliedCount，消除"注册成功但从不生效"。
    /// </summary>
    public bool ApplyToResponseText(string text, int tabId, out string result)
    {
        result = text;
        if (!_enabled || string.IsNullOrEmpty(text))
        {
            return false;
        }

        var rules = _responseRules;
        if (rules.Count == 0)
        {
            return false;
        }

        bool changed = false;
        foreach (var rule in rules)
        {
            if (rule.TabId != null && rule.TabId != tabId)
            {
                continue;
            }

            if (rule.Target != MatchReplaceTarget.Body || string.IsNullOrEmpty(rule.Find))
            {
                continue;
            }

            var next = ReplaceIn(result, rule);
            if (next != result)
            {
                result = next;
                RecordHit(rule.Id);
                changed = true;
            }
        }

        return changed;
    }

    /// <summary>记录一次实际改写命中（任务4：appliedCount 数据源）。</summary>
    private void RecordHit(long ruleId)
    {
        lock (_gate)
        {
            long now = DateTime.UtcNow.Ticks;
            if (!_hits.TryGetValue(ruleId, out var list))
            {
                list = new List<long>();
                _hits[ruleId] = list;
            }

            list.Add(now);
            list.RemoveAll(t => now - t > HitWindowTicks);
        }
    }

    /// <summary>近 60 秒各规则实际命中并改写次数；没有命中记录的规则不出现（调用方按 0 显式回填）。</summary>
    public Dictionary<long, int> AppliedCounts60s()
    {
        lock (_gate)
        {
            long now = DateTime.UtcNow.Ticks;
            var result = new Dictionary<long, int>();
            foreach (var kv in _hits)
            {
                kv.Value.RemoveAll(t => now - t > HitWindowTicks);
                if (kv.Value.Count > 0)
                {
                    result[kv.Key] = kv.Value.Count;
                }
            }

            return result;
        }
    }

    public IReadOnlyList<MatchReplaceRule> List()
    {
        lock (_gate)
        {
            return _rules.ToList();
        }
    }

    /// <summary>Applies enabled request-scoped rules to the request in place，按请求所属 tabId 过滤规则。
    /// O46: 读共享快照零分配（tabId 过滤内联，不物化中间列表）；命中才走 RecordHit 锁。</summary>
    public void ApplyToRequest(IRequest request, int tabId)
    {
        if (!_enabled)
        {
            return;
        }

        var requestRules = _requestRules;
        if (requestRules.Count == 0)
        {
            return;
        }

        foreach (var rule in requestRules)
        {
            if (rule.TabId != null && rule.TabId != tabId)
            {
                continue;
            }

            if (ApplyRule(request, rule))
            {
                RecordHit(rule.Id);
            }
        }
    }

    /// <summary>
    /// 任务4/5：同一套规则语义作用到重放请求（replayExisting / 重放改写）。
    /// 返回改写后的请求与实际命中的规则 id；命中同样计入 appliedCount。
    /// </summary>
    public ReplayRequest ApplyToReplayRequest(ReplayRequest request, int? tabId, out List<long> appliedIds)
    {
        appliedIds = new List<long>();
        if (!_enabled)
        {
            return request;
        }

        var requestRules = _requestRules;
        foreach (var rule in requestRules)
        {
            if (rule.TabId != null && rule.TabId != tabId)
            {
                continue;
            }

            var before = request;
            request = ApplyRuleToReplay(request, rule);
            if (!ReferenceEquals(before, request))
            {
                appliedIds.Add(rule.Id);
                RecordHit(rule.Id);
            }
        }

        return request;
    }

    private static ReplayRequest ApplyRuleToReplay(ReplayRequest request, MatchReplaceRule rule)
    {
        if (string.IsNullOrEmpty(rule.Find))
        {
            return request;
        }

        switch (rule.Target)
        {
            case MatchReplaceTarget.Url:
                if (string.IsNullOrEmpty(request.Url))
                {
                    return request;
                }

                var newUrl = ReplaceIn(request.Url, rule);
                return newUrl == request.Url ? request : request with { Url = newUrl };

            case MatchReplaceTarget.Header:
                {
                    if (request.Headers == null)
                    {
                        return request;
                    }

                    var headers = new NameValueCollection();
                    headers.Add(request.Headers);
                    bool changed = false;
                    foreach (string? key in headers.AllKeys)
                    {
                        if (key == null)
                        {
                            continue;
                        }

                        var value = headers[key] ?? "";
                        var replaced = ReplaceIn(value, rule);
                        if (replaced != value)
                        {
                            headers[key] = replaced;
                            changed = true;
                        }
                    }

                    return changed ? request with { Headers = headers } : request;
                }

            case MatchReplaceTarget.Body:
                {
                    if (request.Body == null || request.Body.Length == 0)
                    {
                        return request;
                    }

                    try
                    {
                        var bodyText = Encoding.UTF8.GetString(request.Body);
                        var newBody = ReplaceIn(bodyText, rule);
                        return newBody == bodyText ? request : request with { Body = Encoding.UTF8.GetBytes(newBody) };
                    }
                    catch (DecoderFallbackException)
                    {
                        return request; // 二进制体跳过本条规则，不打断其余规则
                    }
                }

            default:
                return request;
        }
    }

    /// <summary>返回 true 表示确实产生了改写（用于命中计数）。</summary>
    private static bool ApplyRule(IRequest request, MatchReplaceRule rule)
    {
        if (string.IsNullOrEmpty(rule.Find))
        {
            return false;
        }

        switch (rule.Target)
        {
            case MatchReplaceTarget.Url:
                if (!string.IsNullOrEmpty(request.Url))
                {
                    var newUrl = ReplaceIn(request.Url, rule);
                    if (newUrl != request.Url)
                    {
                        request.Url = newUrl;
                        return true;
                    }
                }

                return false;

            case MatchReplaceTarget.Header:
                {
                    bool changed = false;
                    foreach (string? key in request.Headers.AllKeys)
                    {
                        if (key == null)
                        {
                            continue;
                        }

                        var value = request.Headers[key] ?? "";
                        var replaced = ReplaceIn(value, rule);
                        if (replaced != value)
                        {
                            request.SetHeaderByName(key, replaced, overwrite: true);
                            changed = true;
                        }
                    }

                    return changed;
                }

            case MatchReplaceTarget.Body:
                {
                    var postData = request.PostData;
                    if (postData == null || postData.Elements == null || postData.Elements.Count == 0)
                    {
                        return false;
                    }

                    using var ms = new MemoryStream();
                    foreach (var element in postData.Elements)
                    {
                        if (element.Type == PostDataElementType.Bytes && element.Bytes != null)
                        {
                            ms.Write(element.Bytes, 0, element.Bytes.Length);
                        }
                    }

                    if (ms.Length == 0)
                    {
                        return false;
                    }

                    var bodyText = Encoding.UTF8.GetString(ms.ToArray());
                    var newBody = ReplaceIn(bodyText, rule);
                    if (newBody != bodyText)
                    {
                        request.InitializePostData();
                        var pd = request.PostData!;
                        pd.RemoveElements();
                        var element = pd.CreatePostDataElement();
                        element.Bytes = Encoding.UTF8.GetBytes(newBody);
                        pd.AddElement(element);
                        request.PostData = pd;
                        return true;
                    }

                    return false;
                }

            default:
                return false;
        }
    }

    private static string ReplaceIn(string input, MatchReplaceRule rule)
    {
            if (rule.IsRegex)
            {
                var options = rule.CaseSensitive ? RegexOptions.None : RegexOptions.IgnoreCase;
                try
                {
                    var re = RegexCache.Get(rule.Find, options | RegexOptions.Compiled);
                    return re.Replace(input, rule.Replace);
                }
            catch (ArgumentException)
            {
                return input;
            }
        }

        var comparison = rule.CaseSensitive ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        return input.Replace(rule.Find, rule.Replace, comparison);
    }
}
