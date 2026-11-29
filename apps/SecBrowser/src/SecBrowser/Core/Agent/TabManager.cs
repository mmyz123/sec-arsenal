using SecBrowser.Core.Cef;
using SecBrowser.Core.Logging;
using System.Text.Json.Nodes;

namespace SecBrowser.Core.Agent;

/// <summary>
/// Centralized tab state manager. Owns the tab list, active tab tracking,
/// closed tabs stack, and group management. All tab operations go through here.
/// </summary>
public sealed class TabManager
{
    private readonly List<BrowserTab> _tabs = new();
    private readonly object _gate = new();
    private readonly int _maxClosedTabs = 10;

    // Closed tabs stack (most recent first)
    private readonly List<ClosedTabEntry> _closedTabs = new();

    // Groups: groupId -> (name, color, tabIds)
    private readonly Dictionary<string, TabGroup> _groups = new();

    // Delegates for UI operations (must run on UI thread)
    private readonly Func<string?, bool, BrowserTab?> _createBrowser;
    private readonly Action<BrowserTab> _closeBrowser;
    private readonly Action<BrowserTab> _switchBrowser;
    private readonly Func<BrowserTab?> _getActiveBrowser;
    private readonly Action<int>? _moveBrowser;

    // Active tab reference (set by UI thread)
    private volatile BrowserTab? _activeTab;

    public TabManager(
        Func<string?, bool, BrowserTab?> createBrowser,
        Action<BrowserTab> closeBrowser,
        Action<BrowserTab> switchBrowser,
        Func<BrowserTab?> getActiveBrowser,
        Action<int>? moveBrowser = null)
    {
        _createBrowser = createBrowser;
        _closeBrowser = closeBrowser;
        _switchBrowser = switchBrowser;
        _getActiveBrowser = getActiveBrowser;
        _moveBrowser = moveBrowser;
    }

    // ===== Internal state access =====

    public IReadOnlyList<BrowserTab> Tabs { get { lock (_gate) return _tabs.ToArray(); } }
    public BrowserTab? ActiveTab => _activeTab;
    public IReadOnlyList<ClosedTabEntry> ClosedTabs { get { lock (_gate) return _closedTabs.ToArray(); } }

    public void TrackTab(BrowserTab tab)
    {
        lock (_gate)
        {
            if (!_tabs.Contains(tab))
                _tabs.Add(tab);
        }
    }

    public void UntrackTab(BrowserTab? tab)
    {
        if (tab == null)
        {
            return;
        }

        lock (_gate)
        {
            _tabs.Remove(tab);
        }
    }

    public void SetActiveTab(BrowserTab? tab)
    {
        _activeTab = tab;
    }

    // ===== Resolution helpers =====

    public BrowserTab? ResolveTab(JsonNode? args, bool throwOnMissing = true)
    {
        // Try "id" (int)
        int? id = new RpcArgs(args).NullableInt("id");
        if (id.HasValue)
        {
            var tab = FindById(id.Value);
            if (tab != null) return tab;
        }

        // Try "tabId" (int)
        int? tabId = new RpcArgs(args).NullableInt("tabId");
        if (tabId.HasValue)
        {
            var tab = FindById(tabId.Value);
            if (tab != null) return tab;
        }

        // Try "byTitleContains"
        string? byTitle = new RpcArgs(args).Str("byTitleContains");
        if (!string.IsNullOrEmpty(byTitle))
        {
            var tab = FindByTitleContains(byTitle);
            if (tab != null) return tab;
        }

        // Try "byUrlContains"
        string? byUrl = new RpcArgs(args).Str("byUrlContains");
        if (!string.IsNullOrEmpty(byUrl))
        {
            var tab = FindByUrlContains(byUrl);
            if (tab != null) return tab;
        }

        if (throwOnMissing)
            throw RpcException.NotFound("未找到匹配的标签页");

        return null;
    }

    public BrowserTab? FindById(int id)
    {
        lock (_gate) return _tabs.FirstOrDefault(t => t.Id == id);
    }

    public BrowserTab? FindByTitleContains(string substring)
    {
        lock (_gate) return _tabs.FirstOrDefault(t =>
            (t.EffectiveTitle ?? "").Contains(substring, StringComparison.OrdinalIgnoreCase));
    }

    public BrowserTab? FindByUrlContains(string substring)
    {
        lock (_gate) return _tabs.FirstOrDefault(t =>
            (t.Address ?? "").Contains(substring, StringComparison.OrdinalIgnoreCase));
    }

    // ===== Core tab operations =====

    public BrowserTab? CreateTab(string? url, bool active = true)
    {
        var tab = _createBrowser(url, active);
        if (tab != null)
        {
            lock (_gate)
            {
                if (!_tabs.Contains(tab))
                    _tabs.Add(tab);
            }
        }
        return tab;
    }

    public void CloseTab(BrowserTab? tab, bool addToStack = true)
    {
        if (addToStack && tab != null)
        {
            lock (_gate)
            {
                _closedTabs.Insert(0, new ClosedTabEntry
                {
                    Url = tab.Address,
                    Title = tab.EffectiveTitle,
                    ClosedAt = DateTime.Now
                });
                if (_closedTabs.Count > _maxClosedTabs)
                    _closedTabs.RemoveAt(_closedTabs.Count - 1);
            }
        }

        lock (_gate)
        {
            if (tab == null)
            {
                return;
            }

            _tabs.Remove(tab);
            // Remove from any group
            foreach (var g in _groups.Values)
                g.TabIds.Remove(tab.Id);
        }

        _closeBrowser(tab);
    }

    public void SwitchTab(BrowserTab tab)
    {
        _activeTab = tab;
        _switchBrowser(tab);
    }

    public List<BrowserTab> CloseTabs(string mode, int? exceptId = null, bool keepPinned = true)
    {
        List<BrowserTab> toClose;
        lock (_gate)
        {
            var active = _activeTab;
            int except = exceptId ?? active?.Id ?? -1;

            toClose = mode switch
            {
                "others" => _tabs.Where(t => t.Id != except && !(keepPinned && t.Pinned)).ToList(),
                "right" => GetTabsRightOf(except),
                "left" => GetTabsLeftOf(except),
                "all" => _tabs.Where(t => !(keepPinned && t.Pinned)).ToList(),
                "duplicates" => FindDuplicateTabs(),
                _ => new List<BrowserTab>()
            };
        }

        foreach (var tab in toClose)
            CloseTab(tab, true);

        return toClose;
    }

    public BrowserTab? DuplicateTab(BrowserTab source, bool active = true)
    {
        var newTab = CreateTab(source.Address, active);
        if (newTab != null)
        {
            // Copy metadata
            newTab.CustomTitle = source.CustomTitle != null ? source.CustomTitle + " (副本)" : null;
            newTab.Pinned = false;
            newTab.Muted = source.Muted;
            if (source.GroupId != null)
                SetTabGroup(newTab.Id, source.GroupId);
        }
        return newTab;
    }

    public BrowserTab? ReopenTab(int index = 0)
    {
        ClosedTabEntry? entry;
        lock (_gate)
        {
            if (index >= _closedTabs.Count)
                throw RpcException.State("无可重开的标签页", "没有可重开的标签页，先 browser.openTab 新建");
            entry = _closedTabs[index];
            _closedTabs.RemoveAt(index);
        }

        return CreateTab(entry.Url, true);
    }

    // ===== Tab properties =====

    public object PinTab(BrowserTab tab)
    {
        tab.Pinned = true;
        return new { ok = true, id = tab.Id, pinned = true };
    }

    public object UnpinTab(BrowserTab tab)
    {
        tab.Pinned = false;
        return new { ok = true, id = tab.Id, pinned = false };
    }

    public object MuteTab(BrowserTab tab, bool muted)
    {
        tab.Muted = muted;
        return new { ok = true, id = tab.Id, muted };
    }

    public object MoveTab(BrowserTab tab, int? toIndex = null, string? toGroup = null)
    {
        if (toIndex.HasValue)
        {
            lock (_gate)
            {
                _tabs.Remove(tab);
                int idx = Math.Clamp(toIndex.Value, 0, _tabs.Count);
                _tabs.Insert(idx, tab);
            }
            _moveBrowser?.Invoke(toIndex.Value);
        }

        if (toGroup != null)
        {
            SetTabGroup(tab.Id, toGroup);
        }

        int currentIndex;
        lock (_gate) { currentIndex = _tabs.IndexOf(tab); }
        return new { ok = true, id = tab.Id, index = currentIndex, groupId = tab.GroupId };
    }

    public object SetTabTitle(BrowserTab tab, string title)
    {
        tab.CustomTitle = title;
        return new { ok = true, id = tab.Id, title };
    }

    // ===== Groups =====

    public void SetTabGroup(int tabId, string groupId, string? name = null, string? color = null)
    {
        lock (_gate)
        {
            var tab = _tabs.FirstOrDefault(t => t.Id == tabId);
            if (tab == null) return;

            // Remove from old group
            if (tab.GroupId != null && _groups.TryGetValue(tab.GroupId, out var oldGroup))
                oldGroup.TabIds.Remove(tabId);

            tab.GroupId = groupId;

            if (!_groups.ContainsKey(groupId))
                _groups[groupId] = new TabGroup { GroupId = groupId, Name = name ?? groupId, Color = color ?? "grey" };

            var g = _groups[groupId];
            if (name != null) g.Name = name;
            if (color != null) g.Color = color;
            if (!g.TabIds.Contains(tabId))
                g.TabIds.Add(tabId);
        }
    }

    public object UngroupTab(BrowserTab tab)
    {
        lock (_gate)
        {
            if (tab.GroupId != null && _groups.TryGetValue(tab.GroupId, out var g))
                g.TabIds.Remove(tab.Id);
            tab.GroupId = null;
        }
        return new { ok = true, id = tab.Id, groupId = (string?)null };
    }

    public object ListGroups()
    {
        lock (_gate)
        {
            var groups = _groups.Values.Select(g => new
            {
                groupId = g.GroupId,
                name = g.Name,
                color = g.Color,
                tabIds = g.TabIds.ToArray()
            }).ToList();
            return new { ok = true, groups };
        }
    }

    public object GroupTabs(List<int> ids, string groupName, string? color = null)
    {
        var groupId = "g_" + Guid.NewGuid().ToString("N")[..8];
        foreach (var id in ids)
            SetTabGroup(id, groupId, groupName, color);

        return new { ok = true, groupId, ids };
    }

    // ===== Search =====

    public object FindTab(string keyword, string scope = "both")
    {
        lock (_gate)
        {
            var matches = _tabs.Where(t =>
            {
                bool matchTitle = scope is "title" or "both" &&
                    (t.EffectiveTitle ?? "").Contains(keyword, StringComparison.OrdinalIgnoreCase);
                bool matchUrl = scope is "url" or "both" &&
                    (t.Address ?? "").Contains(keyword, StringComparison.OrdinalIgnoreCase);
                return matchTitle || matchUrl;
            }).Select(t => new { id = t.Id, title = t.EffectiveTitle, url = t.Address }).ToList();

            return new { ok = true, count = matches.Count, matches };
        }
    }

    // ===== Tab info =====

    public object GetTabInfo(BrowserTab tab)
    {
        return new
        {
            ok = true,
            id = tab.Id,
            title = tab.EffectiveTitle,
            url = tab.Address,
            active = tab == _activeTab,
            pinned = tab.Pinned,
            muted = tab.Muted,
            groupId = tab.GroupId,
            loading = tab.IsLoading,
            createdAt = tab.CreatedAt.ToString("yyyy-MM-ddTHH:mm:ss"),
        };
    }

    // ===== List tabs =====

    public object ListTabs(string? groupId = null)
    {
        lock (_gate)
        {
            var tabs = groupId != null
                ? _tabs.Where(t => t.GroupId == groupId).ToList()
                : _tabs.ToList();

            return new
            {
                activeId = _activeTab?.Id,
                count = tabs.Count,
                tabs = tabs.Select(t => new
                {
                    id = t.Id,
                    title = t.EffectiveTitle,
                    url = t.Address,
                    active = t == _activeTab,
                    pinned = t.Pinned,
                    muted = t.Muted,
                    groupId = t.GroupId,
                    loading = t.IsLoading,
                }).ToList()
            };
        }
    }

    // ===== Helpers =====

    private List<BrowserTab> GetTabsRightOf(int tabId)
    {
        lock (_gate)
        {
            int idx = _tabs.FindIndex(t => t.Id == tabId);
            if (idx < 0) return new List<BrowserTab>();
            return _tabs.Skip(idx + 1).ToList();
        }
    }

    private List<BrowserTab> GetTabsLeftOf(int tabId)
    {
        lock (_gate)
        {
            int idx = _tabs.FindIndex(t => t.Id == tabId);
            if (idx < 0) return new List<BrowserTab>();
            return _tabs.Take(idx).ToList();
        }
    }

    private List<BrowserTab> FindDuplicateTabs()
    {
        lock (_gate)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var dupes = new List<BrowserTab>();
            foreach (var t in _tabs)
            {
                if (!string.IsNullOrEmpty(t.Address) && !seen.Add(t.Address))
                    dupes.Add(t);
            }
            // Keep first occurrence of each URL, close rest
            return dupes;
        }
    }

    // ===== Nested types =====

    public sealed class ClosedTabEntry
    {
        public string? Url { get; init; }
        public string? Title { get; init; }
        public DateTime ClosedAt { get; init; }
    }

    public sealed class TabGroup
    {
        public string GroupId { get; init; } = "";
        public string Name { get; set; } = "";
        public string Color { get; set; } = "grey";
        public List<int> TabIds { get; } = new();
    }
}
