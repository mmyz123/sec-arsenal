using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using CefSharp;
using CefSharp.WinForms;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Graphql;
using SecBrowser.Core.Handoff;
using SecBrowser.Core.Interop;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Logging;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Seed;
using SecBrowser.Core.Sources;
using SecBrowser.Core.Whitebox;
using SecBrowser.Core.WsProxy;

namespace SecBrowser.Core.Agent;

internal sealed class TabsService
{
    /// <summary>C 阶层：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal TabsService(AgentActions owner) => Owner = new AgentContext(owner);

    /// <summary>Resolve a tab from RPC args. Uses TabManager if available, falls back to legacy delegates.</summary>
    private BrowserTab? ResolveTab(JsonNode? args, bool throwOnMissing = true)
    {
        if (Owner._tabManager != null)
            return Owner._tabManager.ResolveTab(args, throwOnMissing);

        // Legacy fallback: try "id" or "tabId"
        int id = (new RpcArgs(args).NullableInt("id") ?? ((new RpcArgs(args).NullableInt("tabId") ?? (0))));
        if (id > 0)
        {
            var tab = Owner._listTabs?.Invoke().FirstOrDefault(t => t.Id == id);
            if (tab != null) return tab;
        }
        if (throwOnMissing) throw RpcException.NotFound("未找到匹配的标签");
        return null;
    }

    public object NewTab(JsonNode? args)
    {
        string? url = new RpcArgs(args).Str("url");
        bool active = (new RpcArgs(args).NullableBool("active") ?? (true));
        string? title = new RpcArgs(args).Str("title");
        string? agentId = new RpcArgs(args).Str("agentId");

        if (Owner._tabManager != null)
        {
            var tab = Owner._tabManager.CreateTab(url, active);
            if (tab == null) throw RpcException.State("无法创建标签", "标签创建失败，重试；持续失败检查浏览器进程状态");
            if (title != null) tab.CustomTitle = title;

            // 项目硬隔离：带 agentId 且该 agent 有当前项目时给新标签打戳
            string? proj = agentId != null ? Owner._projects.CurrentProject(agentId) : null;
            if (proj != null) Owner._projects.TagTab(tab.Id, proj);

            // Clone session if requested
            int? cloneFromId = new RpcArgs(args).NullableInt("cloneSessionFrom");
            // (cookie import deferred to RPC layer)

            return new { ok = true, id = tab.Id, url = tab.Address, title = tab.EffectiveTitle, active, groupId = tab.GroupId, projectId = proj };
        }

        // Legacy fallback
        if (Owner._createTab == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        var legacyTab = Owner._createTab.Invoke(url);
        if (legacyTab == null) throw RpcException.State("无法创建标签", "标签创建失败，重试；持续失败检查浏览器进程状态");
        return new { ok = true, id = legacyTab.Id, url = legacyTab.Address, title = legacyTab.Title };
    }

    public object CloseTab(JsonNode? args)
    {
        // Support both "id" and "byUrlContains"
        string? byUrl = new RpcArgs(args).Str("byUrlContains");
        string? agentId = new RpcArgs(args).Str("agentId");
        BrowserTab? tab = null;

        if (!string.IsNullOrEmpty(byUrl))
        {
            tab = Owner._tabManager?.FindByUrlContains(byUrl)
                ?? Owner._listTabs?.Invoke().FirstOrDefault(t =>
                    (t.Address ?? "").Contains(byUrl, StringComparison.OrdinalIgnoreCase));
        }
        else
        {
            tab = ResolveTab(args, throwOnMissing: false)
                ?? Owner._currentTab();
        }

        if (tab == null) throw RpcException.NotFound("未找到匹配的标签");

        // 项目硬隔离：关他人项目标签 → PROJECT_NOT_OWNER
        string? ownerProj = Owner._projects.OwnerOfTab(tab.Id);
        if (ownerProj != null) Owner._projects.EnsureOwnership(agentId, "tab", tab.Id.ToString(), ownerProj);

        if (Owner._tabManager != null)
        {
            Owner._tabManager.CloseTab(tab, true);
            Owner._projects.UntagTab(tab.Id);
            return new { ok = true, id = tab.Id, closed = true };
        }

        Owner._closeTab?.Invoke(tab);
        Owner._projects.UntagTab(tab.Id);
        return new { ok = true, id = tab.Id, closed = true };
    }

    public object CloseTabs(JsonNode? args)
    {
        string mode = (new RpcArgs(args).Str("mode") ?? ("others"));
        int? exceptId = new RpcArgs(args).NullableInt("exceptId");
        bool keepPinned = (new RpcArgs(args).NullableBool("keepPinned") ?? (true));
        string? agentId = new RpcArgs(args).Str("agentId");

        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");

        // 带 agentId：硬隔离——先按归属筛候选再逐个关，绝不碰他人/无戳标签
        if (agentId != null)
        {
            string? proj = Owner._projects.CurrentProject(agentId);
            if (proj == null)
                throw new RpcException("PROJECT_NOT_FOUND",
                    $"agent {agentId} 未激活任何项目，closeTabs 拒绝执行",
                    "先 project.create/use 激活项目，再在项目内操作", "project.create", jsonRpcCode: -32602);

            var all = Owner._tabManager.Tabs.ToList();
            int except = exceptId ?? Owner._tabManager.ActiveTab?.Id ?? -1;
            var candidates = mode switch
            {
                "others" => all.Where(t => t.Id != except && !(keepPinned && t.Pinned)).ToList(),
                "right" => all.Where(t => t.Id > except && all.IndexOf(t) > all.FindIndex(x => x.Id == except)).ToList(),
                "left" => all.Where(t => all.IndexOf(t) < all.FindIndex(x => x.Id == except)).ToList(),
                "all" => all.Where(t => !(keepPinned && t.Pinned)).ToList(),
                _ => new List<BrowserTab>()
            };
            var mine = candidates.Where(t => Owner._projects.OwnerOfTab(t.Id) == proj).ToList();
            foreach (var t in mine)
            {
                Owner._tabManager.CloseTab(t, true);
                Owner._projects.UntagTab(t.Id);
            }
            return new { ok = true, closedIds = mine.Select(t => t.Id).ToArray(), remaining = Owner._tabManager.Tabs.Count };
        }

        var closed = Owner._tabManager.CloseTabs(mode, exceptId, keepPinned);
        foreach (var t in closed) Owner._projects.UntagTab(t.Id);
        return new { ok = true, closedIds = closed.Select(t => t.Id).ToArray(), remaining = Owner._tabManager.Tabs.Count };
    }

    public object SwitchTab(JsonNode? args)
    {
        if (Owner._tabManager != null)
        {
            var tab = Owner._tabManager.ResolveTab(args, throwOnMissing: false);
            if (tab == null)
            {
                // Try convenience params
                if (new RpcArgs(args).NullableBool("toNext") == true)
                {
                    var tabs = Owner._tabManager.Tabs.ToList();
                    var active = Owner._tabManager.ActiveTab;
                    int idx = active != null ? tabs.IndexOf(active) : -1;
                    tab = idx >= 0 && idx < tabs.Count - 1 ? tabs[idx + 1] : tabs.FirstOrDefault();
                }
                else if (new RpcArgs(args).NullableBool("toPrev") == true)
                {
                    var tabs = Owner._tabManager.Tabs.ToList();
                    var active = Owner._tabManager.ActiveTab;
                    int idx = active != null ? tabs.IndexOf(active) : -1;
                    tab = idx > 0 ? tabs[idx - 1] : tabs.LastOrDefault();
                }
            }

            if (tab == null) throw RpcException.NotFound("未找到匹配的标签");
            Owner._tabManager.SwitchTab(tab);
            return new { ok = true, id = tab.Id, url = tab.Address, title = tab.EffectiveTitle };
        }

        // Legacy fallback
        int id = (new RpcArgs(args).NullableInt("id") ?? (0));
        var legacyTab = Owner._listTabs?.Invoke().FirstOrDefault(t => t.Id == id);
        if (legacyTab == null) throw RpcException.NotFound($"未找到标签页 {id}", "id");
        Owner._switchTab?.Invoke(legacyTab);
        return new { ok = true, id = legacyTab.Id };
    }

    public object DuplicateTab(JsonNode? args)
    {
        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        var source = ResolveTab(args);
        if (source == null) throw RpcException.NotFound("未找到要复制的标签页");
        bool active = (new RpcArgs(args).NullableBool("active") ?? (true));

        var newTab = Owner._tabManager.DuplicateTab(source, active);
        if (newTab == null) throw new InvalidOperationException("无法复制标签");
        return new { ok = true, id = newTab.Id, sourceId = source.Id, url = newTab.Address, title = newTab.EffectiveTitle };
    }

    public object ReopenTab(JsonNode? args)
    {
        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        int index = (new RpcArgs(args).NullableInt("index") ?? (0));
        var tab = Owner._tabManager.ReopenTab(index);
        if (tab == null) throw RpcException.State("无可重开的标签页", "没有可重开的标签页，先 browser.openTab 新建");
        return new { ok = true, id = tab.Id, url = tab.Address, title = tab.Title };
    }

    public object PinTab(JsonNode? args)
    {
        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        var tab = ResolveTab(args);
        if (tab == null) throw RpcException.NotFound("未找到标签页");
        return Owner._tabManager.PinTab(tab);
    }

    public object UnpinTab(JsonNode? args)
    {
        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        var tab = ResolveTab(args);
        if (tab == null) throw RpcException.NotFound("未找到标签页");
        return Owner._tabManager.UnpinTab(tab);
    }

    public object MuteTab(JsonNode? args)
    {
        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        var tab = ResolveTab(args);
        if (tab == null) throw RpcException.NotFound("未找到标签页");
        bool muted = (new RpcArgs(args).NullableBool("muted") ?? (true));
        return Owner._tabManager.MuteTab(tab, muted);
    }

    public object MoveTab(JsonNode? args)
    {
        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        var tab = ResolveTab(args);
        if (tab == null) throw RpcException.NotFound("未找到标签页");
        int? toIndex = new RpcArgs(args).NullableInt("toIndex");
        string? toGroup = new RpcArgs(args).Str("toGroup");
        return Owner._tabManager.MoveTab(tab, toIndex, toGroup);
    }

    public object SetTabTitle(JsonNode? args)
    {
        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        var tab = ResolveTab(args);
        if (tab == null) throw RpcException.NotFound("未找到标签页");
        string title = new RpcArgs(args).RequireString("title");
        return Owner._tabManager.SetTabTitle(tab, title);
    }

    public object GetTabInfo(JsonNode? args)
    {
        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        var tab = ResolveTab(args);
        if (tab == null) throw RpcException.NotFound("未找到标签页");
        return Owner._tabManager.GetTabInfo(tab);
    }

    public object FindTab(JsonNode? args)
    {
        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        string keyword = new RpcArgs(args).RequireString("keyword");
        string scope = (new RpcArgs(args).Str("scope") ?? ("both"));
        return Owner._tabManager.FindTab(keyword, scope);
    }

    public object GroupTabs(JsonNode? args)
    {
        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        var ids = args?["ids"]?.AsArray()?.Select(x => x?.GetValue<int>() ?? 0).ToList()
            ?? throw new ArgumentException("缺少 ids");
        string groupName = new RpcArgs(args).RequireString("groupName");
        string? color = new RpcArgs(args).Str("color");
        return Owner._tabManager.GroupTabs(ids, groupName, color);
    }

    public object UngroupTab(JsonNode? args)
    {
        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        var tab = ResolveTab(args);
        if (tab == null) throw RpcException.NotFound("未找到标签页");
        return Owner._tabManager.UngroupTab(tab);
    }

    public object ListGroups(JsonNode? args)
    {
        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        return Owner._tabManager.ListGroups();
    }

    public object TileTabs(JsonNode? args)
    {
        if (Owner._tabManager == null) throw RpcException.State("标签管理不可", "浏览器窗口/标签管理器未就绪，确认浏览器已启动后重试");
        var ids = args?["ids"]?.AsArray()?.Select(x => x?.GetValue<int>() ?? 0).ToList()
            ?? throw new ArgumentException("缺少 ids");
        string layout = (new RpcArgs(args).Str("layout") ?? ("horizontal"));
        bool capture = (new RpcArgs(args).NullableBool("capture") ?? (false));

        var tabs = ids.Select(id => Owner._tabManager.FindById(id)).Where(t => t != null).ToList();
        if (tabs.Count < 2) throw new ArgumentException("至少需要 2 个标签页");

        // Capture all tabs and merge
        string tilePath = System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
            $"tile_{string.Join("_", ids)}.png");

        return new { ok = true, layout, tabs = tabs.Select(t => new { id = t!.Id, url = t.Address }).ToList(), screenshotPath = capture ? tilePath : null };
    }

    public object ListTabs(JsonNode? args = null)
    {
        string? groupId = new RpcArgs(args).Str("groupId");
        string? agentId = new RpcArgs(args).Str("agentId");
        string? filterProj = new RpcArgs(args).Str("projectId")
            ?? (agentId != null ? Owner._projects.CurrentProject(agentId) : null);
        if (Owner._tabManager != null)
        {
            var all = Owner._tabManager.Tabs.Where(t => groupId == null || t.GroupId == groupId).ToList();
            var tabsArr = new JsonArray();
            foreach (var t in all)
            {
                string? proj = Owner._projects.OwnerOfTab(t.Id);
                if (filterProj != null && proj != filterProj) continue;
                tabsArr.Add(new JsonObject
                {
                    ["id"] = t.Id,
                    ["title"] = t.EffectiveTitle,
                    ["url"] = t.Address,
                    ["active"] = t == Owner._tabManager.ActiveTab,
                    ["pinned"] = t.Pinned,
                    ["muted"] = t.Muted,
                    ["groupId"] = t.GroupId,
                    ["loading"] = t.IsLoading,
                    ["projectId"] = proj,
                });
            }
            return new JsonObject
            {
                ["activeId"] = Owner._tabManager.ActiveTab?.Id,
                ["count"] = tabsArr.Count,
                ["tabs"] = tabsArr,
            };
        }

        // Legacy fallback
        var tabs = Owner._listTabs?.Invoke() ?? Enumerable.Empty<BrowserTab>();
        var active = Owner._currentTab();
        return new
        {
            activeId = active?.Id,
            tabs = tabs.Select(t => new { id = t.Id, title = t.Title, url = t.Address, active = t == active, projectId = Owner._projects.OwnerOfTab(t.Id) }),
        };
    }

    /// <summary>
    /// Resolve the tab for a method call. 解析顺序：显式 tabId > taskId 绑定 tabId > 活动标签页
    /// 显式指定 tabId/taskId 但标签页不存在时报 TAB_NOT_FOUND / TASK_NOT_FOUND（防呆，
    /// 避免忘带 tabId 或对方关标签后调用被静默打到别人的标签上）。
    /// </summary>
    internal BrowserTab? GetTab(JsonNode? args)
    {
        int? tabId = Owner.ResolveTabId(args);
        if (tabId.HasValue && Owner._tabManager != null)
        {
            var tab = Owner._tabManager.FindById(tabId.Value);
            if (tab == null)
            {
                throw new RpcException("TAB_NOT_FOUND", $"标签页不存在: {tabId.Value}",
                    "该标签页可能已关闭， browser.listTabs 确认", "browser.listTabs", jsonRpcCode: -32602);
            }

            return tab;
        }

        return Owner._currentTab();
    }

    /// <summary>
    /// 解析调用归属的标签页：显式 tabId &gt; taskId 绑定的 tabId &gt; null（未指定，由各方法按旧语义处理：
    /// 拦截/match.replace 走全局通道与全局规则，导航类走活动标签页）。
    /// </summary>
    internal int? ResolveTabId(JsonNode? args)
    {
        int? tabId = new RpcArgs(args).NullableInt("tabId");
        if (tabId.HasValue)
        {
            return tabId;
        }

        string? taskId = new RpcArgs(args).Str("taskId");
        if (!string.IsNullOrWhiteSpace(taskId))
        {
            lock (Owner._tasksGate)
            {
                if (Owner._tasks.TryGetValue(taskId, out var t))
                {
                    return t.TabId;
                }
            }

            throw new RpcException("TASK_NOT_FOUND", $"未知任务: {taskId}",
                " task.list 查看现有任务，或 task.begin 创建", "task.list", jsonRpcCode: -32602);
        }

        return null;
    }

    /// <summary>
    /// 解析拦截通道：带 tabId/taskId 为 tab 的独立通道（只列/只放行该 tab）；
    /// 不带 tabId 走全局通道（旧行为：拦所有标签页）。
    /// </summary>
    internal InterceptController ResolveInterceptChannel(JsonNode? args, out int? tabId)
    {
        tabId = Owner.ResolveTabId(args);
        return tabId.HasValue ? Owner._router.Channel(tabId.Value) : Owner._router.Global;
    }

}
