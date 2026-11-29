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

internal sealed partial class ProjectService
{
    /// <summary>task.list / agent.status 共用的任务全景数组。</summary>
    internal List<object> BuildTaskList()
    {
        List<TaskBinding> snapshot;
        lock (Owner._tasksGate)
        {
            snapshot = Owner._tasks.Values.OrderBy(t => t.BegunAt).ToList();
        }

        var list = new List<object>(snapshot.Count);
        foreach (var t in snapshot)
        {
            var tab = Owner._tabManager?.FindById(t.TabId);
            var channel = Owner._router.FindChannel(t.TabId);
            list.Add(new TaskRow
            {
                TaskId = t.TaskId,
                Name = t.Name,
                TabId = t.TabId,
                Stale = tab == null,
                Url = tab?.Address,
                InterceptEnabled = channel?.Enabled ?? false,
                HeldCount = channel?.HeldCount ?? 0,
                ProjectId = t.ProjectId,
            });
        }

        return list;
    }

    public object TaskBegin(JsonNode? args)
    {
        string? name = new RpcArgs(args).Str("name");
        string? agentId = new RpcArgs(args).Str("agentId");
        int? tabId = Owner.ResolveTabId(args) ?? Owner._currentTab()?.Id;
        if (!tabId.HasValue)
        {
            throw new RpcException("TAB_NOT_FOUND", "task.begin 无法确定标签",
                "指定 tabId（或 taskId），或先打开一个标签页", "browser.newTab", jsonRpcCode: -32602);
        }

        if (Owner._tabManager == null || Owner._tabManager.FindById(tabId.Value) == null)
        {
            throw new RpcException("TAB_NOT_FOUND", $"标签页不存在: {tabId.Value}",
                "该标签页可能已关闭， browser.listTabs 确认", "browser.listTabs", jsonRpcCode: -32602);
        }

        // 项目硬隔离：开任务的标签若已归属他人项目 → 拒绝
        string? ownerProj = Owner._projects.OwnerOfTab(tabId.Value);
        if (ownerProj != null) Owner._projects.EnsureOwnership(agentId, "tab", tabId.Value.ToString(), ownerProj);

        // 带 agentId 且有当前项目：任务打戳归属
        string? proj = agentId != null ? Owner._projects.CurrentProject(agentId) : ownerProj;
        if (proj != null && ownerProj == null) Owner._projects.TagTab(tabId.Value, proj);

        string taskId;
        string taskName;
        lock (Owner._tasksGate)
        {
            taskId = $"t{++Owner._taskSeq}";
            taskName = string.IsNullOrWhiteSpace(name) ? $"task-{Owner._taskSeq}" : name!;
            Owner._tasks[taskId] = new TaskBinding
            {
                TaskId = taskId,
                Name = taskName,
                TabId = tabId.Value,
                ProjectId = proj,
            };
        }
        if (proj != null) Owner._projects.TagTask(taskId, proj);

        LogService.Info($"Agent 任务开始 {taskId} -> tab {tabId.Value} project={proj ?? "-"}");
        return new { ok = true, taskId, tabId = tabId.Value, name = taskName, projectId = proj };
    }

    public object TaskList(JsonNode? args = null)
    {
        string? agentId = new RpcArgs(args).Str("agentId");
        string? filterProj = new RpcArgs(args).Str("projectId")
            ?? (agentId != null ? Owner._projects.CurrentProject(agentId) : null);
        var tasks = BuildTaskList();
        // 项目过滤：只回本项目任务；未打戳任务一律不出现在过滤结果里（防串轮）
        if (filterProj != null)
        {
            tasks = tasks.Where(t => (t as TaskRow)?.ProjectId == filterProj).ToList();
        }
        return new { tasks, count = tasks.Count };
    }

    public object TaskEnd(JsonNode? args)
    {
        string? taskId = new RpcArgs(args).Str("taskId")
            ?? throw new ArgumentException("缺少 taskId");
        string? agentId = new RpcArgs(args).Str("agentId");
        TaskBinding? task;
        lock (Owner._tasksGate)
        {
            if (!Owner._tasks.TryGetValue(taskId, out task))
            {
                throw new RpcException("TASK_NOT_FOUND", $"未知任务: {taskId}",
                    " task.list 查看现有任务", "task.list", jsonRpcCode: -32602);
            }

            // 项目硬隔离：结束他人项目任务 → 拒绝
            if (task.ProjectId != null) Owner._projects.EnsureOwnership(agentId, "task", taskId, task.ProjectId);

            Owner._tasks.Remove(taskId);
        }
        Owner._projects.UntagTask(taskId);

        bool cleanup = (new RpcArgs(args).NullableBool("cleanup") ?? (true));
        if (cleanup)
        {
        // 关该 tab 拦截通道（先 DropAll 挂起项释放 CEF callback 再清该 tab 的 match.replace 规则
            Owner._router.RemoveChannel(task.TabId);
            Owner._matchReplace.ClearTab(task.TabId);
        }

        LogService.Info($"Agent 任务结束: {taskId} tab {task.TabId} cleanup={cleanup}");
        return new { ok = true, taskId, tabId = task.TabId, cleaned = cleanup };
    }

    // ===== 项目硬隔离（project.*）：多 agent 并发互不可见，越界 PROJECT_NOT_OWNER =====

}
