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
    /// <summary>C 阶层：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal ProjectService(AgentActions owner) => Owner = new AgentContext(owner);

    internal static RpcException NotOwner(long id, int? tabId) =>
        new("NOT_OWNER", $"请求 {id} 不属于 tab {tabId} 的拦截通道",
            "归属不符：只 forward/drop 本任务通道（或 tab）的挂起请求，避免误动其它并发任务的请求",
            "packet.intercept.list");

    /// <summary>
    /// 中央预分发归属校验：带 agentId 的调用若显式携带 tabId/taskId，
    /// 目标资源已打戳且归属他人项目时拒绝——覆盖全部方法（navigate/click/eval/packet.intercept.* 等），
    /// 不再依赖各动作内联检查（closeTab/task.end 等仍保留内联双保险）。
    /// 未打戳资源/未带 agentId/未显式指定资源 = 放行（opt-in，向后兼容）。
    /// </summary>
    public void EnsureProjectAccess(string method, JsonNode? args)
    {
        if (args == null) return;
        string? agentId = new RpcArgs(args).Str("agentId");
        if (string.IsNullOrEmpty(agentId)) return;
        // project.*/agent.*/rpc.* 自身不校验（create/use/close 在动作内校验 owner）
        if (method.StartsWith("project.") || method.StartsWith("agent.") || method.StartsWith("rpc.")) return;

        int? tabId = new RpcArgs(args).NullableInt("tabId");
        if (tabId.HasValue)
        {
            string? owner = Owner._projects.OwnerOfTab(tabId.Value);
            if (owner != null) Owner._projects.EnsureOwnership(agentId, "tab", tabId.Value.ToString(), owner);
        }

        string? taskId = new RpcArgs(args).Str("taskId");
        if (!string.IsNullOrEmpty(taskId))
        {
            string? owner = Owner._projects.OwnerOfTask(taskId);
            if (owner != null) Owner._projects.EnsureOwnership(agentId, "task", taskId, owner);
        }
    }

    public object ProjectCreate(JsonNode? args)
    {
        string projectId = new RpcArgs(args).Str("projectId")
            ?? throw new RpcException("INVALID_ARGS", "project.create 缺少 projectId",
                "projectId 形如 proj-<owner>-<name>，全局唯一", "project.create", jsonRpcCode: -32602);
        string agentId = new RpcArgs(args).Str("agentId")
            ?? throw new RpcException("INVALID_ARGS", "project.create 缺少 agentId",
                "每条调用方声明自己的 agentId（建议 proj-<owner>- 前缀的 owner 段）", "project.create", jsonRpcCode: -32602);
        if (projectId.Length > 64 || agentId.Length > 64)
            throw new RpcException("INVALID_ARGS", "projectId/agentId 超长（≤64）", null, "project.create", jsonRpcCode: -32602);

        var info = Owner._projects.Create(projectId, agentId);
        LogService.Info($"Agent 项目创建: {projectId} owner={agentId}");
        return new { ok = true, projectId, ownerAgentId = agentId, createdAt = info.CreatedAt.ToString("o") };
    }

    public object ProjectUse(JsonNode? args)
    {
        string projectId = new RpcArgs(args).Str("projectId")
            ?? throw new RpcException("INVALID_ARGS", "project.use 缺少 projectId", null, "project.use", jsonRpcCode: -32602);
        string agentId = new RpcArgs(args).Str("agentId")
            ?? throw new RpcException("INVALID_ARGS", "project.use 缺少 agentId", null, "project.use", jsonRpcCode: -32602);
        var info = Owner._projects.Use(projectId, agentId);
        return new { ok = true, projectId, ownerAgentId = info.OwnerAgentId };
    }

    public object ProjectList(JsonNode? args = null)
    {
        string? agentId = new RpcArgs(args).Str("agentId");
        var list = Owner._projects.List()
            .Where(p => agentId == null || p.OwnerAgentId == agentId)
            .Select(p => new { projectId = p.ProjectId, ownerAgentId = p.OwnerAgentId, tabCount = p.TabIds.Count, taskCount = p.TaskIds.Count, sessionCount = p.SessionNames.Count, current = agentId != null && Owner._projects.CurrentProject(agentId) == p.ProjectId })
            .ToList();
        return new { ok = true, projects = list, count = list.Count };
    }

    public object ProjectInfo(JsonNode? args)
    {
        string projectId = new RpcArgs(args).Str("projectId")
            ?? throw new RpcException("INVALID_ARGS", "project.info 缺少 projectId", null, "project.info", jsonRpcCode: -32602);
        var p = Owner._projects.Info(projectId);
        return new
        {
            ok = true,
            projectId = p.ProjectId,
            ownerAgentId = p.OwnerAgentId,
            createdAt = p.CreatedAt.ToString("o"),
            tabIds = p.TabIds.OrderBy(x => x).ToArray(),
            taskIds = p.TaskIds.OrderBy(x => x).ToArray(),
            sessionNames = p.SessionNames.OrderBy(x => x).ToList(),
        };
    }

    public object ProjectClose(JsonNode? args)
    {
        string projectId = new RpcArgs(args).Str("projectId")
            ?? throw new RpcException("INVALID_ARGS", "project.close 缺少 projectId", null, "project.close", jsonRpcCode: -32602);
        string agentId = new RpcArgs(args).Str("agentId")
            ?? throw new RpcException("INVALID_ARGS", "project.close 缺少 agentId", null, "project.close", jsonRpcCode: -32602);
        bool closeTabs = (new RpcArgs(args).NullableBool("closeTabs") ?? (true));

        var p = Owner._projects.Info(projectId);
        Owner._projects.EnsureOwnership(agentId, "project", projectId, projectId); // 先校验 owner，再动资源
        var closedIds = new List<int>();
        if (closeTabs && Owner._tabManager != null)
        {
            foreach (var tid in p.TabIds.ToList())
            {
                var tab = Owner._tabManager.FindById(tid);
                if (tab != null)
                {
                    Owner._tabManager.CloseTab(tab, true);
                    closedIds.Add(tid);
                }
            }
        }
        // 项目内任务一并结束（否则 TaskBinding 残留会在项目重建后串进新项目任务列表）
        var endedTasks = new List<string>();
        foreach (var kid in p.TaskIds.ToList())
        {
            TaskBinding? tb;
            lock (Owner._tasksGate)
            {
                if (Owner._tasks.TryGetValue(kid, out tb)) Owner._tasks.Remove(kid);
            }
            if (tb != null)
            {
                Owner._router.RemoveChannel(tb.TabId);
                Owner._matchReplace.ClearTab(tb.TabId);
                endedTasks.Add(kid);
            }
        }
        var closed = Owner._projects.Close(projectId, agentId); // 摘除归属索引 + 清 current 映射
        LogService.Info($"Agent 项目关闭: {projectId} 关标签 {closedIds.Count} 结束任务 {endedTasks.Count}");
        return new { ok = true, projectId, closedTabIds = closedIds.ToArray(), endedTaskIds = endedTasks.ToArray() };
    }

}
