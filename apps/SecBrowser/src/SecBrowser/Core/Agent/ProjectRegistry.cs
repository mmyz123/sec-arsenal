using System.Text.Json.Nodes;

namespace SecBrowser.Core.Agent;

/// <summary>
/// 项目（Project）注册表：projectId → {ownerAgentId, tabIds, taskIds, sessionNames}。
/// 多 Agent 并发的硬隔离中枢——资源（标签/任务/会话）在创建时打上 projectId 戳，
/// 后续操作经 EnsureProjectOwnership 归属校验，越界返回 PROJECT_NOT_OWNER。
/// </summary>
public sealed class ProjectRegistry
{
    public sealed class ProjectInfo
    {
        public string ProjectId { get; init; } = "";
        public string OwnerAgentId { get; init; } = "";
        public DateTimeOffset CreatedAt { get; init; } = DateTimeOffset.Now;
        public HashSet<int> TabIds { get; } = new();
        public HashSet<string> TaskIds { get; } = new();
        public HashSet<string> SessionNames { get; } = new();
    }

    private readonly object _gate = new();
    private readonly Dictionary<string, ProjectInfo> _projects = new();
    // agentId -> 当前激活的 projectId（project.use 设置）
    private readonly Dictionary<string, string> _agentCurrent = new();
    // 资源归属索引：tabId/taskId/sessionName -> projectId
    private readonly Dictionary<int, string> _tabOwner = new();
    private readonly Dictionary<string, string> _taskOwner = new();
    private readonly Dictionary<string, string> _sessionOwner = new();

    public ProjectInfo Create(string projectId, string ownerAgentId)
    {
        lock (_gate)
        {
            if (_projects.ContainsKey(projectId))
                throw new RpcException("PROJECT_EXISTS", $"项目已存在: {projectId}",
                    "换一个 projectId，或 project.use 复用", "project.use", jsonRpcCode: -32602);

            var info = new ProjectInfo { ProjectId = projectId, OwnerAgentId = ownerAgentId };
            _projects[projectId] = info;
            _agentCurrent[ownerAgentId] = projectId;
            return info;
        }
    }

    public ProjectInfo Use(string projectId, string agentId)
    {
        lock (_gate)
        {
            if (!_projects.TryGetValue(projectId, out var info))
                throw new RpcException("PROJECT_NOT_FOUND", $"项目不存在: {projectId}",
                    "先 project.create 创建", "project.create", jsonRpcCode: -32602);
            if (info.OwnerAgentId != agentId)
                throw new RpcException("PROJECT_NOT_OWNER",
                    $"项目 {projectId} 属于 agent {info.OwnerAgentId}，当前 agent {agentId} 无权切换",
                    "只能 project.use 自己创建的项目", "project.list", jsonRpcCode: -32602);
            _agentCurrent[agentId] = projectId;
            return info;
        }
    }

    public List<ProjectInfo> List()
    {
        lock (_gate) return _projects.Values.OrderBy(p => p.CreatedAt).ToList();
    }

    public ProjectInfo Info(string projectId)
    {
        lock (_gate)
        {
            return _projects.TryGetValue(projectId, out var info)
                ? info
                : throw new RpcException("PROJECT_NOT_FOUND", $"项目不存在: {projectId}",
                    "project.list 查看现有项目", "project.list", jsonRpcCode: -32602);
        }
    }

    public ProjectInfo Close(string projectId, string agentId)
    {
        lock (_gate)
        {
            if (!_projects.TryGetValue(projectId, out var info))
                throw new RpcException("PROJECT_NOT_FOUND", $"项目不存在: {projectId}",
                    "project.list 查看现有项目", "project.list", jsonRpcCode: -32602);
            if (info.OwnerAgentId != agentId)
                throw new RpcException("PROJECT_NOT_OWNER",
                    $"项目 {projectId} 属于 agent {info.OwnerAgentId}，当前 agent {agentId} 无权关闭",
                    "只能关闭自己创建的项目", "project.list", jsonRpcCode: -32602);

            // 摘除资源归属索引
            foreach (var tid in info.TabIds) _tabOwner.Remove(tid);
            foreach (var kid in info.TaskIds) _taskOwner.Remove(kid);
            foreach (var sname in info.SessionNames) _sessionOwner.Remove(sname);

            _projects.Remove(projectId);
            // 清理指向该项目的 current 映射
            foreach (var kv in _agentCurrent.Where(kv => kv.Value == projectId).ToList())
                _agentCurrent.Remove(kv.Key);

            return info;
        }
    }

    /// <summary>当前 agentId 激活的 projectId；无则 null。</summary>
    public string? CurrentProject(string agentId)
    {
        lock (_gate) return _agentCurrent.GetValueOrDefault(agentId);
    }

    // ===== 资源打戳 =====

    public void TagTab(int tabId, string projectId)
    {
        lock (_gate)
        {
            _tabOwner[tabId] = projectId;
            _projects[projectId].TabIds.Add(tabId);
        }
    }

    public void TagTask(string taskId, string projectId)
    {
        lock (_gate)
        {
            _taskOwner[taskId] = projectId;
            _projects[projectId].TaskIds.Add(taskId);
        }
    }

    public void TagSession(string sessionName, string projectId)
    {
        lock (_gate)
        {
            _sessionOwner[sessionName] = projectId;
            _projects[projectId].SessionNames.Add(sessionName);
        }
    }

    public void UntagTab(int tabId)
    {
        lock (_gate)
        {
            if (_tabOwner.TryGetValue(tabId, out var pid))
            {
                _tabOwner.Remove(tabId);
                if (_projects.TryGetValue(pid, out var info)) info.TabIds.Remove(tabId);
            }
        }
    }

    public void UntagTask(string taskId)
    {
        lock (_gate)
        {
            if (_taskOwner.TryGetValue(taskId, out var pid))
            {
                _taskOwner.Remove(taskId);
                if (_projects.TryGetValue(pid, out var info)) info.TaskIds.Remove(taskId);
            }
        }
    }

    public void UntagSession(string sessionName)
    {
        lock (_gate)
        {
            if (_sessionOwner.TryGetValue(sessionName, out var pid))
            {
                _sessionOwner.Remove(sessionName);
                if (_projects.TryGetValue(pid, out var info)) info.SessionNames.Remove(sessionName);
            }
        }
    }

    // ===== 归属查询 =====

    public string? OwnerOfTab(int tabId) { lock (_gate) return _tabOwner.GetValueOrDefault(tabId); }
    public string? OwnerOfTask(string taskId) { lock (_gate) return _taskOwner.GetValueOrDefault(taskId); }
    public string? OwnerOfSession(string name) { lock (_gate) return _sessionOwner.GetValueOrDefault(name); }

    /// <summary>
    /// 归属校验：目标资源（tabId/taskId/sessionName）若有 projectId 戳，
    /// 调用方 agentId 必须是该项目的 owner，否则 PROJECT_NOT_OWNER。
    /// 无戳资源（legacy/未归属）放行——隔离是 opt-in 增强，不破坏既有单 Agent 流程。
    /// </summary>
    public void EnsureOwnership(string? agentId, string resourceType, string resourceId, string owningProjectId)
    {
        if (agentId == null) return; // 未声明身份，不做校验（向后兼容）
        lock (_gate)
        {
            if (!_projects.TryGetValue(owningProjectId, out var info)) return; // 项目已关，放行
            if (info.OwnerAgentId != agentId)
                throw new RpcException("PROJECT_NOT_OWNER",
                    $"{resourceType} {resourceId} 属于项目 {owningProjectId}（agent {info.OwnerAgentId}），当前 agent {agentId} 无权操作",
                    "只能操作自己 projectId 下的资源；检查本地映射表", "project.info", jsonRpcCode: -32602);
        }
    }
}
