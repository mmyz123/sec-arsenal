using System.Text.Json.Nodes;

namespace SecBrowser.Core.Agent;

/// <summary>
/// 结构化 RPC 异常：携带语义错误码、修正提示与文档指向。
/// 由 AgentServer 统一转换为 JSON-RPC error 对象（code/message/data）。
/// </summary>
public class RpcException : Exception
{
    public RpcException(
        string code,
        string message,
        string? hint = null,
        string? doc = null,
        object? diagnostics = null,
        object? data = null,
        int? jsonRpcCode = null)
        : base(message)
    {
        Code = code;
        Hint = hint;
        Doc = doc;
        Diagnostics = diagnostics;
        Payload = data;
        JsonRpcCode = jsonRpcCode;
    }

    public string Code { get; }

    public string? Hint { get; }

    public string? Doc { get; }

    public object? Diagnostics { get; }

    public object? Payload { get; }

    public int? JsonRpcCode { get; }

    // 四个语义工厂一律携带 -32602（Invalid params）。
    // 不传的话 JsonRpcCode 为 null，AgentServer 会兜底成 -32603（INTERNAL）——
    // 参数/实体/支持性错误被报成内部错误，调用方按 JSON-RPC 标准分流时会当成 Agent 崩了。
    public static RpcException Missing(string param, string? hint = null)
        => new("PARAM_MISSING", $"缺少 {param}", hint ?? $"请在 params 中提供 {param}", $"params.{param}",
            jsonRpcCode: -32602);

    public static RpcException Invalid(string message, string? param = null, string? hint = null)
        => new("INVALID_ARGS", message, hint, param is null ? null : $"params.{param}",
            jsonRpcCode: -32602);

    public static RpcException Conflict(string message, string? hint = null)
        => new("PARAM_CONFLICT", message, hint, jsonRpcCode: -32602);

    /// <summary>实体/资源不存在（如「未找到数据包 26」）。语义上不同于缺参数，
    /// 调用方应换 id / 重新抓包，而不是补参数重试。</summary>
    public static RpcException NotFound(string message, string? param = null, string? hint = null)
        => new("NOT_FOUND", message, hint, param is null ? null : $"params.{param}",
            jsonRpcCode: -32602);

    /// <summary>操作/状态不被支持（不支持 / 不允许 / 非法状态）。</summary>
    public static RpcException Unsupported(string message, string? param = null, string? hint = null)
        => new("UNSUPPORTED", message, hint, param is null ? null : $"params.{param}",
            jsonRpcCode: -32602);

    /// <summary>当前状态不允许该操作（无活动标签页 / agent 已终止 / 标签管理不可…）。
    /// 调用方可纠正：先改变状态（开标签页、重启 agent）再重试。
    ///
    /// 与参数四类的区别：参数错要「改参数」，状态错要「改状态」——同传 -32602
    /// （调用方可纠正），但 bizCode 不同，调用方能据此决定是先补参还是先开标签页。
    /// 原 PRECONDITION 站点（recon.fingerprint 的前置数据检查）已并入本类：
    /// 「必须先 navigate 采集到数据」与「没有活动的标签页」是同一类前置。</summary>
    public static RpcException State(string message, string? hint = null, string? doc = null)
        => new("STATE", message, hint, doc, jsonRpcCode: -32602);
}
