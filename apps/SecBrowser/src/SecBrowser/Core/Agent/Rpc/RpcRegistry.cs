using System.Diagnostics.CodeAnalysis;
using System.Text.Json.Nodes;

namespace SecBrowser.Core.Agent.Rpc;

/// <summary>统一 RPC 处理器签名：参数为 JSON-RPC params，返回可直接序列化的结果。</summary>
public delegate Task<object> RpcHandler(JsonObject? args, CancellationToken ct);

/// <summary>
/// 方法名 → 处理器的注册表。替代原先 170 分支的 switch，使分发表可枚举、
/// 可校验（与 MethodCatalog 对账），也让新增方法不必修改分发核心。
/// </summary>
public sealed class RpcRegistry
{
    private readonly Dictionary<string, RpcHandler> _handlers = new(StringComparer.Ordinal);

    public int Count => _handlers.Count;

    /// <summary>传输层自有端点/兼容别名：有意不写入 MethodCatalog。</summary>
    public static IReadOnlySet<string> DispatchOnlyMethods { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        "rpc.methods",
        "rpc.methodSchema",
        "packet.list",
    };

    public IReadOnlyCollection<string> MethodNames => _handlers.Keys;

    public RpcRegistry Add(string method, RpcHandler handler)
    {
        if (string.IsNullOrWhiteSpace(method))
        {
            throw new ArgumentException("method 不能为空", nameof(method));
        }

        if (!_handlers.TryAdd(method, handler))
        {
            throw new InvalidOperationException($"RPC 方法重复注册: {method}");
        }

        return this;
    }

    public bool TryGet(string method, [NotNullWhen(true)] out RpcHandler? handler)
        => _handlers.TryGetValue(method, out handler);

    /// <summary>与 MethodCatalog 对账；缺登记/多登记都视为开发期错误。</summary>
    public void ValidateAgainstCatalog(IEnumerable<string> catalogMethods, IReadOnlySet<string>? allowedExtras = null)
    {
        var catalog = catalogMethods.ToHashSet(StringComparer.Ordinal);
        var missing = catalog.Where(m => !_handlers.ContainsKey(m)).OrderBy(m => m, StringComparer.Ordinal).ToArray();
        var extra = _handlers.Keys
            .Where(m => !catalog.Contains(m) && (allowedExtras == null || !allowedExtras.Contains(m)))
            .OrderBy(m => m, StringComparer.Ordinal)
            .ToArray();

        if (missing.Length == 0 && extra.Length == 0)
        {
            return;
        }

        throw new InvalidOperationException(
            "RPC 注册表与 MethodCatalog 不一致。" +
            $" 缺少处理器: [{string.Join(", ", missing)}]；" +
            $" 目录中不存在: [{string.Join(", ", extra)}]");
    }
}
