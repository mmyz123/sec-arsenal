using System.Text.Json;
using System.Text.Json.Nodes;

namespace SecBrowser.Core.Agent;

/// <summary>
/// 类型化参数读取器：统一收口 RPC 入参的类型化读取与错误归类，
/// 取代散落在各方法里的 <c>args?["x"]?.GetValue&lt;T&gt;() ?? throw new ArgumentException(...)</c>。
/// 只做读取与错误归类，不做业务校验（业务校验仍留在各方法内）。
///
/// 类型错误一律抛 <see cref="RpcException.Invalid"/>（code=INVALID_ARGS），
/// 绝不落到兜底分支的 -32603 INTERNAL；message 含字段名、doc 指向 params.x，
/// 调用方据此区分「我没给你 x」与「x 类型不对」。
/// 数值/布尔在形态上宽松（数字字符串、整值小数、1/0 真假），但不合法的值仍报错——
/// 宽松不等于静默兜底成默认值（那是本仓要消灭的静默降级）。
/// </summary>
public readonly struct RpcArgs
{
    private readonly JsonNode? _node;

    public RpcArgs(JsonNode? node) => _node = node;

    public JsonObject? Object => _node as JsonObject;

    public JsonNode? Raw(string name) => _node?[name];

    public bool Has(string name) => _node?[name] is not null;

    /// <summary>原始 JSON 文本（对象/数组参数透传场景）。</summary>
    public string? Json(string name) => _node?[name]?.ToJsonString(new JsonSerializerOptions());

    // 字符串读取同样走 _read：否则把 {"url": 123} 传进来会抛 InvalidOperationException，
    // 经 AgentServer 兜底成 -32603 INTERNAL + .NET 原文（无字段名、无修法）。
    public string? Str(string name) =>
        _node?[name] is null ? null : _read<string?>(name, _node[name], null, TryStr, v => (string?)v, "字符串");

    public string RequireString(string name, string? hint = null)
    {
        string? value = Str(name);
        if (string.IsNullOrEmpty(value))
        {
            throw RpcException.Missing(name, hint);
        }

        return value;
    }

    public int RequireInt(string name, string? hint = null)
    {
        int? v = NullableInt(name);
        if (v is null)
        {
            throw RpcException.Missing(name, hint);
        }

        return v.Value;
    }

    public long RequireLong(string name, string? hint = null)
    {
        long? v = NullableLong(name);
        if (v is null)
        {
            throw RpcException.Missing(name, hint);
        }

        return v.Value;
    }

    public bool RequireBool(string name, string? hint = null)
    {
        bool? v = NullableBool(name);
        if (v is null)
        {
            throw RpcException.Missing(name, hint);
        }

        return v.Value;
    }

    public double RequireDouble(string name, string? hint = null)
    {
        double? v = NullableDouble(name);
        if (v is null)
        {
            throw RpcException.Missing(name, hint);
        }

        return v.Value;
    }

    public int Int(string name, int defaultValue = 0) =>
        _read(name, _node?[name], defaultValue, TryInt, v => (int)v!, "整数");

    public int? NullableInt(string name) =>
        _node?[name] is null ? null : _read(name, _node[name], null, TryInt, v => (int?)v!, "整数");

    public long Long(string name, long defaultValue = 0) =>
        _read(name, _node?[name], defaultValue, TryLong, v => (long)v!, "整数");

    public long? NullableLong(string name) =>
        _node?[name] is null ? null : _read(name, _node[name], null, TryLong, v => (long?)v!, "整数");

    public double Double(string name, double defaultValue = 0) =>
        _read(name, _node?[name], defaultValue, TryDouble, v => (double)v!, "数值");

    public double? NullableDouble(string name) =>
        _node?[name] is null ? null : _read(name, _node[name], null, TryDouble, v => (double?)v!, "数值");

    public bool Bool(string name, bool defaultValue = false) =>
        _read(name, _node?[name], defaultValue, TryBool, v => (bool)v!, "布尔");

    public bool? NullableBool(string name) =>
        _node?[name] is null ? null : _read(name, _node[name], null, TryBool, v => (bool?)v!, "布尔");

    public JsonObject? Obj(string name) => _node?[name] as JsonObject;

    public JsonArray? Arr(string name) => _node?[name] as JsonArray;

    public IReadOnlyList<string> Strings(string name)
    {
        JsonArray? array = Arr(name);
        if (array is null)
        {
            return Array.Empty<string>();
        }

        var list = new List<string>(array.Count);
        for (int i = 0; i < array.Count; i++)
        {
            JsonNode? item = array[i];
            if (item is null)
            {
                continue;
            }

            var (ok, value) = TryStr(item);
            if (!ok)
            {
                // 逐元素也要报字段定位：name[i]，否则「第几个元素错了」无从得知。
                throw RpcException.Invalid(
                    $"参数 {name}[{i}] 期望 字符串，实际 {item.ToJsonString()}", name,
                    hint: $"params.{name} 必须是字符串数组，下标 {i} 处不是");
            }

            string? s = (string?)value;
            if (!string.IsNullOrEmpty(s))
            {
                list.Add(s!);
            }
        }

        return list;
    }

    // 统一出口：缺失→defaultValue；类型不可转换→RpcException.Invalid（INVALID_ARGS）。
    private static T _read<T>(string name, JsonNode? node, T defaultValue, Func<JsonNode, (bool, object?)> tryParse, Func<object?, T> cast, string expected)
    {
        if (node is null)
        {
            return defaultValue;
        }

        var (ok, value) = tryParse(node);
        if (!ok)
        {
            string summary = node switch
            {
                JsonValue jv => jv.ToJsonString(),
                _ => node.GetType().Name,
            };
            throw RpcException.Invalid(
                $"参数 {name} 期望 {expected}，实际 {summary}", name,
                hint: $"params.{name} 需要 {expected} 形态（数字/数字字符串/整值小数；布尔还接受 \"true\"/\"1\" 等）");
        }

        return cast(value);
    }

    // 宽松解析：形态放宽，合法性不放宽。返回 (成功, 值)。
    private static (bool, object?) TryInt(JsonNode node)
    {
        if (node is JsonValue jv)
        {
            if (jv.TryGetValue<int>(out int i)) return (true, i);
            if (jv.TryGetValue<long>(out long l) && l is >= int.MinValue and <= int.MaxValue) return (true, (int)l);
            if (jv.TryGetValue<double>(out double d) && d == Math.Truncate(d)) return (true, (int)d);
            if (jv.TryGetValue<string>(out string? s) && int.TryParse(s, out int si)) return (true, si);
        }

        return (false, null);
    }

    private static (bool, object?) TryLong(JsonNode node)
    {
        if (node is JsonValue jv)
        {
            if (jv.TryGetValue<long>(out long l)) return (true, l);
            if (jv.TryGetValue<int>(out int i)) return (true, (long)i);
            if (jv.TryGetValue<double>(out double d) && d == Math.Truncate(d)) return (true, (long)d);
            if (jv.TryGetValue<string>(out string? s) && long.TryParse(s, out long sl)) return (true, sl);
        }

        return (false, null);
    }

    private static (bool, object?) TryDouble(JsonNode node)
    {
        if (node is JsonValue jv)
        {
            if (jv.TryGetValue<double>(out double d)) return (true, d);
            if (jv.TryGetValue<string>(out string? s) && double.TryParse(s, out double sd)) return (true, sd);
        }

        return (false, null);
    }

    private static (bool, object?) TryStr(JsonNode node)
    {
        if (node is JsonValue jv && jv.TryGetValue<string>(out string? s)) return (true, s);
        return (false, null);
    }

    private static (bool, object?) TryBool(JsonNode node)
    {
        if (node is JsonValue jv)
        {
            if (jv.TryGetValue<bool>(out bool b)) return (true, b);
            if (jv.TryGetValue<int>(out int i) && (i == 0 || i == 1)) return (true, i == 1);
            if (jv.TryGetValue<string>(out string? s) &&
                bool.TryParse(s, out bool sb)) return (true, sb);
            if (s is not null && (s == "1" || s == "0")) return (true, s == "1");
        }

        return (false, null);
    }
}
