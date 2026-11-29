using SecBrowser.Core.Agent.Rpc;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Logging;
using System.Collections;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using static SecBrowser.Core.Constants;

namespace SecBrowser.Core.Agent;

/// <summary>
/// Part of <c>AgentServer</c>: S8 sequence.run + JSONPath walk + ${var} interpolation.
/// Split out of AgentServer.cs (same partial class -- call sites unchanged).
/// </summary>
public sealed partial class AgentServer : IDisposable
{
    /// <summary>S8：浏览器上下文多步序列编排。步骤白名单 browser.eval/browser.navigate/wait，
    /// 步骤参数支持 ${var} 插值，capture 用 JSONPath 从步骤结果取值存入 captured。复用 Execute 分发，
    /// 步内禁止嵌套 sequence.run（防递归）。</summary>

    /// <summary>S8：校验单步的 type 并构造去掉 type/capture 的参数副本（${var} 插值前）。</summary>
    private static JsonObject? BuildStepArgs(JsonObject step, string type)
    {
        if (type.Length == 0)
        {
            throw RpcException.State("缺少 type", "sequence 步骤必须给 type，可选 browser.eval / browser.navigate / wait");
        }

        if (type == "sequence.run")
        {
            throw RpcException.State("steps 内不允许嵌套 sequence.run", "sequence.run 的步骤不支持嵌套 sequence.run");
        }

        if (Array.IndexOf(SequenceStepTypes, type) < 0)
        {
            throw RpcException.State($"type 不支持：{type}（可选：browser.eval / browser.navigate / wait）",
                "sequence 步骤 type 只支持 browser.eval / browser.navigate / wait，改 steps[i].type");
        }

        var stepObj = new JsonObject();
        foreach (var kv in step)
        {
            if (kv.Key is "type" or "capture")
            {
                continue;
            }

            stepObj[kv.Key] = kv.Value?.DeepClone();
        }

        return stepObj;
    }

    /// <summary>S8：执行单步——wait 走本地延时，其余走 RPC 派发。</summary>
    private async Task<(object? Result, string? Error)> ExecuteStepAsync(string type, JsonObject stepObj, CancellationToken ct)
    {
        if (type == "wait")
        {
            int ms = new RpcArgs(stepObj).NullableInt("ms") ?? 500;

            ms = Math.Clamp(ms, 0, 30000);
            await Task.Delay(ms, ct).ConfigureAwait(false); // O23: 不再阻塞派发线程
            return (new { ok = true, ms }, null);
        }

        var result = await ExecuteAsync(type, stepObj).ConfigureAwait(false);
        return (result, DetectStepError(result));
    }

    /// <summary>S8：capture 已声明时把它写入 captured 字典；路径未命中视为步骤失败。</summary>
    private static string? ApplyCapture(
        JsonObject step, object? result, IDictionary<string, string> captured, out string? captureName)
    {
        captureName = null;
        if (step["capture"] is not JsonValue capVal || !capVal.TryGetValue<string>(out var cap) || string.IsNullOrWhiteSpace(cap))
        {
            return null;
        }

        captureName = CaptureVarName(cap);
        var v = ExtractCapture(result, cap);
        if (v == null)
        {
            return $"capture 路径未命中：{cap}{DescribeCaptureMiss(result)}";
        }

        captured[captureName] = v;
        return null;
    }

    /// <summary>S8：把单步结果落成一条 entry 追加进 stepResults 数组。
    /// U3：stepCode 非空时 entry 带 code 键（bizCode，如 STATE/TAB_NOT_FOUND），
    /// 与外层错误信封的 code 同源；stepError 非空但 stepCode 为 null（非 RpcException
    /// 失败）时省略 code 键，调用方按 error 文本处理。</summary>
    private static void AppendStepEntry(
        JsonArray stepResults, int index, string type, bool stepOk, string? stepError,
        string? stepCode, object? result, string? captureName)
    {
        var entry = new JsonObject
        {
            ["index"] = index,
            ["type"] = type,
            ["ok"] = stepOk,
        };
        if (stepError != null)
        {
            entry["error"] = stepError;
        }

        if (stepCode != null)
        {
            entry["code"] = stepCode;
        }

        if (result != null)
        {
            entry["result"] = JsonSerializer.SerializeToNode(result);
        }

        if (captureName != null && stepOk)
        {
            entry["capture"] = captureName;
        }

        stepResults.Add(entry);
    }

    private async Task<object> RunSequenceAsync(JsonObject? args, CancellationToken ct)
    {
        if (args?["steps"] is not JsonArray steps || steps.Count == 0)
        {
            throw new ArgumentException("steps 必须为非空数组");
        }

        if (steps.Count > 50)
        {
            throw new ArgumentException("steps 最多 50 步");
        }

        bool stopOnError = new RpcArgs(args).NullableBool("stopOnError") ?? true;
        var captured = new Dictionary<string, string>(StringComparer.Ordinal);
        var stepResults = new JsonArray();
        bool allOk = true;
        int? failedIndex = null;
        string? failedError = null;
        string? failedCode = null;

        for (int i = 0; i < steps.Count; i++)
        {
            string type = "?";
            if (steps[i] is JsonObject stepNode)
            {
                type = new RpcArgs(stepNode).Str("type") ?? "";
            }

            var (result, stepError, stepCode, captureName, stop) =
                await RunSequenceStepAsync(steps[i] as JsonObject, type, i, captured, stopOnError, ct).ConfigureAwait(false);

            (allOk, failedIndex, failedError, failedCode) =
                UpdateSequenceFailure(allOk, i, stepError, stepCode, failedIndex, failedError, failedCode);

            AppendStepEntry(stepResults, i, type, stepError == null, stepError, stepCode, result, captureName);

            if (stop)
            {
                break;
            }
        }

        bool aborted = stopOnError && failedIndex.HasValue;
        return new
        {
            ok = allOk,
            steps = steps.Count,
            executed = stepResults.Count,
            stoppedAt = aborted ? failedIndex : (int?)null,
            failedStep = failedIndex,
            failedError,
            failedCode, // U3: 第一个失败步骤的 bizCode（如 STATE/TAB_NOT_FOUND）；非 RpcException 失败为 null
            stepResults,
            captured,
            finalDiff = (object?)null, // 预留：diff 语义未定义，恒 null（见 api.md）
        };
    }

    private static readonly string[] SequenceStepTypes = { "browser.eval", "browser.navigate", "wait" };

    /// <summary>从步骤结果识别业务失败：ok=false 或 error 非空即失败（反射读匿名类型属性）。</summary>
    private static string? DetectStepError(object? result)
    {
        if (result == null)
        {
            return "步骤返回 null";
        }

        var t = result.GetType();
        if (t.GetProperty("ok")?.GetValue(result) is bool ok && !ok)
        {
            string? err = t.GetProperty("error")?.GetValue(result) as string;
            return string.IsNullOrEmpty(err) ? "步骤返回 ok=false" : err;
        }

        if (t.GetProperty("error")?.GetValue(result) is string es && es.Length > 0)
        {
            return es;
        }

        return null;
    }

    /// <summary>capture 变量名 = JSONPath 最后一段（去下标）。</summary>
    private static string CaptureVarName(string path)
    {
        string p = path.Trim();
        if (p.StartsWith("$."))
        {
            p = p[2..];
        }
        else if (p.StartsWith("$"))
        {
            p = p[1..];
        }

        string last = p.Split('.', StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? "";
        int b = last.IndexOf('[');
        if (b >= 0)
        {
            last = last[..b];
        }

        if (last.Length == 0)
        {
            throw new ArgumentException($"capture 缺少变量名：{path}（如 $.token）");
        }

        return last;
    }

    /// <summary>JSONPath 取值：先按原路径走，未命中再尝试 result./value. 前缀（兼容 browser.eval 的结果包装）。</summary>
    private static string? ExtractCapture(object? result, string path)
    {
        object? v = WalkPath(result, path);
        if (v == null)
        {
            v = WalkPath(result, "result." + path.TrimStart('$').TrimStart('.'));
        }

        if (v == null)
        {
            v = WalkPath(result, "value." + path.TrimStart('$').TrimStart('.'));
        }

        if (v == null)
        {
            return null;
        }

        return v switch
        {
            string s => s,
            bool b => b ? "true" : "false",
            JsonValue jv when jv.TryGetValue<string>(out string? js) => js,
            JsonNode jn => jn.ToJsonString(),
            IFormattable f => f.ToString(null, System.Globalization.CultureInfo.InvariantCulture),
            _ => v.ToString(),
        };
    }

    /// <summary>capture 未命中时列出结果对象（含 eval 的 JSON 字符串包装）顶层键，便于调用方对齐路径。</summary>
    private static string DescribeCaptureMiss(object? result)
    {
        try
        {
            var keys = new List<string>();
            // O37: 已是 JsonNode 直接遍历，避免为取顶层 key 再全量重建节点树。
            JsonNode? topNode = result as JsonNode ?? (result == null ? null : JsonSerializer.SerializeToNode(result));
            if (topNode != null)
            {
                CollectTopKeys(topNode, keys, 0);
            }

            if (keys.Count == 0)
            {
                return "";
            }

            var uniq = new List<string>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var k in keys)
            {
                if (seen.Add(k))
                {
                    uniq.Add(k);
                }
            }

            return $"（可用键：{string.Join(", ", uniq.Take(12))}）";
        }
        catch
        {
            return "";
        }
    }

    private static void CollectTopKeys(JsonNode? node, List<string> keys, int depth)
    {
        if (depth > 2 || keys.Count > 24)
        {
            return;
        }

        switch (node)
        {
            case JsonObject jo:
                foreach (var kv in jo)
                {
                    keys.Add(kv.Key);
                    CollectTopKeys(kv.Value, keys, depth + 1);
                }

                break;
            case JsonValue jv when jv.TryGetValue<string>(out var s) && s.Length > 1 && (s[0] == '{' || s[0] == '['):
                try
                {
                    CollectTopKeys(JsonNode.Parse(s), keys, depth + 1);
                }
                catch (JsonException)
                {
                    // not JSON text; ignore
                }

                break;
        }
    }

    /// <summary>Strip the leading $. or $ JSONPath marker. An empty remainder means the
    /// root itself, so return it as-is.</summary>
    private static (string Path, object? Root) NormalizePath(object? root, string path)
    {
        string p = path.Trim();
        if (p.StartsWith("$."))
        {
            p = p[2..];
        }
        else if (p.StartsWith("$"))
        {
            p = p[1..];
        }

        return (p, p.Length == 0 ? root : null);
    }

    /// <summary>Split a raw segment like items[0].name into the property name and the
    /// trailing [n] indexes. Malformed brackets are ignored rather than failing.</summary>
    private static (string Name, List<int> Indexes) ParseSegment(string rawSeg)
    {
        string seg = rawSeg;
        var idxs = new List<int>();
        while (true)
        {
            int b = seg.IndexOf('[');
            if (b < 0)
            {
                break;
            }

            int e = seg.IndexOf(']', b);
            if (e < 0)
            {
                break;
            }

            if (int.TryParse(seg[(b + 1)..e], out int ix))
            {
                idxs.Add(ix);
            }

            seg = seg[..b] + seg[(e + 1)..];
        }

        return (seg, idxs);
    }

    /// <summary>Read one property: JsonNode walks JsonObject by key; anything else uses
    /// reflection (case-insensitive) with an IDictionary fallback.</summary>
    private static object? ReadProperty(object? cur, string seg)
    {
        if (cur is JsonNode jn)
        {
            return jn is JsonObject jo ? jo[seg] : null;
        }

        var prop = cur?.GetType().GetProperty(seg, BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase | BindingFlags.FlattenHierarchy);
        object? val = prop?.GetValue(cur);
        if (val == null && cur is IDictionary dict)
        {
            val = dict[seg];
        }

        return val;
    }

    /// <summary>Apply the [n] indexes in order. JsonArray and IList are supported; any other
    /// shape means the path is invalid, so signal that with a null result.</summary>
    private static (object? Value, bool Ok) ReadIndexes(object? cur, List<int> idxs)
    {
        foreach (int ix in idxs)
        {
            if (cur is JsonArray ja)
            {
                cur = ix >= 0 && ix < ja.Count ? ja[ix] : null;
            }
            else if (cur is IList li)
            {
                cur = ix >= 0 && ix < li.Count ? li[ix] : null;
            }
            else
            {
                return (null, false);
            }
        }

        return (cur, true);
    }

    /// <summary>路径走查：反射读匿名类型属性，JsonNode 段走 JsonObject/JsonArray，支持 [n] 下标。</summary>
    private static object? WalkPath(object? root, string path)
    {
        var (p, early) = NormalizePath(root, path);
        if (early != null)
        {
            return early;
        }

        object? cur = root;
        foreach (string rawSeg in p.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            if (cur == null)
            {
                return null;
            }

            // browser.eval 的 result 可能是 JSON 文本（如 "{\"token\":\"..\"}"），继续走查前先解析
            if (cur is string sc && sc.Length > 1 && (sc[0] == '{' || sc[0] == '['))
            {
                try
                {
                    cur = JsonNode.Parse(sc);
                }
                catch (JsonException)
                {
                    return null;
                }
            }

            var (seg, idxs) = ParseSegment(rawSeg);
            if (seg.Length > 0)
            {
                cur = ReadProperty(cur, seg);
            }

            var (indexed, ok) = ReadIndexes(cur, idxs);
            if (!ok)
            {
                return null;
            }

            cur = indexed;
        }

        return cur;
    }

    /// <summary>${var} 插值：对步骤参数里所有字符串值替换已捕获变量。</summary>
    private static void InterpolateStrings(JsonNode? node, Dictionary<string, string> captured)
    {
        if (captured.Count == 0 || node == null)
        {
            return;
        }

        switch (node)
        {
            case JsonObject o:
                foreach (var kv in o.ToList())
                {
                    if (kv.Value is JsonValue jv && jv.TryGetValue<string>(out string? s))
                    {
                        o[kv.Key] = JsonValue.Create(ApplyVars(s, captured));
                    }
                    else
                    {
                        InterpolateStrings(kv.Value, captured);
                    }
                }

                break;
            case JsonArray a:
                for (int i = 0; i < a.Count; i++)
                {
                    if (a[i] is JsonValue jv && jv.TryGetValue<string>(out string? s))
                    {
                        a[i] = JsonValue.Create(ApplyVars(s, captured));
                    }
                    else
                    {
                        InterpolateStrings(a[i], captured);
                    }
                }

                break;
        }
    }

    private static string ApplyVars(string s, Dictionary<string, string> captured)
    {
        foreach (var kv in captured)
        {
            if (s.Contains("${" + kv.Key + "}"))
            {
                s = s.Replace("${" + kv.Key + "}", kv.Value);
            }
        }

        return s;
    }
    private static (bool Ok, int? FailedIndex, string? FailedError, string? FailedCode) UpdateSequenceFailure(
        bool allOk, int index, string? stepError, string? stepCode, int? failedIndex, string? failedError, string? failedCode)
    {
        bool stepOk = stepError == null;
        allOk = allOk && stepOk;
        if (stepError != null)
        {
            failedIndex ??= index;
            failedError ??= stepError;
            failedCode ??= stepCode;
        }

        return (allOk, failedIndex, failedError, failedCode);
    }

    private async Task<(object? Result, string? Error, string? Code, string? CaptureName, bool Stop)>
        RunSequenceStepAsync(JsonObject? stepNode, string type, int index, Dictionary<string, string> captured, bool stopOnError, CancellationToken ct)
    {
        object? result = null;
        string? stepError = null;
        string? stepCode = null;
        string? captureName = null;
        try
        {
            if (stepNode is not JsonObject step)
            {
                    throw new ArgumentException($"steps[{index}] 必须为对象");
            }

            JsonObject? stepObj;
            try
            {
                stepObj = BuildStepArgs(step, type);
            }
            catch (RpcException typeEx)
            {
                // BuildStepArgs 的三处规格校验（缺 type / 嵌套 / type 不支持）已迁 RpcException.State，
                // 步骤 entry 与顶层 failedCode 带上 bizCode（如 STATE），调用方可程序化分流。
                stepError = typeEx.Message;
                stepCode = typeEx.Code;
                stepObj = null;
            }

            if (stepObj != null)
            {
                InterpolateStrings(stepObj, captured);

                var executed = await ExecuteStepAsync(type, stepObj, ct).ConfigureAwait(false);
                result = executed.Result;
                stepError = executed.Error;

                if (stepError == null)
                {
                    stepError = ApplyCapture(step, result, captured, out captureName);
                }
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (RpcException ex)
        {
            // 派发方法内部抛的 RpcException（如 TAB_NOT_FOUND）：message + code 一起带出。
            stepError ??= ex.Message;
            stepCode ??= ex.Code;
        }
        catch (Exception ex)
        {
            stepError ??= ex.Message; // 非 RpcException（如 ArgumentException/JSON 异常）无 bizCode，code 键省略
        }

        return (result, stepError, stepCode, captureName, stopOnError && stepError != null);
    }

}
