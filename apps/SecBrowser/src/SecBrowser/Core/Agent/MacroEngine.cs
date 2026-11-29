using System.Collections.Specialized;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SecBrowser.Core.Replay;

namespace SecBrowser.Core.Agent;

/// <summary>
/// Macro engine: runs an ordered sequence of HTTP requests, extracting dynamic
/// values (CSRF/nonce/token/session) from each response and injecting them into
/// subsequent requests via `{{var}}` placeholders. Automates auth/CSRF/session
/// correlation without manual session.export/import + browser.eval wiring.
/// </summary>
public sealed class MacroEngine
{
    private readonly ReplayEngine _replay;
    private readonly object _gate = new();
    private readonly Dictionary<string, JsonNode> _saved = new(StringComparer.OrdinalIgnoreCase);

    private static Regex GetExtractorRegex(string pattern) =>
        RegexCache.Get(pattern, RegexOptions.Singleline | RegexOptions.Compiled);

    public MacroEngine(ReplayEngine replay)
    {
        _replay = replay;
    }

    public void Save(string name, JsonNode spec)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("缺少 macro 名称");
        }

        var clone = spec.DeepClone()!; // O24: DeepClone 免 ToJsonString→Parse 往返
        clone["name"] = name;
        lock (_gate)
        {
            _saved[name] = clone;
        }
    }

    public IReadOnlyList<string> ListNames()
    {
        lock (_gate)
        {
            return _saved.Keys.OrderBy(k => k).ToList();
        }
    }

    public bool Remove(string name)
    {
        lock (_gate)
        {
            return _saved.Remove(name);
        }
    }

    public async Task<object> RunSpecAsync(JsonNode spec, CancellationToken ct)
    {
        var steps = spec["steps"] as JsonArray ?? throw new ArgumentException("缺少 steps");
        var vars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (spec["vars"] is JsonObject vo)
        {
            foreach (var kv in vo)
            {
                vars[kv.Key] = kv.Value?.ToString() ?? "";
            }
        }

        int iterations = spec["iterations"]?.GetValue<int>() ?? 1;
        if (iterations < 1) iterations = 1;
        int globalDelay = spec["delayMs"]?.GetValue<int>() ?? 0;

        var stepResults = new List<object>();
        var ctx = new MacroCtx();
        for (int it = 0; it < iterations; it++)
        {
            await RunStepsAsync(steps, vars, it, stepResults, ctx, globalDelay, ct);
        }

        return new { ok = true, vars, steps = stepResults };
    }

    // 2.8 运行前静态校验：识别未知步骤动作与必填字段缺失，返回是否通过及错误列表。
    public static bool TryValidate(JsonNode spec, out List<string> errors)
    {
        errors = new List<string>();
        if (spec == null)
        {
            errors.Add("spec 为空");
            return false;
        }

        var steps = spec["steps"] as JsonArray;
        if (steps == null)
        {
            errors.Add("缺少 steps");
            return false;
        }

        ValidateSteps(steps, errors, 0);
        return errors.Count == 0;
    }

    private static void ValidateSteps(JsonArray steps, List<string> errors, int depth)
    {
        if (depth > 20)
        {
            errors.Add("宏步骤嵌套过深（上限 20）");
            return;
        }

        int i = 0;
        foreach (var st in steps)
        {
            i++;
            if (st is not JsonObject o)
            {
                errors.Add($"步骤 #{i} 不是对象");
                continue;
            }

            var block = o["steps"] as JsonArray;
            var ro = o["request"] as JsonObject;
            bool hasBlock = block != null;
            bool hasReq = ro != null;
            bool hasSign = o["sign"] is JsonObject;
            bool hasAssert = o["assert"] is JsonObject;
            bool hasWhen = o["when"] is JsonObject;

            if (hasBlock)
            {
                ValidateSteps(block!, errors, depth + 1);
                continue;
            }

            if (hasWhen && !hasReq && !hasSign && !hasAssert)
            {
                errors.Add($"步骤 #{i}: when 条件缺少执行体（request/sign/assert）");
                continue;
            }

            if (hasReq)
            {
                string? url = ro!["url"]?.GetValue<string>();
                if (string.IsNullOrWhiteSpace(url))
                {
                    errors.Add($"步骤 #{i}: request 缺少 url");
                }

                continue;
            }

            if (hasSign)
            {
                string? name = o["sign"]!["name"]?.GetValue<string>();
                if (string.IsNullOrWhiteSpace(name))
                {
                    errors.Add($"步骤 #{i}: sign 缺少 name");
                }

                continue;
            }

            if (hasAssert)
            {
                string? field = o["assert"]!["field"]?.GetValue<string>();
                if (string.IsNullOrWhiteSpace(field))
                {
                    errors.Add($"步骤 #{i}: assert 缺少 field");
                }

                continue;
            }

            errors.Add($"步骤 #{i}: 未知步骤动作（需包含 request/sign/assert 或 steps 块）");
        }
    }

    private async Task RunStepsAsync(JsonArray steps, Dictionary<string, string> vars, int it,
        List<object> results, MacroCtx ctx, int globalDelay, CancellationToken ct, int depth = 0)
    {
        foreach (var st in steps)
        {
            if (st is JsonObject o)
            {
                await RunStepAsync(o, vars, it, results, ctx, globalDelay, ct, depth);
            }
        }
    }

    /// <summary>A nested steps block: run the then-branch when the condition holds,
    /// otherwise the else-branch when present. Handled steps stop the dispatcher, so
    /// report that back.</summary>
    private async Task<bool> RunBlockStepAsync(JsonObject st, Dictionary<string, string> vars, int it,
        List<object> results, MacroCtx ctx, int globalDelay, CancellationToken ct, int depth, bool run)
    {
        if (st["steps"] is JsonArray block)
        {
            var elseBlock = st["else"] as JsonArray;
            if (run)
            {
                await RunStepsAsync(block, vars, it, results, ctx, globalDelay, ct, depth + 1);
            }
            else if (elseBlock != null)
            {
                await RunStepsAsync(elseBlock, vars, it, results, ctx, globalDelay, ct, depth + 1);
            }

            return true;
        }

        return false;
    }

    /// <summary>A sign step: compute an HMAC or JWT from the (variable-substituted)
    /// secret and message, store it in the named variable and record the result.</summary>
    private void RunSignStep(JsonObject st, Dictionary<string, string> vars, int it, List<object> results)
    {
        if (st["sign"] is JsonObject so)
        {
            string sname = so["name"]?.GetValue<string>() ?? throw new ArgumentException("sign 缺少 name");
            string alg = so["alg"]?.GetValue<string>() ?? "hmacsha256";
            string secret = so["secret"] == null ? "" : Subst(so["secret"]!.GetValue<string>() ?? "", vars);
            string message = Subst(so["message"]?.GetValue<string>() ?? "", vars);
            string enc = so["encoding"]?.GetValue<string>() ?? "hex";

            string val;
            if (so["type"]?.GetValue<string>() == "jwt")
            {
                val = BuildJwt(alg, so["header"]?.GetValue<string>(), message, secret);
            }
            else
            {
                val = ComputeSignature(alg, secret, message, enc);
            }

            vars[sname] = val;
            results.Add(new
            {
                index = results.Count,
                iteration = it,
                kind = "sign",
                name = sname,
                value = val,
            });
        }
    }

    /// <summary>An assert step: evaluate the condition, record pass/fail with the
    /// expected and actual values, and when abortOnFail is set throw so the whole macro
    /// stops at the first failed assertion.</summary>
    private void RunAssertStep(JsonObject st, Dictionary<string, string> vars, int it,
        List<object> results, MacroCtx ctx)
    {
        if (st["assert"] is JsonObject ao)
        {
            bool pass = EvalCondition(ao, vars, ctx);
            string field = ao["field"]?.GetValue<string>() ?? "status";
            string actual = GetActualField(ao, vars, ctx);
            results.Add(new
            {
                index = results.Count,
                iteration = it,
                kind = "assert",
                pass,
                field,
                expected = ao["value"]?.GetValue<string>(),
                actual,
            });

            if (!pass && (st["abortOnFail"]?.GetValue<bool>() ?? false))
            {
                throw RpcException.State($"宏断言失败：{field} {ao["op"]?.GetValue<string>()} {ao["value"]?.GetValue<string>()}（实际 {actual}）",
                "断言不通过且 abortOnFail:true，改断言条件或把 abortOnFail 设为 false");
            }
        }
    }

    /// <summary>Send the step's request (or its elseRequest twin when the condition is
    /// false), record the status/length/timing in the results and apply the extractors
    /// back into the variables. Returns false when there is no request to send at all.</summary>
    private async Task<bool> RunRequestStepAsync(JsonObject st, Dictionary<string, string> vars, int it,
        List<object> results, MacroCtx ctx, int globalDelay, CancellationToken ct, bool run)
    {
        var reqNode = st["request"]?.AsObject();
        if (reqNode == null)
        {
            return false;
        }

        JsonObject activeReq = reqNode;
        JsonNode? extractors = st["extractors"];
        if (!run)
        {
            var elseReq = st["elseRequest"]?.AsObject();
            if (elseReq == null)
            {
                return false;
            }

            activeReq = elseReq;
            extractors = st["elseExtractors"];
        }

        string url = Subst(activeReq["url"]?.GetValue<string>() ?? "", vars);
        string method = Subst(activeReq["method"]?.GetValue<string>() ?? "GET", vars);
        var headers = new NameValueCollection();
        if (activeReq["headers"] is JsonArray ha)
        {
            foreach (var h in ha)
            {
                var n = h?["name"]?.GetValue<string>();
                var v = h?["value"]?.GetValue<string>();
                if (n != null)
                {
                    headers[n] = Subst(v ?? "", vars);
                }
            }
        }

        string? bodyRaw = activeReq["body"]?.GetValue<string>();
        string? body = bodyRaw == null ? null : Subst(bodyRaw, vars);

        var request = new ReplayRequest(url, method, headers,
            body == null ? null : Encoding.UTF8.GetBytes(body));

        int stepDelay = st["delayMs"]?.GetValue<int>() ?? 0;
        int delay = Math.Max(stepDelay, globalDelay);
        if (delay > 0)
        {
            await Task.Delay(delay, ct);
        }

        var r = await _replay.SendAsync(request, ct);
        ctx.LastStatus = r.StatusCode;
        ctx.LastBody = r.ResponseBodyText ?? "";
        string sentBody = body ?? "";

        var extracted = new Dictionary<string, string>();
        if (extractors is JsonArray exs)
        {
            foreach (var ex in exs)
            {
                string? val = ApplyExtractor(ex!, r, sentBody, headers);
                if (val != null)
                {
                    string varName = ex!["name"]?.GetValue<string>() ?? "";
                    if (!string.IsNullOrEmpty(varName))
                    {
                        vars[varName] = val;
                        extracted[varName] = val;
                    }
                }
            }
        }

        int idx = results.Count;
        results.Add(new
        {
            index = idx,
            iteration = it,
            branch = run ? "then" : "else",
            status = r.StatusCode,
            length = r.ResponseBody?.Length ?? 0,
            timeMs = r.TotalTimeMs,
            error = r.Error,
            extracted,
        });

        return true;
    }

    private async Task RunStepAsync(JsonObject st, Dictionary<string, string> vars, int it,
        List<object> results, MacroCtx ctx, int globalDelay, CancellationToken ct, int depth)
    {
        if (depth > 20)
        {
            throw RpcException.State("宏步骤嵌套过深（上限 20）", "宏 spec 嵌套超过 20 层，减少嵌套深度");
        }

        bool run = true;
        if (st["when"] is JsonObject cond)
        {
            run = EvalCondition(cond, vars, ctx);
        }

        if (await RunBlockStepAsync(st, vars, it, results, ctx, globalDelay, ct, depth, run).ConfigureAwait(false))
        {
            return;
        }

        RunSignStep(st, vars, it, results);
        if (st["sign"] is JsonObject)
        {
            return;
        }

        RunAssertStep(st, vars, it, results, ctx);
        if (st["assert"] is JsonObject)
        {
            return;
        }

        await RunRequestStepAsync(st, vars, it, results, ctx, globalDelay, ct, run).ConfigureAwait(false);
    }

    private static bool EvalCondition(JsonObject cond, Dictionary<string, string> vars, MacroCtx ctx)
    {
        string field = cond["field"]?.GetValue<string>() ?? "status";
        string op = cond["op"]?.GetValue<string>() ?? "exists";
        string? value = cond["value"]?.GetValue<string>();
        string actual = GetActualField(cond, vars, ctx);

        switch (op.ToLowerInvariant())
        {
            case "eq": return actual == value;
            case "ne": return actual != value;
            case "contains": return actual.Contains(value ?? "", StringComparison.OrdinalIgnoreCase);
            case "exists": return !string.IsNullOrEmpty(actual);
            case "empty": return string.IsNullOrEmpty(actual);
            case "gt": return int.TryParse(actual, out var a) && int.TryParse(value, out var b) && a > b;
            case "lt": return int.TryParse(actual, out var a2) && int.TryParse(value, out var b2) && a2 < b2;
            default: return false;
        }
    }

    private static string GetActualField(JsonObject cond, Dictionary<string, string> vars, MacroCtx ctx)
    {
        string field = cond["field"]?.GetValue<string>() ?? "status";
        if (field.Equals("status", StringComparison.OrdinalIgnoreCase))
        {
            return ctx.LastStatus.ToString();
        }

        if (field.Equals("body", StringComparison.OrdinalIgnoreCase))
        {
            return ctx.LastBody;
        }

        vars.TryGetValue(field, out var actual);
        return actual ?? "";
    }

    private static string ComputeSignature(string alg, string secret, string message, string encoding)
    {
        var data = Encoding.UTF8.GetBytes(message);
        byte[] bytes;
        string a = alg.ToLowerInvariant();
        if (a.StartsWith("hmac"))
        {
            var key = Encoding.UTF8.GetBytes(secret);
            using HMAC h = a switch
            {
                "hmacsha1" => new HMACSHA1(key),
                "hmacsha512" => new HMACSHA512(key),
                _ => new HMACSHA256(key),
            };
            bytes = h.ComputeHash(data);
        }
        else
        {
            using HashAlgorithm h = a switch
            {
                "sha1" => SHA1.Create(),
                "md5" => MD5.Create(),
                _ => SHA256.Create(),
            };
            bytes = h.ComputeHash(data);
        }

        return encoding.Equals("base64", StringComparison.OrdinalIgnoreCase)
            ? Convert.ToBase64String(bytes)
            : Codec.HexEncode(bytes);
    }

    private static string BuildJwt(string alg, string? headerJson, string payloadJson, string secret)
    {
        var headerObj = JsonNode.Parse(headerJson ?? "{\"alg\":\"HS256\",\"typ\":\"JWT\"}")?.AsObject() ?? new JsonObject();
        headerObj["alg"] = alg;
        headerObj["typ"] = "JWT";

        string seg1 = Codec.Base64UrlEncode(Encoding.UTF8.GetBytes(headerObj.ToJsonString()));
        string seg2 = Codec.Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson ?? "{}"));
        string signingInput = seg1 + "." + seg2;

        string sig;
        if (!string.IsNullOrEmpty(secret))
        {
            using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
            sig = Codec.Base64UrlEncode(hmac.ComputeHash(Encoding.UTF8.GetBytes(signingInput)));
        }
        else
        {
            sig = "";
        }

        return signingInput + "." + sig;
    }

    private sealed class MacroCtx
    {
        public int LastStatus;
        public string LastBody = "";
    }

    public Task<object> RunSavedAsync(string name, JsonNode? overrides, CancellationToken ct)
    {
        JsonNode spec;
        lock (_gate)
        {
            if (!_saved.TryGetValue(name, out var s) || s == null)
            {
                throw RpcException.NotFound($"未找到 macro: {name}", "name");
            }

            spec = s.DeepClone()!; // O24: 深拷贝后随 overrides 可变，_saved 保持原样
        }

        if (overrides != null)
        {
            if (overrides["vars"] is JsonObject vo)
            {
                var target = spec["vars"] as JsonObject ?? new JsonObject();
                foreach (var kv in vo)
                {
                    target[kv.Key] = kv.Value?.DeepClone();
                }

                spec["vars"] = target;
            }

            if (overrides["iterations"]?.GetValue<int>() is int it)
            {
                spec["iterations"] = it;
            }

            if (overrides["delayMs"]?.GetValue<int>() is int d)
            {
                spec["delayMs"] = d;
            }
        }

        return RunSpecAsync(spec, ct);
    }

    private static string? ApplyExtractor(JsonNode ex, ReplayResult r, string sentBody, NameValueCollection reqHeaders)
    {
        string varName = ex["name"]?.GetValue<string>() ?? "";
        if (string.IsNullOrEmpty(varName))
        {
            return null;
        }

        string target = GetExtractorTarget(ex, r, sentBody, reqHeaders);
        string type = ex["type"]?.GetValue<string>() ?? "regex";

        if (type == "json")
        {
            string path = ex["path"]?.GetValue<string>() ?? "";
            return string.IsNullOrEmpty(path) ? null : JsonPathGet(target, path);
        }

        if (type == "header")
        {
            return target;
        }

        string? pattern = ex["pattern"]?.GetValue<string>();
        if (string.IsNullOrEmpty(pattern))
        {
            return null;
        }

        var m = GetExtractorRegex(pattern).Match(target);
        if (!m.Success)
        {
            return "";
        }

        return m.Groups.Count > 1 ? m.Groups[1].Value : m.Value;
    }

    private static string GetExtractorTarget(JsonNode ex, ReplayResult r, string sentBody, NameValueCollection reqHeaders)
    {
        string src = ex["source"]?.GetValue<string>() ?? "response";
        if (src.Equals("response", StringComparison.OrdinalIgnoreCase))
        {
            return r.ResponseBodyText ?? "";
        }

        if (src.Equals("request", StringComparison.OrdinalIgnoreCase))
        {
            return sentBody;
        }

        if (src.Equals("cookie", StringComparison.OrdinalIgnoreCase) ||
            src.Equals("responseHeader:Set-Cookie", StringComparison.OrdinalIgnoreCase))
        {
            return r.ResponseHeaders["Set-Cookie"] ?? "";
        }

        if (src.StartsWith("responseHeader:", StringComparison.OrdinalIgnoreCase))
        {
            return r.ResponseHeaders[src.Substring(15).Trim()] ?? "";
        }

        if (src.StartsWith("requestHeader:", StringComparison.OrdinalIgnoreCase))
        {
            return reqHeaders[src.Substring(14).Trim()] ?? "";
        }

        return r.ResponseBodyText ?? "";
    }

    private static string Subst(string s, Dictionary<string, string> vars)
    {
        if (string.IsNullOrEmpty(s) || s.IndexOf("{{", StringComparison.Ordinal) < 0)
        {
            return s;
        }

        foreach (var kv in vars)
        {
            s = s.Replace("{{" + kv.Key + "}}", kv.Value);
        }

        return s;
    }

    private static string? JsonPathGet(string json, string path)
    {
        var node = JsonNode.Parse(json);
        if (node == null)
        {
            return null;
        }

        foreach (var raw in path.Split('.'))
        {
            var tok = raw;
            int index = -1;
            int b = tok.IndexOf('[');
            if (b >= 0)
            {
                int e = tok.IndexOf(']', b);
                if (e > b)
                {
                    int.TryParse(tok.Substring(b + 1, e - b - 1), out index);
                    tok = tok.Substring(0, b);
                }
            }

            if (!string.IsNullOrEmpty(tok))
            {
                if (node is JsonObject o && o.TryGetPropertyValue(tok, out var n))
                {
                    node = n;
                }
                else
                {
                    return null;
                }
            }

            if (index >= 0)
            {
                if (node is JsonArray arr && index < arr.Count)
                {
                    node = arr[index];
                }
                else
                {
                    return null;
                }
            }
        }

        return node?.ToString();
    }
}
