using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Logging;
using SecBrowser.Core.Replay;

namespace SecBrowser.Core.Graphql;

/// <summary>
/// GraphQL introspection + query construction. Self-contained: posts a standard
/// __schema introspection query and turns the result into a navigable tree, then
/// builds query/mutation bodies from a selection set so they can be fed straight
/// to repeater/intruder.
/// </summary>
public sealed class GraphqlService
{
    private readonly ReplayEngine _replay = new();

    /// <summary>Build the introspection request headers: JSON content type plus the
    /// caller-supplied headers (a missing value becomes an empty string).</summary>
    private static System.Collections.Specialized.NameValueCollection BuildIntrospectHeaders(JsonArray? headersArg)
    {
        var headers = new System.Collections.Specialized.NameValueCollection();
        headers["Content-Type"] = "application/json";
        if (headersArg != null)
        {
            foreach (var h in headersArg)
            {
                var n = h?["name"]?.GetValue<string>();
                var v = h?["value"]?.GetValue<string>();
                if (n != null)
                {
                    headers[n] = v ?? "";
                }
            }
        }

        return headers;
    }

    /// <summary>The failure payload shared by the three "this is not a usable GraphQL
    /// endpoint" outcomes: the error, the isGraphql verdict, the status and a capped
    /// response preview.</summary>
    private static object BuildIntrospectFailure(string error, bool isGraphql, int status, string body)
    {
        return new
        {
            ok = false,
            error,
            isGraphql,
            status,
            responsePreview = body.Length > 2000 ? body.Substring(0, 2000) : body,
        };
    }

    /// <summary>Collect the user-defined types (the __ introspection types are skipped),
    /// each with its kind and its fields.</summary>
    private static List<object> ParseSchemaTypes(JsonNode? typesNode)
    {
        var types = new List<object>();
        if (typesNode is JsonArray typesArr)
        {
            foreach (var t in typesArr)
            {
                var tname = t?["name"]?.GetValue<string>() ?? "";
                if (string.IsNullOrEmpty(tname) || tname.StartsWith("__"))
                {
                    continue;
                }

                types.Add(new
                {
                    name = tname,
                    kind = t?["kind"]?.GetValue<string>(),
                    fields = ParseFields(t?["fields"]),
                });
            }
        }

        return types;
    }

    public async Task<object> IntrospectAsync(string url, JsonArray? headersArg, CancellationToken ct)
    {
        var headers = BuildIntrospectHeaders(headersArg);

        const string query = "{\"query\":\"{__schema{queryType{name fields{name args{name type{name kind ofType{name kind}}}}} mutationType{name fields{name args{name type{name kind ofType{name kind}}}}} types{name kind fields{name args{name type{name kind ofType{name kind}}}}}}}\"}";
        var req = new ReplayRequest(url, "POST", headers, Encoding.UTF8.GetBytes(query));
        var r = await _replay.SendAsync(req, ct);
        if (!r.Success)
        {
            return new { ok = false, error = r.Error };
        }

        string body = r.ResponseBodyText ?? "";
        string? ctHeader = r.ResponseHeaders?["Content-Type"];
        bool looksJson = (!string.IsNullOrEmpty(ctHeader) && ctHeader.Contains("json", StringComparison.OrdinalIgnoreCase))
                         || IsLikelyJson(body);
        if (!looksJson)
        {
            return BuildIntrospectFailure("not a GraphQL endpoint (响应非 JSON/无 introspection 支持)", false, r.StatusCode, body);
        }

        JsonNode? node;
        try
        {
            node = JsonNode.Parse(body);
        }
        catch (Exception ex)
        {
            return BuildIntrospectFailure("响应不是合法 JSON: " + ex.Message, false, r.StatusCode, body);
        }

        var schema = node?["data"]?["__schema"];
        if (schema == null)
        {
            string? gqlErr = null;
            if (node?["errors"] is JsonArray errs && errs.Count > 0)
            {
                gqlErr = errs[0]?["message"]?.GetValue<string>();
            }

            return BuildIntrospectFailure(
                gqlErr ?? "introspection 被禁用或无 __schema 返回（尝试字典回退）",
                gqlErr != null, r.StatusCode, body);
        }

        var queries = ParseFields(schema["queryType"]?["fields"]);
        var mutations = ParseFields(schema["mutationType"]?["fields"]);
        var types = ParseSchemaTypes(schema["types"]);

        return new { ok = true, queries, mutations, types };
    }

    private static List<object> ParseFields(JsonNode? fieldsNode)
    {
        var list = new List<object>();
        if (fieldsNode is not JsonArray arr)
        {
            return list;
        }

        foreach (var f in arr)
        {
            var fname = f?["name"]?.GetValue<string>() ?? "";
            if (string.IsNullOrEmpty(fname))
            {
                continue;
            }

            var args = new List<object>();
            if (f?["args"] is JsonArray argsArr)
            {
                foreach (var a in argsArr)
                {
                    args.Add(new { name = a?["name"]?.GetValue<string>(), type = TypeName(a?["type"]) });
                }
            }

            list.Add(new { name = fname, args });
        }

        return list;
    }

    private static string? TypeName(JsonNode? type)
    {
        if (type == null)
        {
            return null;
        }

        var kind = type["kind"]?.GetValue<string>();
        if (kind == "NON_NULL" || kind == "LIST")
        {
            return (type["ofType"]?["name"]?.GetValue<string>() ?? TypeName(type["ofType"])) +
                   (kind == "NON_NULL" ? "!" : "[]");
        }

        return type["name"]?.GetValue<string>();
    }

    public object Build(string operation, string type, JsonArray? fields, JsonObject? argsArg)
    {
        if (string.IsNullOrEmpty(type))
        {
            throw new ArgumentException("缺少 type（字段/操作名）");
        }

        var sel = new List<string>();
        if (fields != null)
        {
            foreach (var f in fields)
            {
                var s = f?.GetValue<string>();
                if (!string.IsNullOrEmpty(s))
                {
                    sel.Add(s);
                }
            }
        }

        if (sel.Count == 0)
        {
            sel.Add("__typename");
        }

        var argStr = "";
        if (argsArg != null && argsArg.Count > 0)
        {
            var parts = new List<string>();
            foreach (var kv in argsArg)
            {
                var key = kv.Key;
                var val = kv.Value;
                if (val == null)
                {
                    continue;
                }

                parts.Add($"{key}:{Literal(val)}");
            }

            if (parts.Count > 0)
            {
                argStr = "(" + string.Join(", ", parts) + ")";
            }
        }

        string query = $"{operation} {{ {type}{argStr} {{ {string.Join(" ", sel)} }} }}";
        string body = "{\"query\":" + JsonString(query) + "}";
        return new { ok = true, body, variables = new JsonObject() };
    }

    private static string Literal(JsonNode val)
    {
        if (val is JsonValue jv)
        {
            var kind = jv.GetValueKind();
            // numeric / bool -> 原样；字符串 -> 引用；其余 -> JSON 序列化后引用
            if (kind == System.Text.Json.JsonValueKind.Number ||
                kind == System.Text.Json.JsonValueKind.True ||
                kind == System.Text.Json.JsonValueKind.False)
            {
                return val.ToString();
            }

            if (kind == System.Text.Json.JsonValueKind.String)
            {
                return JsonString(jv.GetValue<string>());
            }
        }

        return JsonString(val.ToJsonString());
    }

    private static string JsonString(string s)
    {
        return JsonSerializer.Serialize(s);
    }

    private static bool IsLikelyJson(string body)
    {
        var t = body.TrimStart();
        return t.Length > 0 && (t[0] == '{' || t[0] == '[');
    }
}
