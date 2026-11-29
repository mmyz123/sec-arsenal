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
/// Local JSON-RPC 2.0 server over HTTP POST and WebSocket. Exposes the browser
/// automation surface to an external Agent. Binds to 127.0.0.1 only.
/// </summary>
public sealed partial class AgentServer : IDisposable
{
    private readonly AgentActions _actions;
    private readonly RpcRegistry _rpc;
    private readonly HttpListener _listener = new();
    private readonly CancellationTokenSource _cts = new();
    private Thread? _thread;
    private volatile bool _running;

    public AgentServer(AgentActions actions, int port = DefaultAgentPort)
    {
        _actions = actions;
        Port = port;
        _rpc = BuildRegistry();
        _actions.RpcInvoke = ExecuteAsync;
        try
        {
            _rpc.ValidateAgainstCatalog(MethodCatalog.AllMethodNames(), RpcRegistry.DispatchOnlyMethods);
        }
        catch (InvalidOperationException ex)
        {
            LogService.Error("RPC 注册表校验失败: " + ex.Message);
        }
    }

    public int Port { get; }
    public bool IsRunning => _running;

    /// <summary>
    /// 可选的本机 RPC 令牌。来自环境变量 <c>SECBROWSER_RPC_TOKEN</c>；
    /// 未设置时保持旧行为（仅 loopback + Host/Origin 校验）。
    /// </summary>
    internal string? RequiredToken { get; } =
        Environment.GetEnvironmentVariable("SECBROWSER_RPC_TOKEN") is { Length: > 0 } t ? t : null;

    public void Start()
    {
        if (_running)
        {
            return;
        }

        try
        {
            _listener.Prefixes.Add($"http://{LocalHost}:{Port}/");
            _listener.Start();
        }
        catch (Exception ex)
        {
            BootLog.Step("rpc_bind", $"FAILED port={Port} reason=\"{ex.Message}\"");
            throw;
        }

        _running = true;

        _thread = new Thread(ListenLoop)
        {
            Name = "AgentServer",
            IsBackground = true,
        };
        _thread.Start();

        LogService.Info($"Agent JSON-RPC 服务已启动: http://{LocalHost}:{Port}/  (ws://{LocalHost}:{Port}/ws)");
        BootLog.Step("rpc_bind", $"ok port={Port} token={(RequiredToken == null ? "off" : "on")}");

    }

    private void ListenLoop()
    {
        while (_running)
        {
            try
            {
                var ctx = _listener.GetContext();
                // O22: 专属后台线程阻塞式 GetContext（非池线程，零成本）；请求处理 async 化，
                // fire-and-forget 一个 Task（内部全量 try/catch，异常不逃逸）。
                _ = HandleContextAsync(ctx);
            }
            catch (HttpListenerException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (Exception ex)
            {
                LogService.Error("Agent server listener error", ex);
            }
        }
    }

    private async Task HandleContextAsync(HttpListenerContext ctx)
    {
        try
        {
            if (!IsTrustedRequest(ctx.Request.Url?.Host, ctx.Request.Headers["Origin"]))
            {
                ctx.Response.StatusCode = HttpForbidden;
                ctx.Response.Close();
                return;
            }

            // H：配置了令牌时，所有 HTTP 与 WS 入口都要求带 X-SecBrowser-Token。
            if (!RpcOriginGuard.IsTokenAcceptable(RequiredToken, ctx.Request.Headers["X-SecBrowser-Token"]))
            {
                ctx.Response.StatusCode = HttpForbidden;
                ctx.Response.Close();
                return;
            }

            // WebSocket upgrade?
            if (ctx.Request.IsWebSocketRequest)
            {
                HandleWebSocket(ctx);
                return;
            }

            if (ctx.Request.HttpMethod == "POST")
            {
                using var reader = new StreamReader(ctx.Request.InputStream, ctx.Request.ContentEncoding);
                // O22: body 读取与分发全 async，池线程在首个 await 处释放。
                string body = await reader.ReadToEndAsync().ConfigureAwait(false);
                string response = await DispatchJsonRpcAsync(body).ConfigureAwait(false);
                await WriteJsonAsync(ctx.Response, response).ConfigureAwait(false);
            }
            else if (ctx.Request.HttpMethod == "GET")
            {
                await WriteJsonAsync(ctx.Response, "{\"ok\":true,\"service\":\"SecBrowser Agent\",\"transport\":[\"http\",\"websocket\"]}").ConfigureAwait(false);
            }
            else
            {
                ctx.Response.StatusCode = HttpMethodNotAllowed;
                ctx.Response.Close();
            }
        }
        catch (Exception ex)
        {
            LogService.Error("Agent request error", ex);
            try
            {
                ctx.Response.StatusCode = HttpServerError;
                ctx.Response.Close();
            }
            catch
            {
            }
        }
    }

    // Defends the local RPC surface against DNS rebinding: only accept
    // loopback Host values and loopback/absent Origin headers.
    private static bool IsTrustedRequest(string? host, string? origin) => RpcOriginGuard.IsTrusted(host, origin);

    private async Task<string> DispatchJsonRpcAsync(string jsonBody)
    {
        string method = "";
        bool isAlias = false;
        string? canonical = null;
        try
        {
            var request = JsonNode.Parse(jsonBody);
            // O44: 直接复用请求里的 id 节点（错误分支 catch 全传 id:null，此处仅成功响应用）。
            // 响应节点须 DeepClone 脱离原父（JsonNode 单父约束），仍省一次 ToJsonString+Parse 往返。
            JsonNode? idNode = request?["id"];
            method = request?["method"]?.GetValue<string>() ?? "";
            var args = request?["params"]?.AsObject();

            // 2.2 弃用别名识别：以旧名调用时，成功响应带 deprecated + use 指向规范名。
            MethodCatalog.TryGet(method, out _, out canonical, out isAlias);

            object result = await ExecuteAsync(method, args).ConfigureAwait(false);

            var resp = new JsonObject
            {
                ["jsonrpc"] = "2.0",
                ["id"] = idNode?.DeepClone(),
                ["result"] = JsonSerializer.SerializeToNode(result),
            };
            if (isAlias)
            {
                resp["deprecated"] = true;
                resp["use"] = canonical;
            }

            return resp.ToJsonString();
        }
        catch (RpcException ex)
        {
            LogService.Error($"Agent JSON-RPC ({method}): {ex.Code} {ex.Message}");
            return Error(id: null, ex.Message, ex.JsonRpcCode ?? -32603, ex.Code, ex.Hint, ex.Doc,
                BuildDiagnostics(ex.Diagnostics), ex.Payload);
        }
        catch (JsonException ex)
        {
            // P3：JSON 解析失败（多为 script 字符串内 \s/\d/引号未双重转义）不再回裸的
            // "invalid escapable character"——回显出错位置前后 40 字符上下文 + 疑似原因 + 修法。
            LogService.Error($"Agent JSON-RPC parse error: {ex.Message}");
            var (message, data) = BuildJsonParseError(jsonBody, ex);
            return Error(id: null, message, -32700, "JSON_PARSE",
                "字符串内的 \\s/\\d/\\w 与 \" 需双重转义（\\\\s、\\\\d、\\\\\"）；复杂/含正则的 JS 建议改用 browser.eval {\"scriptFile\":\"绝对路径\"} 从文件读脚本，绕开 JSON 转义",
                "browser.eval", BuildDiagnostics(), data);
        }
        catch (ArgumentException ex)
        {
            // S2（2026-10）：ArgumentException 不再一律当「缺少参数」。
            // 按语义拆码，让调用方能区分「补参数」/「改值」/「换 id」/「换方法」。
            // 认不出语义时保守归 INVALID_ARGS，绝不默认 PARAM_MISSING——
            // 默认缺参会让「未找到/不支持」的死循环重试。
            //
            // T4（2026-10）起这是【兜底路径，不是首选】：它靠中文关键词猜语义，
            // 文案一改分类就静默漂移。新代码必须直接抛 RpcException.NotFound /
            // RpcException.Unsupported / RpcException.Invalid / RpcException.Missing，
            // 只有「确实是参数格式问题」才继续用 ArgumentException。
            // 存量经 T4 清点后已无「未找到/不存在/不支持」类 ArgumentException（见 tools/count_arg_exceptions.py）。
            string code = ClassifyArgumentException(ex.Message);
            LogService.Error($"Agent JSON-RPC invalid params ({method}): {code} {ex.Message}");
            return Error(id: null, ex.Message, -32602, code, ex.Message, method, BuildDiagnostics());
        }
        catch (Exception ex)
        {
            LogService.Error($"Agent JSON-RPC error ({method}): {ex}");
            return Error(id: null, ex.Message, -32603, "INTERNAL", null, null, BuildDiagnostics());
        }
    }

    // S2（2026-10）：把 ArgumentException 的语义拆成 4 类 JSON-RPC 错误码。
    // 调用方据此决定行动：补参(PARAM_MISSING) / 改值(INVALID_ARGS) /
    // 换 id(NOT_FOUND) / 换方法(UNSUPPORTED)。认不出语义时保守归 INVALID_ARGS，
    // 绝不默认 PARAM_MISSING（那会让「未找到/不支持」陷入补参死循环）。
    private static string ClassifyArgumentException(string message)
    {
        if (message is null)
        {
            return "INVALID_ARGS";
        }

        if (message.Contains("未找到") || message.Contains("不存在") || message.Contains("没有找到") ||
            message.Contains("not found", StringComparison.OrdinalIgnoreCase))
        {
            return "NOT_FOUND";
        }

        if (message.Contains("不支持") || message.Contains("不允许") || message.Contains("非法状态") ||
            message.Contains("unsupported", StringComparison.OrdinalIgnoreCase))
        {
            return "UNSUPPORTED";
        }

        if (message.Contains("缺少") || message.Contains("不能为空") || message.Contains("缺失") ||
            message.Contains("required", StringComparison.OrdinalIgnoreCase) ||
            (message.Contains("必须") && message.Contains("提供")))
        {
            return "PARAM_MISSING";
        }

        // 类型/取值非法、含非法字符、超长等——默认 INVALID_ARGS。
        return "INVALID_ARGS";
    }

    /// <summary>2.1 自发现：返回某方法的结构化 schema（params/returns/preconditions）。</summary>
    private object RpcMethodSchema(JsonObject? args)
    {
        var method = (new RpcArgs(args).Str("method") ?? (""));
        if (string.IsNullOrEmpty(method))
        {
            throw new RpcException("PARAM_MISSING", "rpc.methodSchema 需要 method 参数",
                hint: "传入要查询的方法名，如 rpc.methodSchema({method:\"browser.getDom\"})", doc: "rpc.methods",
                jsonRpcCode: -32602);
        }

        if (!MethodCatalog.TryGet(method, out var meta, out var canonical, out var isAlias) || meta == null)
        {
            // 未知方法与直接调用路径（ExecuteAsync:339）同一传输码 -32602：
            // 项目把「调用方可纠正」统一为 -32602，didYouMean 已让它可操作；
            // 保持 -32603 会让同一语义有两个码，调用方按码分流时误判为内部错误。
            throw UnknownMethod(method, -32602, "rpc.methods");
        }

        return new
        {
            method = canonical,
            calledAs = method,
            isAlias,
            deprecated = isAlias,
            use = isAlias ? canonical : null,
            category = meta.Category,
            returns = meta.Returns,
            @params = meta.Params.Select(p => new { name = p.Name, type = p.Type, required = p.Required, desc = p.Desc }).ToArray(),
            preconditions = meta.Preconditions,
            since = meta.Since,
        };
    }

    private object BuildDiagnostics(object? extra = null)
    {
        var node = (JsonSerializer.SerializeToNode(new
        {
            agentState = _actions.Automation.State.ToString(),
            onLoginPage = _actions.LoginGuard.IsOnLoginPage,
            currentUrl = _actions.LoginGuard.CurrentUrl,
        }) as JsonObject)!;
        if (extra != null && JsonSerializer.SerializeToNode(extra) is JsonObject extraNode)
        {
            foreach (var kv in extraNode)
            {
                node[kv.Key] = kv.Value?.DeepClone();
            }
        }

        return node;
    }

    private async Task<object> ExecuteAsync(string method, JsonObject? args)
    {
        var ct = _cts.Token;
        _actions.EnsureProjectAccess(method, args);

        if (!_rpc.TryGet(method, out var handler))
        {
            throw UnknownMethod(method, -32602, method);
        }

        return await handler(args, ct).ConfigureAwait(false);
    }


    private object Pause()
    {
        _actions.Automation.Pause();
        LogService.Warn("Agent 被外部暂停");
        return new { paused = true };
    }

    private object Resume()
    {
        _actions.Automation.Resume();
        return new { resumed = true };
    }

    private object Terminate()
    {
        _actions.Automation.Terminate();
        LogService.Warn("Agent 被外部终止");
        return new { terminated = true };
    }

    /// <summary>O79: 响应落盘改异步——大响应（packetList 1500 条 / evidence.export / HAR）
    /// 对慢客户端不再同步阻塞线程池线程；错误分支仍可用同步重载。</summary>
    private static async Task WriteJsonAsync(HttpListenerResponse response, string json, CancellationToken ct = default)
    {
        var bytes = Encoding.UTF8.GetBytes(json);
        response.StatusCode = HttpOk;
        response.ContentType = "application/json";
        response.ContentLength64 = bytes.Length;
        await response.OutputStream.WriteAsync(bytes, ct).ConfigureAwait(false);
        response.Close();
    }


    public void Dispose()
    {
        _running = false;
        _cts.Cancel();
        try
        {
            _listener.Stop();
        }
        catch
        {
        }

        _thread?.Join(AgentShutdownTimeout);
    }
}

