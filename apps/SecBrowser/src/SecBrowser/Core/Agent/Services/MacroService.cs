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

internal sealed class MacroService
{
    /// <summary>C 阶层：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal MacroService(AgentActions owner) => Owner = new AgentContext(owner);

    public async Task<object> MacroRun(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var spec = args?["spec"] ?? args;
        if (spec == null || spec["steps"] == null)
        {
            throw new ArgumentException("缺少 spec.steps");
        }

        // 2.8 运行前静态校验：未知动作/缺字段，避免中途失败
        if (!MacroEngine.TryValidate(spec, out var verrs))
        {
            throw new RpcException(
                "INVALID_SPEC",
                "宏规格校验失",
                string.Join("; ", verrs),
                "macro.run",
                jsonRpcCode: -32602);
        }

        return await Owner._macro.RunSpecAsync(spec, ct);
    }

    public async Task<object> MacroRunSaved(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        string name = new RpcArgs(args).RequireString("name");
        return await Owner._macro.RunSavedAsync(name, args, ct);
    }

    public object MacroSave(JsonNode? args)
    {
        string name = new RpcArgs(args).RequireString("name");
        var spec = args?["spec"] ?? args;
        if (spec == null || spec["steps"] == null)
        {
            throw new ArgumentException("缺少 spec.steps");
        }

        Owner._macro.Save(name, spec);
        return new { ok = true, name };
    }

    public object MacroList() => new { macros = Owner._macro.ListNames() };

    public object MacroRemove(JsonNode? args)
    {
        string name = new RpcArgs(args).RequireString("name");
        return new { ok = Owner._macro.Remove(name), name };
    }

    // ===== WebSocket capture (observation only; CEF can't tamper WS frames) =====

}
