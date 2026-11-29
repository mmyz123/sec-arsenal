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

internal sealed partial class DevToolsService
{
    internal DevToolsService(AgentActions owner) => Owner = new AgentContext(owner);

    /// <summary>Run the script with a 15s ceiling. Returns the response, or a failure outcome
    /// for cancellation (mapped to EVAL_TIMEOUT) and for a GC'd pending Promise (same code:
    /// the channel is healthy, the value simply never arrived).</summary>
    private static async Task<(CefSharp.DevTools.Runtime.EvaluateResponse? Resp, CdpEvalOutcome? Failure)>
        EvaluateWithTimeoutAsync(
        CefSharp.DevTools.DevToolsClient devTools, string script, bool awaitPromise, CancellationTokenSource evalCts)
    {
        CefSharp.DevTools.Runtime.EvaluateResponse resp;
        try
        {
            // returnByValue:false 才保留 subtype/description（true 时 Promise 被预先序列化成 {}，
            // 裸 Promise 无法识别）；对象值随后用 callFunctionOn 按需序列化（只序列化结果，不重跑表达式）
            resp = await devTools.Runtime.EvaluateAsync(
                script, returnByValue: false, awaitPromise: awaitPromise).WaitAsync(evalCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!evalCts.Token.IsCancellationRequested)
        {
            return (null, new CdpEvalOutcome(false, null, false, awaitPromise,
                awaitPromise ? "Promise 15s 内未兑现（可能永久挂起）" : "eval 超时 15s（表达式未完成）",
                "EVAL_TIMEOUT", 0, 0));
        }
        catch (Exception ex) when (ex.Message.Contains("Promise was collected", StringComparison.OrdinalIgnoreCase))
        {
            // CEF 对未被引用的挂起 Promise 会 GC（DevTools: Promise was collected）——
            // 通道本身正常，等价于"未等到兑现值"，归入 EVAL_TIMEOUT 而不是 EVAL_PROMISE_UNSUPPORTED
            return (null, new CdpEvalOutcome(false, null, false, true,
                "Promise 被垃圾回收（Promise was collected）：awaitPromise 等待期间 Promise 被 GC，未拿到兑现值（可重试或在表达式内引用住 Promise）",
                "EVAL_TIMEOUT", 0, 0));
        }

        return (resp, null);
    }

    /// <summary>Turn a CDP exception payload into an outcome: syntax errors, timeouts and
    /// generic evaluation errors, with the position (CDP reports 0-based, we report 1-based).</summary>
    private static CdpEvalOutcome DescribeException(CefSharp.DevTools.Runtime.ExceptionDetails ed)
    {
        var exc = ed.Exception;
        string desc = exc?.Description?.ToString() ?? "";
        if (string.IsNullOrEmpty(desc))
        {
            desc = ed.Text ?? "";
        }

        if (string.IsNullOrEmpty(desc))
        {
            desc = "evaluate failed";
        }

        string? subtype = exc == null ? null : Convert.ToString((object?)exc.Subtype);
        bool isSyntax = subtype == "SyntaxError" || desc.Contains("SyntaxError", StringComparison.OrdinalIgnoreCase);
        bool isTimeout = desc.Contains("timed out", StringComparison.OrdinalIgnoreCase)
            || desc.Contains("timeout", StringComparison.OrdinalIgnoreCase);
        object? rawLine = (object?)ed.LineNumber;
        object? rawCol = (object?)ed.ColumnNumber;
        int line = rawLine == null ? 0 : Convert.ToInt32(rawLine) + 1;
        int column = rawCol == null ? 0 : Convert.ToInt32(rawCol) + 1;
        return new CdpEvalOutcome(
            false, null, false, false, desc,
            isSyntax ? "EVAL_SYNTAX" : isTimeout ? "EVAL_TIMEOUT" : "EVAL_ERROR",
            line, column);
    }

    /// <summary>Resolve the evaluated value: undefined, a bare Promise (never awaited), an
    /// inline value, or an object that is serialized on demand via callFunctionOn.</summary>
    private static async Task<CdpEvalOutcome> ResolveResultValueAsync(
        CefSharp.DevTools.DevToolsClient devTools, CefSharp.DevTools.Runtime.RemoteObject ro,
        bool awaitPromise, CancellationTokenSource evalCts)
    {
        string roType = Convert.ToString((object?)ro.Type) ?? "";
        string roSubtype = Convert.ToString((object?)ro.Subtype) ?? "";
        if (roType.Equals("undefined", StringComparison.OrdinalIgnoreCase))
        {
            return new CdpEvalOutcome(true, null, true, false, null, null, 0, 0);
        }

        if (roSubtype.Equals("promise", StringComparison.OrdinalIgnoreCase))
        {
            if (awaitPromise)
            {
                return new CdpEvalOutcome(false, null, false, true, "Promise 15s 内未兑现（可能永久挂起）", "EVAL_TIMEOUT", 0, 0);
            }

            return new CdpEvalOutcome(true, null, false, true, null, null, 0, 0);
        }

        object? raw = ro.Value;
        string? value;
        if (raw != null)
        {
            value = FormatEvalValue(raw);
        }
        else if (roSubtype.Equals("null", StringComparison.OrdinalIgnoreCase))
        {
            value = null;
        }
        else if (roType.Equals("object", StringComparison.OrdinalIgnoreCase))
        {
            string? objectId = string.IsNullOrEmpty(ro.ObjectId) ? null : ro.ObjectId;
            if (objectId == null)
            {
                return new CdpEvalOutcome(true, null, false, false, null, null, 0, 0);
            }

            CefSharp.DevTools.Runtime.CallFunctionOnResponse ser;
            try
            {
                ser = await devTools.Runtime.CallFunctionOnAsync(
                    "function(){return this;}", objectId: objectId, returnByValue: true)
                    .WaitAsync(evalCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!evalCts.Token.IsCancellationRequested)
            {
                return new CdpEvalOutcome(false, null, false, false, "对象序列化超时 15s", "EVAL_TIMEOUT", 0, 0);
            }

            if (ser.ExceptionDetails != null)
            {
                string sdesc = ser.ExceptionDetails.Exception?.Description?.ToString()
                    ?? ser.ExceptionDetails.Text ?? "serialize failed";
                return new CdpEvalOutcome(false, null, false, false, "对象序列化失败: " + sdesc, "EVAL_ERROR", 0, 0);
            }

            value = ser.Result == null ? null : FormatEvalValue(ser.Result.Value);
        }
        else
        {
            value = null;
        }

        return new CdpEvalOutcome(true, value, false, false, null, null, 0, 0);
    }

    internal async Task<CdpEvalOutcome> CdpEvaluateAsync(BrowserTab tab, string script, bool awaitPromise, CancellationToken ct)
    {
        var devTools = await Owner.GetDevToolsAsync(tab, ct).ConfigureAwait(false);
        using var evalCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        evalCts.CancelAfter(TimeSpan.FromSeconds(15));

        var (resp, failure) = await EvaluateWithTimeoutAsync(devTools, script, awaitPromise, evalCts).ConfigureAwait(false);
        if (failure != null)
        {
            return failure;
        }

        if (resp!.ExceptionDetails != null)
        {
            return DescribeException(resp.ExceptionDetails);
        }

        var ro = resp.Result;
        if (ro == null)
        {
            return new CdpEvalOutcome(false, null, false, false, "evaluate failed: 无结果", "EVAL_ERROR", 0, 0);
        }

        return await ResolveResultValueAsync(devTools, ro, awaitPromise, evalCts).ConfigureAwait(false);
    }

    internal async Task<CefSharp.DevTools.DevToolsClient> GetDevToolsAsync(BrowserTab tab, CancellationToken ct)
    {
        return await CefHost.Instance.RunOnCefThreadTaskAsync(() =>
        {
            try
            {
                return Task.FromResult(tab.Browser.GetDevToolsClient());
            }
            catch (Exception ex)
            {
                return Task.FromException<CefSharp.DevTools.DevToolsClient>(ex);
            }
        }).WaitAsync(ct);
    }

    // ===== Intruder / fuzzer (payload positions + dictionary loop) =====

}
