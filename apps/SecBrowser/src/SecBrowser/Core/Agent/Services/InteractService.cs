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

internal sealed partial class InteractService
{
    /// <summary>C 阶层：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal InteractService(AgentActions owner) => Owner = new AgentContext(owner);

    internal static object? ConvertJsonNode(JsonNode? node)
    {
        return node switch
        {
            null => null,
            JsonValue v when v.TryGetValue<bool>(out var b) => b,
            JsonValue v when v.TryGetValue<int>(out var i) => i,
            JsonValue v when v.TryGetValue<long>(out var l) => l,
            JsonValue v when v.TryGetValue<double>(out var d) => d,
            JsonValue v when v.TryGetValue<string>(out var s) => s,
            JsonObject o => o.ToDictionary(kv => kv.Key, kv => ConvertJsonNode(kv.Value)),
            JsonArray a => a.Select(x => ConvertJsonNode(x)).ToList(),
            _ => node.ToJsonString(),
        };
    }

    internal static string JsonEscape(string s)
    {
        return s.Replace("\\", "\\\\").Replace("'", "\\'").Replace("\"", "\\\"");
    }

    /// <summary>Resolve the script source: inline `script` XOR `scriptFile` (read from disk).
    /// Throws PARAM_CONFLICT / SCRIPT_FILE_NOT_FOUND / PARAM_MISSING.</summary>
    private static string ResolveEvalScript(JsonNode? args)
    {
        string? script = new RpcArgs(args).Str("script");
        string? scriptFile = new RpcArgs(args).Str("scriptFile");
        bool hasInline = !string.IsNullOrWhiteSpace(script);
        bool hasFile = !string.IsNullOrWhiteSpace(scriptFile);
        if (hasInline && hasFile)
        {
            throw new RpcException("PARAM_CONFLICT", "script 与 scriptFile 不能同时提供",
                "二选一：script=内联脚本（需正确 JSON 转义），scriptFile=本地绝对路径（服务端读文件执行，绕开 JSON 转义）",
                "browser.eval", jsonRpcCode: -32602);
        }

        if (hasFile)
        {
            string path = scriptFile!.Trim().Trim('"');
            if (!File.Exists(path))
            {
                throw new RpcException("SCRIPT_FILE_NOT_FOUND", $"scriptFile 不存在或不可读：{path}",
                    "传服务端本机可读的绝对路径（如 C:/tmp/x.js，正斜杠或反斜杠均可）",
                    "browser.eval", jsonRpcCode: -32602);
            }

            script = File.ReadAllText(path);
        }

        if (string.IsNullOrWhiteSpace(script))
        {
            throw new RpcException("PARAM_MISSING", "缺少 script 或 scriptFile 参数",
                "二选一：script 传内联 JS，scriptFile 传本地脚本文件绝对路径",
                "browser.eval", jsonRpcCode: -32602);
        }

        return script!;
    }

    /// <summary>Successful evaluation payload. `hint` distinguishes undefined results from
    /// a bare Promise that was never awaited.</summary>
    private static object BuildEvalSuccess(AgentActions.CdpEvalOutcome outcome, bool awaitPromise)
    {
        string? hint = null;
                if (outcome.Undefined)
                {
                    hint = "表达式求值结果为 undefined（区别于 JSON null）";
                }
                else if (outcome.IsPromise && !awaitPromise)
                {
                    hint = "表达式返回的是 Promise 裸对象（未等待）：传 awaitPromise:true 才能拿到兑现值，当前 result 为 null 不可用";
                }

                return new
                {
                    ok = true,
                    error = (string?)null,
                    code = (string?)null,
                    line = 0,
                    column = 0,
                    result = outcome.Value,
                    undefined = outcome.Undefined,
                    promise = outcome.IsPromise,
                    hint,
                };
    }

    /// <summary>CDP evaluation reported an error: surface the JS exception with its position.</summary>
    private static object BuildEvalFailure(AgentActions.CdpEvalOutcome outcome)
    {
            return new
            {
                ok = false,
                error = outcome.Error ?? "evaluate failed",
                code = outcome.Code ?? "EVAL_ERROR",
                line = outcome.Line,
                column = outcome.Column,
                result = (string?)null,
                undefined = false,
                promise = outcome.IsPromise,
                hint = (string?)null,
            };
    }

    /// <summary>CDP channel unavailable: fall back to the runtime script evaluator and map
    /// its outcome onto the same response shape.</summary>
    private static async Task<object> EvalFallbackAsync(BrowserTab tab, string script, CancellationToken ct)
    {
            var (json, error) = await EvalScriptCoreAsync(tab, script, ct).ConfigureAwait(false);
            if (error != null)
            {
                string code = error.Contains("timeout", StringComparison.OrdinalIgnoreCase) ? "EVAL_TIMEOUT" : "EVAL_ERROR";
                return new
                {
                    ok = false,
                    error,
                    code,
                    line = 0,
                    column = 0,
                    result = (string?)null,
                    undefined = false,
                    promise = false,
                    hint = (string?)null,
                };
            }

            return new
            {
                ok = true,
                error = (string?)null,
                code = (string?)null,
                line = 0,
                column = 0,
                result = json,
                undefined = false,
                promise = false,
                hint = (string?)null,
            };
    }

    public async Task<object> EvalAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = Owner.GetTab(args);
        if (tab == null)
        {
            throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        }

        string script = ResolveEvalScript(args);
        bool awaitPromise = (new RpcArgs(args).NullableBool("awaitPromise") ?? (false));

        try
        {
            var outcome = await Owner.CdpEvaluateAsync(tab, script, awaitPromise, ct).ConfigureAwait(false);
            if (outcome.Ok)
            {
                return BuildEvalSuccess(outcome, awaitPromise);
            }

            return BuildEvalFailure(outcome);
        }
        catch (RpcException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            if (awaitPromise)
            {
                throw new RpcException(
                    "EVAL_PROMISE_UNSUPPORTED",
                    "CDP 通道不可用，awaitPromise 无法求值",
                    $"改传 awaitPromise:false 并用同步表达式（异步结果先写入 window.__lastResult 再同步读取），或修复 DevTools 通道（{ex.Message}）",
                    "browser.eval",
                    jsonRpcCode: -32602);
            }

            return await EvalFallbackAsync(tab, script, ct).ConfigureAwait(false);
        }
    }

    internal static string? FormatEvalValue(object raw)
    {
        if (raw is JsonElement je)
        {
            return je.ValueKind switch
            {
                JsonValueKind.String => je.GetString(),
                JsonValueKind.Null => null,
                JsonValueKind.Undefined => null,
                _ => je.GetRawText(),
            };
        }

        return Convert.ToString(raw, System.Globalization.CultureInfo.InvariantCulture);
    }

    public async Task<object> ClickAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        string selector = new RpcArgs(args).RequireString("selector");
        string mode = (new RpcArgs(args).Str("mode") ?? ("cdp"));
        bool observeEffect = (new RpcArgs(args).NullableBool("observeEffect") ?? (true));
        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");

        var (cx, cy, error, detail) = await PreflightTargetAsync(tab, selector, ct).ConfigureAwait(false);
        if (error != null)
        {
            return new { selector, ok = false, dispatched = false, effect = (object?)null, error, detail };
        }

        if (string.Equals(mode, "js", StringComparison.OrdinalIgnoreCase))
        {
            return await ClickViaJsAsync(tab, selector, mode, ct).ConfigureAwait(false);
        }

        // CDP mode: 真实鼠标输入
        var (hx, hy, hitFailure) = await EnsureHittableAsync(tab, selector, cx, cy, ct).ConfigureAwait(false);
        if (hitFailure != null)
        {
            return hitFailure;
        }

        cx = hx;
        cy = hy;

        string? beforeState = await CapturePageStateAsync(tab, observeEffect, ct).ConfigureAwait(false);

        // CDP mode: 真实鼠标输入
        var devTools = await Owner.GetDevToolsAsync(tab, ct);
        var input = devTools.Input;

        // Step 3: CDP mouse events ?mouseMoved ?mousePressed ?mouseReleased
        await input.DispatchMouseEventAsync(CefSharp.DevTools.Input.DispatchMouseEventType.MouseMoved, cx, cy);
        await Task.Delay(50, ct);
        await input.DispatchMouseEventAsync(CefSharp.DevTools.Input.DispatchMouseEventType.MousePressed, cx, cy,
            button: CefSharp.DevTools.Input.MouseButton.Left, clickCount: 1, buttons: 1);
        await Task.Delay(50, ct);
        await input.DispatchMouseEventAsync(CefSharp.DevTools.Input.DispatchMouseEventType.MouseReleased, cx, cy,
            button: CefSharp.DevTools.Input.MouseButton.Left, clickCount: 1, buttons: 0);

        LogService.Info($"Agent CDP 点击 {selector} at ({cx:F0},{cy:F0})");

        object? effect = await ObserveClickEffectAsync(tab, beforeState, observeEffect, ct).ConfigureAwait(false);

        return new { selector, ok = true, dispatched = true, effect, mode = "cdp" };
    }

    /// <summary>Fill value parsing: accepts a string or a string array (first item wins,
    /// the full list is kept as candidates for cascader paths).</summary>
    private static (string Value, List<string> Candidates) ParseFillValue(JsonNode? args)
    {
        // §3: value 支持字符串或数组（Cascader 多级路径）
        var candidates = new List<string>();
        string value;
        if (args?["value"] is JsonArray arr)
        {
            foreach (var item in arr)
            {
                var s = item?.GetValue<string>();
                if (!string.IsNullOrEmpty(s)) candidates.Add(s);
            }
            value = candidates.Count > 0 ? candidates[0] : "";
        }
        else
        {
            value = (new RpcArgs(args).Str("value") ?? (""));
            if (!string.IsNullOrEmpty(value)) candidates.Add(value);
        }

        return (value, candidates);
    }

    /// <summary>Step 1: detect the widget kind -- CASCADER / ANT_SELECT / CUSTOM_PICKER / TEXT.</summary>
    private async Task<string> DetectPickerTypeAsync(BrowserTab tab, string selector, CancellationToken ct)
    {
        string selJson = JsonSerializer.Serialize(selector);

        // ===== §1: 检测分类：Cascader / AntSelect / CustomPicker / 文本 =====
        string detectScript = $@"
(function(){{
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{type:'NONE'}});
  var tag = el.tagName;
  var wrap = el.closest('.ant-cascader, .ant-select, [class*=cascader], [class*=select], [role=combobox], [class*=picker], [class*=combobox]');
  var wrapCls = wrap ? ((wrap.className||'').toString().toLowerCase()) : '';
  var elCls = ((el.className||'').toString().toLowerCase());
  if (/(cascader)/.test(wrapCls) || /(cascader)/.test(elCls))
    return JSON.stringify({{type:'CASCADER'}});
  if (/(ant-select)/.test(wrapCls))
    return JSON.stringify({{type:'ANT_SELECT'}});
  var role = el.getAttribute('role')||'';
  var ph = (el.getAttribute('placeholder')||'').toLowerCase();
  var ro = el.readOnly;
  if (role==='combobox' || (wrap && wrap.getAttribute('role')==='combobox'))
    return JSON.stringify({{type:'CUSTOM_PICKER'}});
  if (/(picker|select|combobox)/.test(elCls))
    return JSON.stringify({{type:'CUSTOM_PICKER'}});
  if (/(picker|select|combobox)/.test(wrapCls))
    return JSON.stringify({{type:'CUSTOM_PICKER'}});
  if ((tag==='INPUT'||tag==='TEXTAREA') && (/(请选择|选择)/.test(ph) || ro))
    return JSON.stringify({{type:'CUSTOM_PICKER'}});
  return JSON.stringify({{type:'TEXT'}});
}})();";

        string? detectResult = await EvalScriptAsync(tab, detectScript, ct);
        var detectParsed = detectResult != null ? JsonNode.Parse(detectResult) : null;
        string pickerType = detectParsed?["type"]?.GetValue<string>() ?? "TEXT";

        return pickerType;
    }

    /// <summary>Cascader / AntSelect / CustomPicker branch: returns that branch's response
    /// when hit, or null to fall through to the plain text path.</summary>
    private async Task<object?> FillSpecialPickerAsync(
        BrowserTab tab, string selector, string pickerType, List<string> candidates, CancellationToken ct)
    {
        if (pickerType == "CASCADER")
        {
            var cascaderResult = await Owner.FillCascaderAsync(tab, selector, candidates, ct);
            LogService.Info($"Agent Cascader填写 {selector}: ok={cascaderResult.Ok}, picked={cascaderResult.Picked}");
            return new
            {
                selector,
                ok = cascaderResult.Ok,
                result = cascaderResult.Ok ? "FILLED" : cascaderResult.Message,
                actual = cascaderResult.Picked,
                warning = cascaderResult.Ok ? null : cascaderResult.Message,
            };
        }

        if (pickerType == "ANT_SELECT" || pickerType == "CUSTOM_PICKER")
        {
            var pickerResult = await FillPickerAsync(tab, selector, candidates, ct);
            LogService.Info($"Agent Picker填写 {selector}: ok={pickerResult.Ok}, picked={pickerResult.Picked}");
            return new
            {
                selector,
                ok = pickerResult.Ok,
                result = pickerResult.Ok ? "FILLED" : pickerResult.Message,
                actual = pickerResult.Picked,
                warning = pickerResult.Ok ? null : pickerResult.Message,
            };
        }

        return null;
    }

    /// <summary>Plain text fill: focus + native setters so controlled components re-render,
    /// then read the value back to verify.</summary>
    private async Task<object> FillTextAsync(BrowserTab tab, string selector, string value, CancellationToken ct)
    {
        string selJson = JsonSerializer.Serialize(selector);

        // ===== 文本填写 =====
        string valJson = JsonSerializer.Serialize(value);
        string script = $@"
(function(){{
  var el = document.querySelector({selJson});
  if(!el) return JSON.stringify({{r:'NO_ELEMENT'}});
  var maxLen = el.maxLength >= 0 ? el.maxLength : null;
  if(maxLen !== null && {value.Length} > maxLen) {{
    return JSON.stringify({{r:'TRUNCATED', maxLen: maxLen, inputLen: {value.Length}}});
  }}
  el.focus();
    // React/Vue 受控组件需用原生 setter 才能触发状态更新
  try {{
    var proto = el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
    var setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
    setter.call(el, {valJson});
  }} catch(e) {{
    el.value = {valJson};
  }}
  el.dispatchEvent(new Event('input', {{bubbles:true}}));
  el.dispatchEvent(new Event('change', {{bubbles:true}}));
  el.dispatchEvent(new Event('blur', {{bubbles:true}}));
    // 回读校验，避免“静默假成功”
  var actual = el.value;
  return JSON.stringify({{r:'FILLED', actual: actual}});
}})();";
        string? result = await EvalScriptAsync(tab, script, ct);
        LogService.Info($"Agent 填写 {selector}（{value.Length} 字符）→ {result}");

        if (string.IsNullOrWhiteSpace(result))
        {
            return new { selector, ok = false, result, error = "页面脚本未返回结果（可能 JS 执行失败" };
        }

        var parsed = JsonNode.Parse(result);
        string r = parsed?["r"]?.GetValue<string>() ?? "";

        // If the browser would silently truncate due to maxlength, surface it.
        if (r == "TRUNCATED")
        {
            return new { selector, ok = false, result = r, warning = "值超过输入框 maxlength，已被浏览器截断，请拆分或缩" };
        }

        if (r == "NO_ELEMENT")
        {
            return new { selector, ok = false, result = r, error = "未找到匹配的元素，填写未生效" };
        }

        string? actual = parsed?["actual"]?.GetValue<string>();
        bool mismatch = !string.Equals(actual, value, StringComparison.Ordinal);
        return new
        {
            selector,
            ok = !mismatch,
            result = r,
            warning = mismatch ? "回读值与写入值不一致（可能被前端框 校验重置），填写可能未真正生" : null,
            actual,
        };
    }

    public async Task<object> FillAsync(JsonNode? args, CancellationToken ct)
    {
        string selector = new RpcArgs(args).RequireString("selector");

        var (value, candidates) = ParseFillValue(args);

        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");

        string pickerType = await DetectPickerTypeAsync(tab, selector, ct);

        var special = await FillSpecialPickerAsync(tab, selector, pickerType, candidates, ct);
        if (special != null)
        {
            return special;
        }

        return await FillTextAsync(tab, selector, value, ct);
    }

    // ===== P5: browser.pick — 显式 picker 填写入口 =====


    internal async Task<(bool ok, bool webdriver, bool canvas, bool stealth, int plugins, string ua)> FingerProbeAsync(BrowserTab tab, CancellationToken ct)
    {
        var outcome = await Owner.CdpEvaluateAsync(tab,
            "JSON.stringify({webdriver:!!navigator.webdriver,ua:navigator.userAgent||'',plugins:(navigator.plugins||[]).length,stealth:!!window.__stealth,canvasRandomized:!!window.__stealthCanvas})",
            awaitPromise: false, ct).ConfigureAwait(false);

        bool webdriver = true;
        bool canvas = false;
        bool stealth = false;
        string ua = "";
        int plugins = 0;
        if (outcome.Ok && outcome.Value != null)
        {
            try
            {
                var jo = (JsonObject?)JsonNode.Parse(outcome.Value.ToString());
                webdriver = jo?["webdriver"]?.GetValue<bool>() ?? true;
                canvas = jo?["canvasRandomized"]?.GetValue<bool>() ?? false;
                stealth = jo?["stealth"]?.GetValue<bool>() ?? false;
                ua = jo?["ua"]?.GetValue<string>() ?? "";
                plugins = jo?["plugins"]?.GetValue<int>() ?? 0;
            }
            catch
            {
                // 解析失败按最保守（high）处理
            }
        }

        return (outcome.Ok, webdriver, canvas, stealth, plugins, ua);
    }

    public async Task<object> UploadFileAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        string selector = new RpcArgs(args).RequireString("selector");

        var filePaths = new List<string>();
        if (args?["filePaths"] is JsonArray arr)
        {
            foreach (var f in arr)
            {
                var p = f?.GetValue<string>();
                if (!string.IsNullOrEmpty(p))
                {
                    filePaths.Add(p);
                }
            }
        }
        else if (new RpcArgs(args).Str("filePath") is string single && !string.IsNullOrEmpty(single))
        {
            filePaths.Add(single);
        }
        else if (new RpcArgs(args).Str("path") is string legacyPath && !string.IsNullOrEmpty(legacyPath))
        {
            // 兼容 methodSchema 早期公布的参数名 path
            filePaths.Add(legacyPath);
        }

        if (filePaths.Count == 0)
        {
            throw new ArgumentException("缺少 filePath ?filePaths");
        }

        foreach (var p in filePaths)
        {
            if (!File.Exists(p))
            {
                throw RpcException.NotFound($"文件不存在 {p}", "filePath");
            }
        }

        string selJson = JsonSerializer.Serialize(selector);
        var devTools = await Owner.GetDevToolsAsync(tab, ct);
        await devTools.Runtime.EnableAsync();

        var evalResp = await devTools.Runtime.EvaluateAsync(
            $"document.querySelector({selJson})", returnByValue: false, generatePreview: false);
        string? objectId = evalResp.Result?.ObjectId;
        if (string.IsNullOrEmpty(objectId))
        {
            throw RpcException.NotFound($"未找到文件输入框: {selector}", "selector");
        }

        await devTools.DOM.EnableAsync();
        await devTools.DOM.SetFileInputFilesAsync(filePaths.ToArray(), objectId: objectId);
        LogService.Info($"Agent 上传文件 {selector}: {string.Join(",", filePaths)}");
        return new { ok = true, selector, files = filePaths };
    }

    /// <summary>Parse the value argument: either a single string or an array
    /// (Cascader multi-level path). The array form keeps every non-empty entry as a
    /// candidate and uses the first one as the plain-text value.</summary>
    private static (List<string> Candidates, string Value) ParseSelectCandidates(JsonNode? args)
    {
        // §3: value 支持字符串或数组（Cascader 多级路径）
        var candidates = new List<string>();
        string value;
        if (args?["value"] is JsonArray arr)
        {
            foreach (var item in arr)
            {
                var s = item?.GetValue<string>();
                if (!string.IsNullOrEmpty(s)) candidates.Add(s);
            }
            value = candidates.Count > 0 ? candidates[0] : "";
        }
        else
        {
            value = new RpcArgs(args).RequireString("value");
            if (!string.IsNullOrEmpty(value)) candidates.Add(value);
        }

        return (candidates, value);
    }

    /// <summary>Classify the control before filling: CASCADER / ANT_SELECT /
    /// CUSTOM_PICKER / TEXT, by wrapper and element class, role=combobox, and the
    /// "please select" placeholder / readOnly heuristics.</summary>
    private async Task<string> DetectSelectPickerTypeAsync(BrowserTab tab, string selJson, CancellationToken ct)
    {
        // ===== §1: 检测分类：Cascader / AntSelect / CustomPicker / 文本 =====
        string detectScript = $@"
(function(){{
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{type:'NONE'}});
  var tag = el.tagName;
  var wrap = el.closest('.ant-cascader, .ant-select, [class*=cascader], [class*=select], [role=combobox], [class*=picker], [class*=combobox]');
  var wrapCls = wrap ? ((wrap.className||'').toString().toLowerCase()) : '';
  var elCls = ((el.className||'').toString().toLowerCase());
  // Cascader: wrapper ?ant-cascader / cascader-input
  if (/(cascader)/.test(wrapCls) || /(cascader)/.test(elCls))
    return JSON.stringify({{type:'CASCADER', wrapCls: wrapCls.substring(0,80)}});
  // Ant Select: wrapper ?ant-select
  if (/(ant-select)/.test(wrapCls))
    return JSON.stringify({{type:'ANT_SELECT', wrapCls: wrapCls.substring(0,80)}});
  // Custom picker: role=combobox ?picker ?
  var role = el.getAttribute('role')||'';
  var ph = (el.getAttribute('placeholder')||'').toLowerCase();
  var ro = el.readOnly;
  if (role==='combobox' || (wrap && wrap.getAttribute('role')==='combobox'))
    return JSON.stringify({{type:'CUSTOM_PICKER', reason:'ROLE_COMBOBOX'}});
  if (/(picker|select|combobox)/.test(elCls))
    return JSON.stringify({{type:'CUSTOM_PICKER', reason:'CLASS_MATCH'}});
  if (/(picker|select|combobox)/.test(wrapCls))
    return JSON.stringify({{type:'CUSTOM_PICKER', reason:'WRAPPER_CLASS_MATCH'}});
  if ((tag==='INPUT'||tag==='TEXTAREA') && (/(请选择|选择)/.test(ph) || ro))
    return JSON.stringify({{type:'CUSTOM_PICKER', reason:'PLACEHOLDER_OR_READONLY'}});
  return JSON.stringify({{type:'TEXT'}});
}})();";

        string? detectResult = await EvalScriptAsync(tab, detectScript, ct);
        var detectParsed = detectResult != null ? JsonNode.Parse(detectResult) : null;
        return detectParsed?["type"]?.GetValue<string>() ?? "TEXT";
    }

    public async Task<object> SelectAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        string selector = new RpcArgs(args).RequireString("selector");

        var (candidates, value) = ParseSelectCandidates(args);

        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        string selJson = JsonSerializer.Serialize(selector);

        string pickerType = await DetectSelectPickerTypeAsync(tab, selJson, ct).ConfigureAwait(false);

        // ===== 路由到对应的填写方法 =====
        if (pickerType == "CASCADER")
        {
            var cascaderResult = await Owner.FillCascaderAsync(tab, selector, candidates, ct);
            LogService.Info($"Agent Cascader填写 {selector}: ok={cascaderResult.Ok}, picked={cascaderResult.Picked}");
            return new
            {
                selector,
                ok = cascaderResult.Ok,
                result = cascaderResult.Ok ? "FILLED" : cascaderResult.Message,
                actual = cascaderResult.Picked,
                warning = cascaderResult.Ok ? null : cascaderResult.Message,
            };
        }

        if (pickerType == "ANT_SELECT" || pickerType == "CUSTOM_PICKER")
        {
            var pickerResult = await FillPickerAsync(tab, selector, candidates, ct);
            LogService.Info($"Agent Picker填写 {selector}: ok={pickerResult.Ok}, picked={pickerResult.Picked}");
            return new
            {
                selector,
                ok = pickerResult.Ok,
                result = pickerResult.Ok ? "FILLED" : pickerResult.Message,
                actual = pickerResult.Picked,
                warning = pickerResult.Ok ? null : pickerResult.Message,
            };
        }

        // ===== 文本填写（原有逻辑）=====
        string valJson = JsonSerializer.Serialize(value);
        string script = $@"
(function(){{
  var el = document.querySelector({selJson});
  if(!el) return 'NO_ELEMENT';
  if(el.tagName.toLowerCase()!=='select') return 'NOT_SELECT';
  el.value = {valJson};
  if(el.value !== {valJson}) return 'VALUE_NOT_MATCHED:'+el.value;
  el.dispatchEvent(new Event('input',{{bubbles:true}}));
  el.dispatchEvent(new Event('change',{{bubbles:true}}));
  return 'SELECTED:'+el.value;
}})();";
        string? result = await EvalScriptAsync(tab, script, ct);
        return new { selector, value, result };
    }

    public async Task<object> SetAttributeAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        string selector = new RpcArgs(args).RequireString("selector");
        string name = new RpcArgs(args).RequireString("name");
        string value = (new RpcArgs(args).Str("value") ?? (""));
        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        string selJson = JsonSerializer.Serialize(selector);
        string nameJson = JsonSerializer.Serialize(name);
        string valJson = JsonSerializer.Serialize(value);
        string script = $@"
(function(){{
  var el = document.querySelector({selJson});
  if(!el) return 'NO_ELEMENT';
  el.setAttribute({nameJson}, {valJson});
  if({nameJson}==='value') el.value = {valJson};
  if({nameJson}==='disabled') el.disabled = true;
  if({nameJson}==='readonly') el.readOnly = true;
  el.dispatchEvent(new Event('input',{{bubbles:true}}));
  el.dispatchEvent(new Event('change',{{bubbles:true}}));
  return 'SET:'+{nameJson}+'='+el.getAttribute({nameJson});
}})();";
        string? result = await EvalScriptAsync(tab, script, ct);
        return new { selector, name, value, result };
    }

    public async Task<object> SubmitAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        string? selector = new RpcArgs(args).Str("selector");
        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        string selArg = selector == null ? "null" : JsonSerializer.Serialize(selector);
        int before = Owner._packetStore.Count;
        string script = $@"
(function(){{
  var el = {selArg}===null ? (document.activeElement || document.forms[0]) : document.querySelector({selArg});
  if(!el) return 'NO_ELEMENT';
  var form = el.tagName.toLowerCase()==='form' ? el : (el.form || null);
  if(!form) return 'NO_FORM';
  if(typeof form.requestSubmit === 'function') form.requestSubmit(); else form.submit();
  return 'SUBMITTED';
}})();";
        string? result = await EvalScriptAsync(tab, script, ct);

        bool ok = !string.Equals(result, "NO_ELEMENT", StringComparison.Ordinal)
            && !string.Equals(result, "NO_FORM", StringComparison.Ordinal);

        // 回读：在 1.5s 内观察是否产生了新的浏览器请求（避免“提交假成功”）
        string? warn = null;
        if (ok)
        {
            bool sawRequest = false;
            for (int i = 0; i < 15; i++)
            {
                await Task.Delay(100, ct);
                if (Owner._packetStore.Count > before)
                {
                    sawRequest = true;
                    break;
                }
            }

            if (!sawRequest)
            {
                warn = "提交后 1.5s 内未见新请求发出（可能未触发或已被前端拦截）；建议改用 browser.fill + 显式 submit 按钮点击";
            }
        }

        return new
        {
            selector,
            ok,
            result,
            warning = warn,
            error = ok ? null : (result == "NO_FORM" ? "未找到关联表单，提交未生" : "未找到匹配的元素，提交未生效"),
        };
    }

    public async Task<object> GetAttributesAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        string selector = new RpcArgs(args).RequireString("selector");
        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        string selJson = JsonSerializer.Serialize(selector);
        string script = $@"
(function(){{
  var el = document.querySelector({selJson});
  if(!el) return JSON.stringify({{error:'NO_ELEMENT'}});
  var attrs = {{}};
  for(var i=0;i<el.attributes.length;i++){{ var a=el.attributes[i]; attrs[a.name]=a.value; }}
  return JSON.stringify({{ tag: el.tagName.toLowerCase(), type: el.type||'', attributes: attrs, value: el.value||'', checked: el.checked, text: (el.innerText||'').slice(0,500), name: el.name||'', id: el.id||'' }});
}})();";
        string? json = await EvalScriptAsync(tab, script, ct);
        var node = JsonNode.Parse(json ?? "{}");
        return node!;
    }

    internal static async Task<string?> EvalScriptAsync(BrowserTab tab, string script, CancellationToken ct)
    {
        var (json, _) = await EvalScriptCoreAsync(tab, script, ct);
        return json;
    }

    internal static async Task<(string? json, string? error)> EvalScriptCoreAsync(BrowserTab tab, string script, CancellationToken ct)
    {
        // 方案A：EvaluateScriptAsync 自身会 marshal 到 CEF 线程且可 await。
        // 不要再套 RunOnCefThreadTaskAsync（会回到 UI 线程 BeginInvoke 而 await 只在 UI 线程完成
        // continuation 为经典 async 死锁，导致所有 EvalScriptAsync 的 RPC 永久挂起）
        // 方案B 用 0s 内部硬超时，失败快速返回结构化错误而非挂死
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            var resp = await tab.Browser.EvaluateScriptAsync(script).WaitAsync(cts.Token);
            if (resp.Success)
            {
                return (resp.Result?.ToString(), null);
            }

            return (null, "script error: evaluate failed");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            LogService.Warn("EvalScriptAsync 超时10s 硬上限，CEF 线程可能阻塞");
            return (null, "eval timeout after 10s");
        }
        catch (Exception ex)
        {
            return (null, "eval failed: " + ex.Message);
        }
    }

}
