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

    /// <summary>Step 0: locate the element and resolve its viewport centre. Returns the click
    /// point, or an error code plus detail when the element is missing or not clickable.</summary>
    private static async Task<(double Cx, double Cy, string? Error, string? Detail)> PreflightTargetAsync(
        BrowserTab tab, string selector, CancellationToken ct)
    {
        // Step 0: 预检（可见性）+ 定位
        string preflightScript = $@"
(function(){{
  var el = document.querySelector({JsonSerializer.Serialize(selector)});
  if (!el) return JSON.stringify({{ok:false, error:'NO_ELEMENT'}});
  var s = getComputedStyle(el);
  if (s.display === 'none' || s.visibility === 'hidden' || s.pointerEvents === 'none')
    return JSON.stringify({{ok:false, error:'NOT_VISIBLE', detail: s.display+'/'+s.visibility+'/'+s.pointerEvents}});
  var r = el.getBoundingClientRect();
  if (r.width === 0 || r.height === 0)
    return JSON.stringify({{ok:false, error:'NOT_VISIBLE', detail:'size 0'}});
  el.scrollIntoView({{block:'center'}});
  r = el.getBoundingClientRect();
  var cx = r.left + r.width / 2;
  var cy = r.top + r.height / 2;
  return JSON.stringify({{ok:true, cx:cx, cy:cy, tag:el.tagName, cls:(el.className||'').toString().substring(0,80)}});
}})();";
        string? preflightResult = await EvalScriptAsync(tab, preflightScript, ct);
        var preflight = preflightResult != null ? JsonNode.Parse(preflightResult) : null;
        if (preflight?["ok"]?.GetValue<bool>() != true)
        {
            string err = preflight?["error"]?.GetValue<string>() ?? "UNKNOWN";
            return (0, 0, err, preflight?["detail"]?.GetValue<string>());
        }

        double cx = preflight!["cx"]!.GetValue<double>();
        double cy = preflight["cy"]!.GetValue<double>();
        return (cx, cy, null, null);
    }

    /// <summary>JS fallback mode: scroll into view and call el.click(), no real mouse input.</summary>
    private static async Task<object> ClickViaJsAsync(
        BrowserTab tab, string selector, string mode, CancellationToken ct)
    {
        if (string.Equals(mode, "js", StringComparison.OrdinalIgnoreCase))
        {
            string jsScript = $@"
(function(){{
  var el = document.querySelector({JsonSerializer.Serialize(selector)});
  if (!el) return 'NO_ELEMENT';
  el.scrollIntoView({{block:'center'}});
  el.click();
  return 'CLICKED';
}})();";
            string? jsResult = await EvalScriptAsync(tab, jsScript, ct);
            return new { selector, ok = true, dispatched = true, result = jsResult, effect = (object?)null, mode = "js" };
        }

        return null!;
    }

    /// <summary>CDP mode: hit-test the point, and when an occluder covers the element
    /// scrollIntoView once and re-test. Returns the (possibly updated) centre, or the
    /// OCCLUDED report naming the offending element.</summary>
    private async Task<(double Cx, double Cy, object? Failure)> EnsureHittableAsync(
        BrowserTab tab, string selector, double cx, double cy, CancellationToken ct)
    {
        var devTools = await Owner.GetDevToolsAsync(tab, ct);
        var input = devTools.Input;

        // Step 1: 命中校验 →elementFromPoint 是否命中目标或其后代/祖先
        string hitCheckScript = $@"
(function(){{
  var el = document.querySelector({JsonSerializer.Serialize(selector)});
  if (!el) return JSON.stringify({{hit:false}});
  var hit = document.elementFromPoint({cx}, {cy});
  if (!hit) return JSON.stringify({{hit:false, occluder:'null'}});
  if (el === hit || el.contains(hit) || hit.contains(el))
    return JSON.stringify({{hit:true}});
  return JSON.stringify({{hit:false, occluder:hit.tagName+'.'+(hit.className||'').toString().substring(0,80)}});
}})();";
        string? hitResult = await EvalScriptAsync(tab, hitCheckScript, ct);
        var hitParsed = hitResult != null ? JsonNode.Parse(hitResult) : null;

        if (hitParsed?["hit"]?.GetValue<bool>() != true)
        {
            // 被遮挡：二次 scrollIntoView 再试
            string repositionScript = $@"
(function(){{
  var el = document.querySelector({JsonSerializer.Serialize(selector)});
  if (!el) return JSON.stringify({{ok:false}});
  el.scrollIntoView({{block:'center'}});
  var r = el.getBoundingClientRect();
  return JSON.stringify({{ok:true, cx:r.left+r.width/2, cy:r.top+r.height/2}});
}})();";
            string? repositionResult = await EvalScriptAsync(tab, repositionScript, ct);
            var reposition = repositionResult != null ? JsonNode.Parse(repositionResult) : null;
            if (reposition?["ok"]?.GetValue<bool>() == true)
            {
                cx = reposition!["cx"]!.GetValue<double>();
                cy = reposition["cy"]!.GetValue<double>();

                string recheckScript = $@"
(function(){{
  var el = document.querySelector({JsonSerializer.Serialize(selector)});
  if (!el) return JSON.stringify({{hit:false}});
  var hit = document.elementFromPoint({cx}, {cy});
  if (!hit) return JSON.stringify({{hit:false, occluder:'null'}});
  if (el === hit || el.contains(hit) || hit.contains(el))
    return JSON.stringify({{hit:true}});
  return JSON.stringify({{hit:false, occluder:hit.tagName+'.'+(hit.className||'').toString().substring(0,80)}});
}})();";
                string? recheckResult = await EvalScriptAsync(tab, recheckScript, ct);
                hitParsed = recheckResult != null ? JsonNode.Parse(recheckResult) : null;
            }

            if (hitParsed?["hit"]?.GetValue<bool>() != true)
            {
                string occluder = hitParsed?["occluder"]?.GetValue<string>() ?? "unknown";
                return (cx, cy, new { selector, ok = true, dispatched = false, effect = (object?)null, error = "OCCLUDED", occluder });
            }
        }

        return (cx, cy, null);
    }

    /// <summary>Record the page state before the click (url, focused element, body length)
    /// so the effect can be judged afterwards. Returns null when effect observation is off.</summary>
    private static async Task<string?> CapturePageStateAsync(BrowserTab tab, bool observeEffect, CancellationToken ct)
    {
        string? beforeState = null;
        if (observeEffect)
        {
            string beforeScript = @"JSON.stringify({
  url: location.href,
  activeEl: document.activeElement ? document.activeElement.tagName + '.' + (document.activeElement.className||'').toString().substring(0,50) : '',
  bodyLen: document.body ? document.body.innerHTML.length : 0
})";
            beforeState = await EvalScriptAsync(tab, beforeScript, ct);
        }

        return null;
    }

    /// <summary>Compare the pre-click page state with the state 300ms after the click and
    /// report whether the url, the focus or the DOM body actually changed.</summary>
    private static async Task<object?> ObserveClickEffectAsync(
        BrowserTab tab, string? beforeState, bool observeEffect, CancellationToken ct)
    {
        // Step 4: 效果观测
        object? effect = null;
        if (observeEffect)
        {
            await Task.Delay(300, ct);
            string afterScript = @"JSON.stringify({
  url: location.href,
  activeEl: document.activeElement ? document.activeElement.tagName + '.' + (document.activeElement.className||'').toString().substring(0,50) : '',
  bodyLen: document.body ? document.body.innerHTML.length : 0
})";
            string? afterState = await EvalScriptAsync(tab, afterScript, ct);
            if (beforeState != null && afterState != null)
            {
                var before = JsonNode.Parse(beforeState);
                var after = JsonNode.Parse(afterState);
                bool urlChanged = before?["url"]?.GetValue<string>() != after?["url"]?.GetValue<string>();
                bool focusChanged = before?["activeEl"]?.GetValue<string>() != after?["activeEl"]?.GetValue<string>();
                bool domChanged = Math.Abs((before?["bodyLen"]?.GetValue<int>() ?? 0) - (after?["bodyLen"]?.GetValue<int>() ?? 0)) > 50;
                effect = new { urlChanged, focusChanged, domChanged };
            }
        }

        return null;
    }
}
