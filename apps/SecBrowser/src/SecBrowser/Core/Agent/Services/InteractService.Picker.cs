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

    /// <summary>Parse the value argument: either a single string or an array
    /// ([first, alternatives] / Cascader multi-level path). The array form keeps every
    /// non-empty entry as a candidate and uses the first one as the plain value.</summary>
    private static (List<string> Candidates, string Value) ParsePickCandidates(JsonNode? args)
    {
    // value 支持数组 [首选 备选] / Cascader 多级路径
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

    /// <summary>Detect whether the control is a Cascader, by wrapper / element class.
    /// Cascader fills go through FillCascaderAsync, everything else through the picker
    /// algorithm.</summary>
    private async Task<bool> IsCascaderAsync(BrowserTab tab, string selJson, CancellationToken ct)
    {
        // §1: 检测是否为 Cascader，路由到 FillCascaderAsync
        string detectScript = $@"
(function(){{
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{type:'NONE'}});
  var wrap = el.closest('.ant-cascader, [class*=cascader]');
  var wrapCls = wrap ? ((wrap.className||'').toString().toLowerCase()) : '';
  var elCls = ((el.className||'').toString().toLowerCase());
  if (/(cascader)/.test(wrapCls) || /(cascader)/.test(elCls))
    return JSON.stringify({{type:'CASCADER'}});
  return JSON.stringify({{type:'OTHER'}});
}})();";
        string? detectResult = await EvalScriptAsync(tab, detectScript, ct);
        var detectParsed = detectResult != null ? JsonNode.Parse(detectResult) : null;
        string pType = detectParsed?["type"]?.GetValue<string>() ?? "OTHER";
        return pType == "CASCADER";
    }

    /// <summary>The fallback used when a picker fill fails and fallbackText is set:
    /// re-issue the fill as a plain text fill and report NON_PICKER_FALLBACK. The
    /// fill result is an anonymous object, so it is serialised and re-parsed to read
    /// ok / result.</summary>
    private async Task<object> BuildTextFallbackAsync(string selector, string value, CancellationToken ct)
    {
        var fillResult = await FillAsync(new JsonObject
        {
            ["selector"] = selector,
            ["value"] = value,
        }, ct);
        var fillJson = JsonSerializer.SerializeToNode(fillResult);
        return new
        {
            selector,
            ok = fillJson?["ok"]?.GetValue<bool>() ?? false,
            picked = (string?)null,
            result = fillJson?["result"]?.GetValue<string>(),
            warn = "NON_PICKER_FALLBACK",
        };
    }

    public async Task<object> PickAsync(JsonNode? args, CancellationToken ct)
    {
        string selector = new RpcArgs(args).RequireString("selector");
        bool fallbackText = (new RpcArgs(args).NullableBool("fallbackText") ?? (false));

        var (candidates, value) = ParsePickCandidates(args);

        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");

        string selJson = JsonSerializer.Serialize(selector);

        // §1: 检测是否为 Cascader，路由到 FillCascaderAsync
        if (await IsCascaderAsync(tab, selJson, ct).ConfigureAwait(false))
        {
            var cascaderResult = await Owner.FillCascaderAsync(tab, selector, candidates, ct);
            if (!cascaderResult.Ok && fallbackText)
            {
                return await BuildTextFallbackAsync(selector, value, ct).ConfigureAwait(false);
            }
            return new
            {
                selector,
                ok = cascaderResult.Ok,
                picked = cascaderResult.Picked,
                result = cascaderResult.Ok ? "FILLED" : cascaderResult.Message,
                warn = cascaderResult.Ok ? null : cascaderResult.Message,
            };
        }

        var result = await FillPickerAsync(tab, selector, candidates, ct);

        if (!result.Ok && fallbackText)
        {
            // 回退到文本 fill
            return await BuildTextFallbackAsync(selector, value, ct).ConfigureAwait(false);
        }

        return new
        {
            selector,
            ok = result.Ok,
            picked = result.Picked,
            result = result.Message,
            warn = result.Ok ? null : result.Message,
        };
    }

    // ===== P1+P2: Picker 检测 + 两步填写算法 =====

    /// <summary>P1: decide whether the control is a picker, by placeholder / readOnly /
    /// role=combobox / class match. A control that is not a picker is reported back so
    /// the caller can fall back to plain text filling.</summary>
    private static async Task<bool> DetectPickerAsync(BrowserTab tab, string selJson, CancellationToken ct)
    {
        // P1: 检测是否为 picker
        string detectScript = $@"
(function(){{
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{isPicker:false, reason:'NO_ELEMENT'}});
  var tag = el.tagName;
  var ph = (el.getAttribute('placeholder')||'').toLowerCase();
  var ro = el.readOnly;
  var role = el.getAttribute('role')||'';
  var cls = (el.className||'').toString().toLowerCase();
  var wrap = el.closest('[role=combobox],[class*=picker],[class*=select],[class*=combobox]');
  var isInput = tag==='INPUT'||tag==='TEXTAREA';
  if (isInput && (/(请选择|选择)/.test(ph) || ro)) return JSON.stringify({{isPicker:true, reason:'PLACEHOLDER_OR_READONLY'}});
  if (role==='combobox' || (wrap && wrap.getAttribute('role')==='combobox')) return JSON.stringify({{isPicker:true, reason:'ROLE_COMBOBOX'}});
  if (/(picker|select|combobox)/.test(cls)) return JSON.stringify({{isPicker:true, reason:'CLASS_MATCH'}});
  if (wrap && /(picker|select|combobox)/.test(wrap.className||'')) return JSON.stringify({{isPicker:true, reason:'WRAPPER_CLASS_MATCH'}});
  return JSON.stringify({{isPicker:false, reason:'NOT_DETECTED'}});
}})();";

        string? detectResult = await EvalScriptAsync(tab, detectScript, ct);
        var detectParsed = detectResult != null ? JsonNode.Parse(detectResult) : null;
        bool isPicker = detectParsed?["isPicker"]?.GetValue<bool>() ?? false;

        if (!isPicker)
        {
            return false;
        }

        return true;
    }

    /// <summary>N2: idempotence check — read the already-selected value first. When it
    /// already matches one of the candidates (either side contains the other, ignoring
    /// case) there is nothing to do, so report ALREADY_SELECTED.</summary>
    private static async Task<(bool Done, string? Picked, string Message)> CheckAlreadySelectedAsync(
        BrowserTab tab, string selJson, List<string> candidates, CancellationToken ct)
    {
        // N2: 幂等判断 先读已选中
        string alreadyScript = $@"
(function(){{
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{has:false}});
  var sel = el.closest('.ant-select');
  if (sel) {{
    var sv = sel.querySelector('.ant-select-selection-selected-value');
    if (sv && sv.textContent.trim().length > 0) return JSON.stringify({{has:true, value:sv.textContent.trim()}});
    var si = sel.querySelector('.ant-select-selection-item');
    if (si && si.textContent.trim().length > 0) return JSON.stringify({{has:true, value:si.textContent.trim()}});
  }}
  return JSON.stringify({{has:false}});
}})();";
        var alreadyParsed = JsonNode.Parse(await EvalScriptAsync(tab, alreadyScript, ct) ?? "{}");
        if (alreadyParsed?["has"]?.GetValue<bool>() == true)
        {
            string curVal = alreadyParsed?["value"]?.GetValue<string>() ?? "";
            foreach (var c in candidates)
            {
                if (curVal.Contains(c, StringComparison.OrdinalIgnoreCase) || c.Contains(curVal, StringComparison.OrdinalIgnoreCase))
                {
                    return (true, curVal, "ALREADY_SELECTED");
                }
            }
        }

        return (false, null, "");
    }

    /// <summary>R1: remote-search prefill. AntSelect loads options asynchronously, so
    /// type the first candidate into the search field, then poll (10 × 250ms = 2.5s) for
    /// this control's dropdown to contain options. Reports REMOTE_SEARCH_EMPTY on timeout.</summary>
    private static async Task<(bool Ok, string Message)> PrefillRemoteSearchAsync(
        BrowserTab tab, string selJson, string resolveDropdownJs, List<string> candidates, CancellationToken ct)
    {
        // R1: 远程搜索型 AntSelect 先把候选值写进搜索框触发异步加载
        string prefillScript = $@"
(function(){{
  {resolveDropdownJs}
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{r:'NO_ELEMENT'}});
  var sel = el.closest('.ant-select');
  if (!sel) return JSON.stringify({{r:'NOT_REMOTE'}});
  if (!el.classList.contains('ant-select-search__field')) return JSON.stringify({{r:'NOT_REMOTE'}});
        // 检查下拉当前是否为空
  var dd = resolveDropdown(el);
  if (dd) {{
    var opts = dd.querySelectorAll('.ant-select-dropdown-menu-item, .ant-select-item-option, li[role=option]');
    if (opts.length > 0) return JSON.stringify({{r:'HAS_OPTIONS', n:opts.length}});
  }}
  // 写关键字进搜索框
  var setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
  setter.call(el, {JsonSerializer.Serialize(candidates.Count > 0 ? candidates[0] : "")});
  el.dispatchEvent(new Event('input', {{bubbles:true}}));
  el.dispatchEvent(new KeyboardEvent('keyup', {{key:'a', keyCode:65, bubbles:true}}));
  return JSON.stringify({{r:'TYPED'}});
}})();";
        var prefillParsed = JsonNode.Parse(await EvalScriptAsync(tab, prefillScript, ct) ?? "{}");
        string pf = prefillParsed?["r"]?.GetValue<string>() ?? "NO_ELEMENT";

        if (pf == "TYPED")
        {
            // 轮询等待本控件下拉出现选项（最多 10×250ms = 2.5s）
            bool anyOption = false;
            for (int i = 0; i < 10; i++)
            {
                await Task.Delay(250, ct);
                string pollScript = $@"
(function(){{
  {resolveDropdownJs}
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{n:0}});
  var dd = resolveDropdown(el);
  if (!dd) return JSON.stringify({{n:0}});
  var opts = dd.querySelectorAll('.ant-select-dropdown-menu-item, .ant-select-item-option, li[role=option]');
  return JSON.stringify({{n: opts.length}});
}})();";
                var pp = JsonNode.Parse(await EvalScriptAsync(tab, pollScript, ct) ?? "{}");
                if ((pp?["n"]?.GetValue<int>() ?? 0) > 0) { anyOption = true; break; }
            }
            if (!anyOption) return (false, "REMOTE_SEARCH_EMPTY");
        }

        return (true, "");
    }

    /// <summary>P2 step 1+2: open the dropdown with a click, then poll (7 × 200ms ≈ 1.4s)
    /// until this control's own dropdown container appears with at least one option.</summary>
    private static async Task OpenAndFindContainerAsync(
        BrowserTab tab, string selJson, string resolveDropdownJs, CancellationToken ct)
    {
        // Step 1: 开下拉
        string openScript = $@"
(function(){{
  var el = document.querySelector({selJson});
  if (!el) return 'NO_ELEMENT';
  el.click();
  return 'CLICKED';
}})();";
        await EvalScriptAsync(tab, openScript, ct);
        await Task.Delay(300, ct);

        // Step 2: 等下拉容器出现（轮询最多 2s）
        string findContainerScript = $@"
(function(){{
  {resolveDropdownJs}
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{found:false}});
  var dd = resolveDropdown(el);
  if (dd) {{
    var opts = dd.querySelectorAll('.ant-select-dropdown-menu-item, .ant-select-item-option, li[role=option]');
    if (opts.length >= 1) return JSON.stringify({{found:true, count:opts.length}});
  }}
  return JSON.stringify({{found:false}});
}})();";

        for (int retry = 0; retry < 7; retry++)
        {
            var containerResult = await EvalScriptAsync(tab, findContainerScript, ct);
            var cp = containerResult != null ? JsonNode.Parse(containerResult) : null;
            if (cp?["found"]?.GetValue<bool>() == true) break;
            await Task.Delay(200, ct);
        }
    }

    /// <summary>P2 step 3: collect the options inside this control's dropdown (R2) and
    /// match them against the candidates — exact, includes, reverse-includes, then first
    /// token. On failure the visible option texts are returned so the caller can explain
    /// what was actually available.</summary>
    private static async Task<(bool Ok, string? Picked, string Options)> PickOptionAsync(
        BrowserTab tab, string selJson, string resolveDropdownJs, List<string> candidates, CancellationToken ct)
    {
        // Step 3: 取选项并匹配（R2: 限定在本控件下拉内）
        string pickScript = $@"
(function(){{
  {resolveDropdownJs}
  function norm(s){{ return (s||'').trim().toLowerCase(); }}
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{ok:false, picked:null, match:'none', options:[]}});
  var dd = resolveDropdown(el);
  if (!dd) return JSON.stringify({{ok:false, picked:null, match:'none', options:[]}});
        // R2: 只在本控件下拉内收集候选
  var cands = [];
  dd.querySelectorAll('.ant-select-dropdown-menu-item, .ant-select-item-option, li[role=option], [role=option]').forEach(function(e){{
    if (e.offsetParent && norm(e.textContent).length>0 && norm(e.textContent).length<80 && e.children.length<4)
      cands.push(e);
  }});

  var values = {JsonSerializer.Serialize(candidates)};
  for (var vi=0; vi<values.length; vi++){{
    var val = values[vi];
    var nval = norm(val);
    for (var i=0;i<cands.length;i++){{
      if (norm(cands[i].textContent)===nval) {{ cands[i].click(); return JSON.stringify({{ok:true, picked:cands[i].textContent.trim(), match:'exact'}}); }}
    }}
    for (var i=0;i<cands.length;i++){{
      if (norm(cands[i].textContent).indexOf(nval)>=0) {{ cands[i].click(); return JSON.stringify({{ok:true, picked:cands[i].textContent.trim(), match:'includes'}}); }}
    }}
    for (var i=0;i<cands.length;i++){{
      if (nval.indexOf(norm(cands[i].textContent))>=0 && norm(cands[i].textContent).length>0) {{ cands[i].click(); return JSON.stringify({{ok:true, picked:cands[i].textContent.trim(), match:'reverse_includes'}}); }}
    }}
    var tokens = nval.split(/\s+/);
    if (tokens.length>0 && tokens[0].length>0) {{
      for (var i=0;i<cands.length;i++){{
        if (norm(cands[i].textContent).indexOf(tokens[0])>=0) {{ cands[i].click(); return JSON.stringify({{ok:true, picked:cands[i].textContent.trim(), match:'first_token'}}); }}
      }}
    }}
  }}
  var optTexts = cands.map(function(e){{ return e.textContent.trim().substring(0,50); }});
  return JSON.stringify({{ok:false, picked:null, match:'none', options: optTexts}});
}})();";

        string? pickResult = await EvalScriptAsync(tab, pickScript, ct);
        var pickParsed = pickResult != null ? JsonNode.Parse(pickResult) : null;
        bool pickOk = pickParsed?["ok"]?.GetValue<bool>() ?? false;
        string? picked = pickParsed?["picked"]?.GetValue<string>();

        if (!pickOk)
        {
            // R3: 失败时扫描本控件下拉内的真实选项文本
            var optTexts = pickParsed?["options"]?.AsArray()?.Select(x => x?.GetValue<string>() ?? "").ToList() ?? new List<string>();
            string optList = optTexts.Count > 0 ? string.Join(", ", optTexts.Take(10)) : "（下拉为空）";
            return (false, null, $"OPTION_NOT_FOUND options=[{optList}]");
        }

        return (true, picked, "");
    }

    /// <summary>P2 step 4: confirm the controlled component actually committed the value.
    /// When the element still looks empty, re-check the selection item / value / selected
    /// option; a hit is PICKED_VERIFIED, a miss is PICKER_NOT_COMMITTED.</summary>
    private static async Task<(bool Ok, string? Picked, string Message)> VerifyCommitAsync(
        BrowserTab tab, string selJson, string? picked, CancellationToken ct)
    {
        // Step 4: 二次点击（受控组件可能需要）
        await Task.Delay(200, ct);
        string verifyScript = $@"
(function(){{
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{verified:false}});
  var val = el.value || el.textContent || '';
  if (val.trim().length > 0) return JSON.stringify({{verified:true, value:val.trim()}});
  var opt = document.querySelector('[role=option][aria-selected=true], [role=option].selected');
  if (opt) {{ opt.click(); return JSON.stringify({{verified:true, value:opt.textContent.trim()}}); }}
  return JSON.stringify({{verified:false}});
}})();";

        string? verifyResult = await EvalScriptAsync(tab, verifyScript, ct);
        var verifyParsed = verifyResult != null ? JsonNode.Parse(verifyResult) : null;
        bool verified = verifyParsed?["verified"]?.GetValue<bool>() ?? false;

        if (!verified)
        {
            string recheckScript = $@"
(function(){{
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{committed:false}});
  var selItem = el.closest('.ant-select')?.querySelector('.ant-select-selection-item');
  if (selItem && selItem.textContent.trim().length>0) return JSON.stringify({{committed:true, value:selItem.textContent.trim()}});
  if (el.value && el.value.trim().length>0) return JSON.stringify({{committed:true, value:el.value.trim()}});
  var sel = document.querySelector('[role=option][aria-selected=true], [role=option].selected');
  if (sel && sel.textContent.trim().length>0) return JSON.stringify({{committed:true, value:sel.textContent.trim()}});
  return JSON.stringify({{committed:false}});
}})();";
            string? recheckResult = await EvalScriptAsync(tab, recheckScript, ct);
            var recheckParsed = recheckResult != null ? JsonNode.Parse(recheckResult) : null;
            bool committed = recheckParsed?["committed"]?.GetValue<bool>() ?? false;
            if (committed)
            {
                return (true, recheckParsed?["value"]?.GetValue<string>() ?? picked, "PICKED_VERIFIED");
            }
            return (false, null, "PICKER_NOT_COMMITTED");
        }

        return (true, picked, "PICKED");
    }

    private async Task<(bool Ok, string? Picked, string Message)> FillPickerAsync(
        BrowserTab tab, string selector, List<string> candidates, CancellationToken ct)
    {
        string selJson = JsonSerializer.Serialize(selector);

        // resolveDropdownJs: 限定作用域到本控件的下拉容器（R2/R3）
        string resolveDropdownJs = @"
function resolveDropdown(el) {
  var sel = el.closest('.ant-select');
  if (sel) {
    var owns = sel.getAttribute('aria-owns');
    if (owns) {
      var dd = document.getElementById(owns);
      if (dd && dd.offsetParent) return dd;
    }
  }
  var vis = Array.from(document.querySelectorAll('.ant-select-dropdown'))
    .filter(function(d){ return d.offsetParent !== null; });
  if (vis.length === 1) return vis[0];
  return null;
}";

        if (!await DetectPickerAsync(tab, selJson, ct).ConfigureAwait(false))
        {
            return (false, null, "NOT_A_PICKER");
        }

        var (alreadyDone, alreadyPicked, alreadyMessage) = await CheckAlreadySelectedAsync(tab, selJson, candidates, ct).ConfigureAwait(false);
        if (alreadyDone)
        {
            return (true, alreadyPicked, alreadyMessage);
        }

        var (prefilled, prefillError) = await PrefillRemoteSearchAsync(tab, selJson, resolveDropdownJs, candidates, ct).ConfigureAwait(false);
        if (!prefilled)
        {
            return (false, null, prefillError);
        }

        await OpenAndFindContainerAsync(tab, selJson, resolveDropdownJs, ct).ConfigureAwait(false);

        var (pickOk, picked, pickOptions) = await PickOptionAsync(tab, selJson, resolveDropdownJs, candidates, ct).ConfigureAwait(false);
        if (!pickOk)
        {
            return (false, null, pickOptions);
        }

        return await VerifyCommitAsync(tab, selJson, picked, ct).ConfigureAwait(false);
    }

    // ===== §2: Cascader 两步填充 =====

    public async Task<object> FillRadioAsync(JsonNode? args, CancellationToken ct)
    {
        string selector = new RpcArgs(args).RequireString("selector");
        string value = new RpcArgs(args).RequireString("value");

        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        string selJson = JsonSerializer.Serialize(selector);

        // R4: 先检测 disabled + 点击 wrapper 置位
        string script = $@"
(function(){{
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{r:'NO_ELEMENT'}});
  // 检测 disabled
  if (el.disabled) return JSON.stringify({{r:'RADIO_DISABLED'}});
        // Ant Design Radio: 点击 wrapper 走真实交互
  var wrap = el.closest('.ant-radio-wrapper') || el.closest('.ant-radio');
  if (wrap || el.type==='radio') {{
    var target = wrap || el;
    target.click();
    return JSON.stringify({{r:'WRAP_CLICKED'}});
  }}
  // →Ant Radio: 直接 click
  el.click();
  return JSON.stringify({{r:'RADIO_CLICKED'}});
}})();";

        string? result = await EvalScriptAsync(tab, script, ct);
        var parsed = result != null ? JsonNode.Parse(result) : null;
        string r = parsed?["r"]?.GetValue<string>() ?? "NO_ELEMENT";

        if (r == "NO_ELEMENT")
        {
            return new { selector, ok = false, result = r };
        }
        if (r == "RADIO_DISABLED")
        {
            return new { selector, ok = false, result = r };
        }

        // R4: 等 re-render 后回读 checked
        await Task.Delay(250, ct);

        string verifyScript = $@"
(function(){{
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{ok:false, checked:false}});
  return JSON.stringify({{ok:true, checked: el.checked}});
}})();";

        string? verifyResult = await EvalScriptAsync(tab, verifyScript, ct);
        var verifyParsed = verifyResult != null ? JsonNode.Parse(verifyResult) : null;
        bool checked_ = verifyParsed?["checked"]?.GetValue<bool>() ?? false;

        if (!checked_)
        {
        // 重试一次
            await Task.Delay(200, ct);
            verifyResult = await EvalScriptAsync(tab, verifyScript, ct);
            verifyParsed = verifyResult != null ? JsonNode.Parse(verifyResult) : null;
            checked_ = verifyParsed?["checked"]?.GetValue<bool>() ?? false;
        }

        LogService.Info($"Agent 填写 Radio {selector}: checked={checked_}");
        return new { selector, ok = true, result = "RADIO_SET", isChecked = checked_, verified = checked_ };
    }

    /// <summary>Ant Radio branch: idempotent. Reports NO_ELEMENT / RADIO_DISABLED, honours
    /// "cannot uncheck", clicks the wrapper and polls the readback.</summary>
    private static async Task<object> FillRadioAsync(
        BrowserTab tab, string selector, string selJson, bool check, CancellationToken ct)
    {
            // N1: 内联处理单选，尊重 checked 语义（幂等）
            string radioRead = $@"
(function(){{
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{r:'NO_ELEMENT'}});
  if (el.disabled) return JSON.stringify({{r:'RADIO_DISABLED'}});
  return JSON.stringify({{r:'OK', checked: !!el.checked}});
}})();";
            var rr = JsonNode.Parse(await EvalScriptAsync(tab, radioRead, ct) ?? "{}");
            string rs = rr?["r"]?.GetValue<string>() ?? "NO_ELEMENT";
            if (rs == "NO_ELEMENT") return new { selector, ok = false, result = rs };
            if (rs == "RADIO_DISABLED") return new { selector, ok = false, result = rs };

            bool rcur = rr?["checked"]?.GetValue<bool>() ?? false;

            // 已一致：幂等返回
            if (rcur == check)
                return new { selector, ok = true, result = $"CHECKED:{rcur.ToString().ToLowerInvariant()}", isChecked = rcur };

        // radio 只能"选中"，checked=false 且当前为 true 时拒绝
            if (!check)
                return new { selector, ok = false, result = "RADIO_CANNOT_UNCHECK" };

            // →wrapper（真实交互）+ 轮询回读
            string radioClick = $@"
(function(){{
  var el = document.querySelector({selJson});
  var wrap = el.closest('.ant-radio-wrapper') || el.closest('.ant-radio') || el;
  wrap.click();
  return 'CLICKED';
}})();";
            await EvalScriptAsync(tab, radioClick, ct);

            bool rf = false;
            for (int i = 0; i < 5; i++)
            {
                await Task.Delay(150, ct);
                var vp = JsonNode.Parse(await EvalScriptAsync(tab, radioRead, ct) ?? "{}");
                rf = vp?["checked"]?.GetValue<bool>() ?? false;
                if (rf) break;
            }

            return new { selector, ok = rf, result = $"CHECKED:{rf.ToString().ToLowerInvariant()}", isChecked = rf };
    }

    /// <summary>Plain checkbox branch: read current state, skip when already correct, click
    /// the wrapper, poll the readback, then one retry click if still wrong.</summary>
    private static async Task<object> FillCheckboxAsync(
        BrowserTab tab, string selector, string selJson, string checkJson, bool check, CancellationToken ct)
    {
        // ===== Checkbox 逻辑（幂等版）=====
        // 1) 先读当前状态
        string readScript = $@"
(function(){{
  var el = document.querySelector({selJson});
  if(!el) return JSON.stringify({{r:'NO_ELEMENT'}});
  return JSON.stringify({{r:'OK', checked: !!el.checked}});
}})();";
        var readParsed = JsonNode.Parse(await EvalScriptAsync(tab, readScript, ct) ?? "{}");
        if (readParsed?["r"]?.GetValue<string>() == "NO_ELEMENT")
            return new { selector, ok = false, result = "NO_ELEMENT" };

        bool cur = readParsed?["checked"]?.GetValue<bool>() ?? false;

        // 2) 已一致，直接返回（幂等）
        if (cur == check)
        {
            LogService.Info($"Agent 填写 Checkbox {selector}: already {cur}, idempotent skip");
            return new { selector, ok = true, result = $"CHECKED:{cur.ToString().ToLowerInvariant()}", isChecked = cur };
        }

        // 3) 不一样就点一个
        string clickScript = $@"
(function(){{
  var el = document.querySelector({selJson});
  if(!el) return 'NO_ELEMENT';
  var wrap = el.closest('.ant-checkbox-wrapper') || el.closest('.ant-checkbox');
  if (wrap) wrap.click();
  else {{ el.checked = {checkJson}; el.dispatchEvent(new Event('change',{{bubbles:true}})); }}
  return 'CLICKED';
}})();";
        await EvalScriptAsync(tab, clickScript, ct);

        // 4) 轮询回读（最多 5×150ms），命中目标即返回
        bool finalChecked = !check;
        for (int i = 0; i < 5; i++)
        {
            await Task.Delay(150, ct);
            var vp = JsonNode.Parse(await EvalScriptAsync(tab, readScript, ct) ?? "{}");
            finalChecked = vp?["checked"]?.GetValue<bool>() ?? false;
            if (finalChecked == check) break;
        }

        // 5) 仍不为空再点一次并最终回读
        if (finalChecked != check)
        {
            await EvalScriptAsync(tab, clickScript, ct);
            await Task.Delay(300, ct);
            var fp = JsonNode.Parse(await EvalScriptAsync(tab, readScript, ct) ?? "{}");
            finalChecked = fp?["checked"]?.GetValue<bool>() ?? false;
        }

        // 6) 单一来源返回
        LogService.Info($"Agent 填写 Checkbox {selector}: target={check}, final={finalChecked}");
        return new { selector, ok = finalChecked == check, result = $"CHECKED:{finalChecked.ToString().ToLowerInvariant()}", isChecked = finalChecked };
    }

    public async Task<object> FillCheckAsync(JsonNode? args, CancellationToken ct)
    {
        string selector = new RpcArgs(args).RequireString("selector");
        bool check = (new RpcArgs(args).NullableBool("checked") ?? (true));

        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        string selJson = JsonSerializer.Serialize(selector);
        string checkJson = check.ToString().ToLower();

        // Q2: 先检测是否为 Ant Radio（受控组件），若是则走 FillRadioAsync
        string detectScript = $@"
(function(){{
  var el = document.querySelector({selJson});
  if (!el) return JSON.stringify({{type:'NONE'}});
  if (el.type === 'radio' || el.closest('.ant-radio-wrapper') || el.closest('.ant-radio'))
    return JSON.stringify({{type:'RADIO'}});
  return JSON.stringify({{type:'CHECKBOX'}});
}})();";
        string? detectResult = await EvalScriptAsync(tab, detectScript, ct);
        var detectParsed = detectResult != null ? JsonNode.Parse(detectResult) : null;
        string elType = detectParsed?["type"]?.GetValue<string>() ?? "CHECKBOX";

        if (elType == "RADIO")
        {
            return await FillRadioAsync(tab, selector, selJson, check, ct);
        }

        return await FillCheckboxAsync(tab, selector, selJson, checkJson, check, ct);
    }

    /// <summary>S10：页内探测 webdriver/stealth/canvas 标记（供 fingerprint 与导航挑战 hint 复用）。</summary>
}
