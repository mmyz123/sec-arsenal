using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Logging;

namespace SecBrowser.Core.Agent;

/// <summary>
/// DevTools 级联域：Ant Design Cascader 的开面板、逐级匹配、CDP 点击、提交校验，
/// 以及标签级 stealth 脚本注册/撤销。
/// </summary>
internal sealed partial class DevToolsService
{
    /// <summary>C 阶层：共享状态通过组合的 AgentContext 访问，不再继承转发基类。</summary>
    private readonly AgentContext Owner;
    internal static (int Index, string Text) MatchCascaderItem(JsonArray items, string target)
    {
        string targetNorm = target.Trim().ToLower();

        int matchedIdx = -1;
        string matchedText = "";

        // 精确
        for (int i = 0; i < items.Count; i++)
        {
            string txt = items[i]?["text"]?.GetValue<string>() ?? "";
            if (txt.Trim().ToLower() == targetNorm) { matchedIdx = items[i]?["idx"]?.GetValue<int>() ?? i; matchedText = txt; break; }
        }
        // includes
        if (matchedIdx < 0)
        {
            for (int i = 0; i < items.Count; i++)
            {
                string txt = items[i]?["text"]?.GetValue<string>() ?? "";
                if (txt.Trim().ToLower().Contains(targetNorm)) { matchedIdx = items[i]?["idx"]?.GetValue<int>() ?? i; matchedText = txt; break; }
            }
        }
        // 反向 includes
        if (matchedIdx < 0)
        {
            for (int i = 0; i < items.Count; i++)
            {
                string txt = items[i]?["text"]?.GetValue<string>() ?? "";
                if (targetNorm.Contains(txt.Trim().ToLower()) && txt.Trim().Length > 0) { matchedIdx = items[i]?["idx"]?.GetValue<int>() ?? i; matchedText = txt; break; }
            }
        }
        // ?token
        if (matchedIdx < 0)
        {
            var tokens = targetNorm.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length > 0)
            {
                for (int i = 0; i < items.Count; i++)
                {
                    string txt = items[i]?["text"]?.GetValue<string>() ?? "";
                    if (txt.Trim().ToLower().Contains(tokens[0])) { matchedIdx = items[i]?["idx"]?.GetValue<int>() ?? i; matchedText = txt; break; }
                }
            }
        }

        return (matchedIdx, matchedText);
    }

    private async Task<(bool Committed, string? Value)> VerifyCascaderCommittedAsync(
        BrowserTab tab, string selJson, CancellationToken ct)
    {
        await Task.Delay(300, ct);

        string verifyScript = $@"
    (function(){{
      var el = document.querySelector({selJson});
      if (!el) return JSON.stringify({{committed:false}});
      if (el.value && el.value.trim().length > 0) return JSON.stringify({{committed:true, value:el.value.trim()}});
      var wrapper = el.closest('.ant-cascader-picker, .ant-cascader, .ant-cascader-menus')
             || (el.parentElement ? el.parentElement.closest('.ant-cascader-picker') : null);
      if (wrapper) {{
    var label = wrapper.querySelector('.ant-cascader-picker-label');
    if (label && label.textContent.trim().length > 0) return JSON.stringify({{committed:true, value:label.textContent.trim()}});
      }}
      var selItem = (el.closest('.ant-cascader-picker, .ant-select') || el.parentElement?.closest('.ant-select'))
                ?.querySelector('.ant-select-selection-item');
      if (selItem && selItem.textContent.trim().length > 0) return JSON.stringify({{committed:true, value:selItem.textContent.trim()}});
      var ph = el.getAttribute('placeholder') || '';
      if (ph.length === 0 || ph === '请选择') {{
    var displayPh = window.getComputedStyle(el).display;
    if (displayPh === 'none') return JSON.stringify({{committed:true, value:''}});
      }}
      return JSON.stringify({{committed:false, value:'', placeholder:ph}});
    }})();";

        string? verifyResult = await EvalScriptAsync(tab, verifyScript, ct);
        var verifyParsed = verifyResult != null ? JsonNode.Parse(verifyResult) : null;
        bool committed = verifyParsed?["committed"]?.GetValue<bool>() ?? false;

        return (committed, verifyParsed?["value"]?.GetValue<string>());
    }

    /// <summary>点开级联选择器：优先用 CDP 真实鼠标点击，取不到坐标时回退为 JS click。</summary>
    /// <summary>点开级联选择器：优先用 CDP 真实鼠标点击，取不到坐标时回退为 JS click。</summary>
    private async Task ClickCascaderOpenerAsync(BrowserTab tab, string selJson, CancellationToken ct)
    {
        var args = new Dictionary<string, string> { ["selector"] = selJson };

        string cdpClickScript = CascaderScripts.Render("open-coords", args);
        var cdpClickResult = await EvalScriptAsync(tab, cdpClickScript, ct).ConfigureAwait(false);
        var cdpClick = cdpClickResult != null ? JsonNode.Parse(cdpClickResult) : null;

        if (cdpClick?["ok"]?.GetValue<bool>() == true)
        {
            double cx = cdpClick!["cx"]!.GetValue<double>();
            double cy = cdpClick["cy"]!.GetValue<double>();
            await DispatchCdpClickAsync(tab, cx, cy, stepDelayMs: 30, ct).ConfigureAwait(false);
            return;
        }

        // 鍥為€€锛欽S click
        await EvalScriptAsync(tab, CascaderScripts.Render("open-js", args), ct).ConfigureAwait(false);
    }

    /// <summary>轮询等待级联面板出现（最多 2s，步长 200ms）。</summary>
    private async Task<bool> WaitCascaderPanelOpenAsync(BrowserTab tab, string selJson, CancellationToken ct)
    {
        string checkScript = CascaderScripts.Render("panel-open", new Dictionary<string, string>
        {
            ["resolveRoot"] = CascaderScripts.ResolveRoot,
            ["selector"] = selJson,
        });

        for (int retry = 0; retry < 10; retry++)
        {
            await Task.Delay(200, ct).ConfigureAwait(false);
            var checkResult = await EvalScriptAsync(tab, checkScript, ct).ConfigureAwait(false);
            var checkParsed = checkResult != null ? JsonNode.Parse(checkResult) : null;
            if (checkParsed?["open"]?.GetValue<bool>() == true)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>用 CDP 真实鼠标事件点击一个坐标（移动 → 按下 → 抬起），比 JS click 更接近真实用户。</summary>
    private async Task DispatchCdpClickAsync(BrowserTab tab, double cx, double cy, int stepDelayMs, CancellationToken ct)
    {
        var devTools = await Owner.GetDevToolsAsync(tab, ct).ConfigureAwait(false);
        var input = devTools.Input;
        await input.DispatchMouseEventAsync(CefSharp.DevTools.Input.DispatchMouseEventType.MouseMoved, cx, cy).ConfigureAwait(false);
        await Task.Delay(stepDelayMs, ct).ConfigureAwait(false);
        await input.DispatchMouseEventAsync(CefSharp.DevTools.Input.DispatchMouseEventType.MousePressed, cx, cy,
            button: CefSharp.DevTools.Input.MouseButton.Left, clickCount: 1, buttons: 1).ConfigureAwait(false);
        await Task.Delay(stepDelayMs, ct).ConfigureAwait(false);
        await input.DispatchMouseEventAsync(CefSharp.DevTools.Input.DispatchMouseEventType.MouseReleased, cx, cy,
            button: CefSharp.DevTools.Input.MouseButton.Left, clickCount: 1, buttons: 0).ConfigureAwait(false);
    }

    /// <summary>Step 1+2: open the cascader panel and wait for it to appear. One
    /// automatic retry (close, pause, click again) before giving up, so a slow first
    /// render does not fail the fill. On failure the panels are closed and the
    /// CASCADER_PANEL_NOT_OPEN result is returned.</summary>
    private async Task<bool> OpenCascaderPanelAsync(
        BrowserTab tab, string selJson, bool autoOpen, CancellationToken ct)
    {
        if (autoOpen)
        {
            await ClickCascaderOpenerAsync(tab, selJson, ct).ConfigureAwait(false);
        }

        bool panelOpen = await WaitCascaderPanelOpenAsync(tab, selJson, ct).ConfigureAwait(false);
        if (!panelOpen)
        {
            await Owner.BrowserSvc.CloseCascaderPanels(tab, ct).ConfigureAwait(false);
            await Task.Delay(300, ct).ConfigureAwait(false);
            await ClickCascaderOpenerAsync(tab, selJson, ct).ConfigureAwait(false);
            panelOpen = await WaitCascaderPanelOpenAsync(tab, selJson, ct).ConfigureAwait(false);
        }

        if (!panelOpen)
        {
            await Owner.BrowserSvc.CloseCascaderPanels(tab, ct).ConfigureAwait(false);
            return false;
        }

        return true;
    }

    /// <summary>Step 3: walk the cascader column by column. Each level renders the
    /// visible items, matches the candidate (exact, then contains, reverse-contains,
    /// first token), clicks it via real CDP mouse events with a JS-click fallback, and
    /// stops at the leaf. Extra levels beyond the candidate count keep using the last
    /// candidate so trailing columns still resolve. The clicked texts are returned so
    /// the caller can fall back to them when the control does not commit a value.</summary>
    private async Task<(bool Ok, string? Picked, string Message, List<string> Path)> MatchCascaderLevelsAsync(
        BrowserTab tab, string selJson, List<string> candidates, CancellationToken ct)
    {
        // Step 3: 逐级匹配（T4: 所有 FirstOrDefault + null 判定
        var pathClicked = new List<string>();
        int maxLevels = candidates.Count + 2;

        for (int level = 0; level < maxLevels; level++)
        {
            string listScript = CascaderScripts.Render("list", new Dictionary<string, string>
            {
                ["resolveRoot"] = CascaderScripts.ResolveRoot,
                ["selector"] = selJson,
                ["level"] = level.ToString(System.Globalization.CultureInfo.InvariantCulture),
            });

            var listResult = await EvalScriptAsync(tab, listScript, ct);
            var listParsed = listResult != null ? JsonNode.Parse(listResult) : null;
            var items = listParsed?["items"]?.AsArray();

            if (items == null || items.Count == 0)
            {
                string err = listParsed?["error"]?.GetValue<string>() ?? "";
                if (err == "PANEL_NOT_FOUND")
                {
                    await Owner.BrowserSvc.CloseCascaderPanels(tab, ct);
                    return (false, null, "CASCADER_PANEL_NOT_OPEN", pathClicked);
                }
                await Owner.BrowserSvc.CloseCascaderPanels(tab, ct);
                return (false, null, $"CASCADER_NO_ITEMS at level {level}", pathClicked);
            }

            string target = level < candidates.Count ? candidates[level] : candidates.Last();
            var (matchedIdx, matchedText) = MatchCascaderItem(items, target);

            if (matchedIdx < 0)
            {
                var available = string.Join(", ", items.Select(x => x?["text"]?.GetValue<string>() ?? ""));
                await Owner.BrowserSvc.CloseCascaderPanels(tab, ct);
                return (false, null, $"CASCADER_COLUMN_NOT_MATCHED level={level} target=\"{target}\" available=[{available}]", pathClicked);
            }

            bool isLeaf = false;
            for (int i = 0; i < items.Count; i++)
            {
                if ((items[i]?["idx"]?.GetValue<int>() ?? -1) == matchedIdx)
                {
                    isLeaf = items[i]?["isLeaf"]?.GetValue<bool>() ?? false;
                    break;
                }
            }

            // T4: →CDP 真实鼠标点击选项
            string getCoordsScript = CascaderScripts.Render("item-coords", new Dictionary<string, string>
            {
                ["resolveRoot"] = CascaderScripts.ResolveRoot,
                ["selector"] = selJson,
                ["level"] = level.ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["itemIndex"] = matchedIdx.ToString(System.Globalization.CultureInfo.InvariantCulture),
            });
            var coordsResult = await EvalScriptAsync(tab, getCoordsScript, ct);
            var coords = coordsResult != null ? JsonNode.Parse(coordsResult) : null;

            if (coords?["ok"]?.GetValue<bool>() == true)
            {
                double cx = coords!["cx"]!.GetValue<double>();
                double cy = coords["cy"]!.GetValue<double>();
                await DispatchCdpClickAsync(tab, cx, cy, stepDelayMs: 20, ct).ConfigureAwait(false);
            }
            else
            {
                // 回退: JS click
                string clickScript = CascaderScripts.Render("item-click", new Dictionary<string, string>
                {
                    ["resolveRoot"] = CascaderScripts.ResolveRoot,
                    ["selector"] = selJson,
                    ["level"] = level.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["itemIndex"] = matchedIdx.ToString(System.Globalization.CultureInfo.InvariantCulture),
                });
                await EvalScriptAsync(tab, clickScript, ct);
            }

            pathClicked.Add(matchedText);
            if (isLeaf) break;
            await Task.Delay(600, ct);
        }

        return (true, null, "", pathClicked);
    }

    internal async Task<(bool Ok, string? Picked, string Message)> FillCascaderAsync(
        BrowserTab tab, string selector, List<string> candidates, CancellationToken ct)
    {
        string selJson = JsonSerializer.Serialize(selector);
        bool autoOpen = true; // T4: 可由调用方控制

        // Step 0: 确保干净——关闭所有残留面板

        await Owner.BrowserSvc.CloseCascaderPanels(tab, ct);

        // 本控件的弹出容器由 CascaderScripts.ResolveRoot 注入（Assets/Scripts/cascader/resolve-root.js）。

        if (!await OpenCascaderPanelAsync(tab, selJson, autoOpen, ct).ConfigureAwait(false))
        {
            return (false, null, "CASCADER_PANEL_NOT_OPEN");
        }

        var (matched, _, matchError, pathClicked) =
            await MatchCascaderLevelsAsync(tab, selJson, candidates, ct).ConfigureAwait(false);
        if (!matched)
        {
            return (false, null, matchError);
        }

        var (committed, committedValue) = await VerifyCascaderCommittedAsync(tab, selJson, ct);

        if (!committed)
        {
            await Owner.BrowserSvc.CloseCascaderPanels(tab, ct);
            return (false, null, "PICKER_NOT_COMMITTED");
        }

        // 成功路径也要关面板

        await Owner.BrowserSvc.CloseCascaderPanels(tab, ct);

        return (true, committedValue ?? pathClicked.LastOrDefault() ?? "", "PICKED");
    }

    // ===== P4: Ant Design 受控组件协同 =====

    /// <summary>S10：为标签注册 Page.addScriptToEvaluateOnNewDocument（幂等，每标签一次）。
    /// CDP 调用失败则回滚标记并记日志——后续 fingerprint 仍可如实报告非 stealth 状态。</summary>
    internal async Task EnsureStealthAsync(BrowserTab tab, CancellationToken ct)
    {
        lock (Owner._stealthGate)
        {
            if (Owner._stealthTabs.Contains(tab.Id))
            {
                return;
            }

            Owner._stealthTabs.Add(tab.Id);
        }

        try
        {
            var client = await Owner.GetDevToolsAsync(tab, ct).ConfigureAwait(false);
            await client.ExecuteDevToolsMethodAsync("Page.enable", new Dictionary<string, object>())
                .WaitAsync(ct).ConfigureAwait(false);
            var resp = await client.ExecuteDevToolsMethodAsync(
                    "Page.addScriptToEvaluateOnNewDocument",
                    new Dictionary<string, object> { ["source"] = AgentScripts.Stealth })
                .WaitAsync(ct).ConfigureAwait(false);
            if (!resp.Success)
            {
                throw new InvalidOperationException("addScriptToEvaluateOnNewDocument 失败: " + resp.ResponseAsJsonString);
            }

            // 记录 script identifier，供 ClearStealthAsync 精确移除（Page.removeScriptToEvaluateOnNewDocument）
            try
            {
                using var doc = System.Text.Json.JsonDocument.Parse(resp.ResponseAsJsonString);
                if (doc.RootElement.TryGetProperty("identifier", out var idEl))
                {
                    string? sid = idEl.GetString();
                    if (!string.IsNullOrEmpty(sid))
                    {
                        lock (Owner._stealthGate)
                        {
                            Owner._stealthScriptIds[tab.Id] = sid!;
                        }
                    }
                }
            }
            catch (Exception)
            {
                // identifier 缺失时仍保留注册标记；移除将退化为仅清标记（新文档可能仍带 stealth，需重启/换标签）
            }
        }
        catch (Exception ex)
        {
            lock (Owner._stealthGate)
            {
                Owner._stealthTabs.Remove(tab.Id);
            }

            LogService.Warn($"S10 stealth 注入失败（导航继续，fingerprint 将如实反映非 stealth 状态）: {ex.Message}");
        }
    }

    /// <summary>S10：撤销标签的 stealth onNewDocument 注册（不影响已加载文档；下一次导航/刷新回 native）。
    /// 返回是否确实撤销了注册。</summary>
    internal async Task<bool> ClearStealthAsync(BrowserTab tab, CancellationToken ct)
    {
        string? sid;
        lock (Owner._stealthGate)
        {
            if (!Owner._stealthTabs.Contains(tab.Id))
            {
                return false;
            }

            Owner._stealthTabs.Remove(tab.Id);
            Owner._stealthScriptIds.TryGetValue(tab.Id, out sid);
            Owner._stealthScriptIds.Remove(tab.Id);
        }

        try
        {
            var client = await Owner.GetDevToolsAsync(tab, ct).ConfigureAwait(false);
            await client.ExecuteDevToolsMethodAsync("Page.enable", new Dictionary<string, object>())
                .WaitAsync(ct).ConfigureAwait(false);
            if (sid != null)
            {
                var resp = await client.ExecuteDevToolsMethodAsync(
                        "Page.removeScriptToEvaluateOnNewDocument",
                        new Dictionary<string, object> { ["identifier"] = sid })
                    .WaitAsync(ct).ConfigureAwait(false);
                if (!resp.Success)
                {
                    LogService.Warn("S10 removeScriptToEvaluateOnNewDocument 失败: " + resp.ResponseAsJsonString);
                    return false;
                }
            }

            return true;
        }
        catch (Exception ex)
        {
            LogService.Warn($"S10 stealth 移除失败: {ex.Message}");
            return false;
        }
    }

}
