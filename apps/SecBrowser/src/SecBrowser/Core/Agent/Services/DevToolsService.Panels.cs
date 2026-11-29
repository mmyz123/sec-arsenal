using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using CefSharp;
using CefSharp.WinForms;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Logging;

namespace SecBrowser.Core.Agent;

/// <summary>
/// DevTools 面板域：dock 开关、缩放比例、面板切换、前端 CDP 求值、
/// 事件订阅与队列。截图/级联见对应 partial。
/// </summary>
internal sealed partial class DevToolsService
{
    public async Task<object> OpenDevToolsAsync(JsonNode? args, CancellationToken ct)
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

        // 兼容别名：文档参数为 side，但调用方/脚本常传 dock（同一语义）。两者都接受，side 优先。
        string? sideArg = (new RpcArgs(args).Str("side") ?? (new RpcArgs(args).Str("dock")));
        double? ratioArg = new RpcArgs(args).NullableDouble("ratio");
        int? width = new RpcArgs(args).NullableInt("width");
        if (ratioArg.HasValue && width.HasValue)
        {
            return new { ok = false, code = "PARAM_CONFLICT", hint = "ratio ?width 二选一，不可同时传" };
        }

        var st = GetDtState(tab);
        bool explicitArgs = sideArg != null || ratioArg.HasValue || width.HasValue;

        string side;
        double ratio;
        if (explicitArgs)
        {
            // 显式传参覆盖记忆；activePanel 复位（前端重开默认 Elements）
            side = sideArg ?? st.Side;
            ratio = width.HasValue
                ? Math.Clamp(width.Value / 1920.0, 0.1, 0.9)
                : Math.Clamp(ratioArg!.Value, 0.1, 0.9);
            st.ActivePanel = "elements";
        }
        else
        {
            // 无参重开：复用上次 side/ratio 记忆（P2）
            side = st.Side;
            ratio = st.Ratio;
        }
        var dock = side == "bottom" ? DockStyle.Bottom : DockStyle.Right;

        bool shown = await CefHost.Instance.RunOnCefThreadTaskAsync(() =>
        {
            tab.HostForm.ShowDevToolsDockedPanel(tab.Browser, dock, ratio);
            return Task.FromResult(tab.HostForm.IsDevToolsShown());
        }).WaitAsync(ct);
        if (!shown)
        {
            return new { ok = false, code = "DEVTOOLS_OPEN_FAILED", hint = "ShowDevToolsDockedPanel 后面板不可见（panel.Parent 为空 Show 异常，详见日 [DT]" };
        }

        st.Docked = true;
        st.Side = side;
        st.Ratio = ratio;

        // 无参重开时恢复记忆面板
        if (!explicitArgs && st.ActivePanel != "elements")
        {
            var (restored, _) = await TrySelectDevtoolsPanelAsync(tab, st.ActivePanel, ct);
            if (!restored)
            {
                st.ActivePanel = "elements";
            }
        }

        return new { ok = true, mode = "docked", side, ratio, activePanel = st.ActivePanel, tabId = tab.Id, url = tab.Address };
    }

    /// <summary>关闭 DevTools 停靠面板。</summary>
    public async Task<object> CloseDevToolsAsync(JsonNode? args, CancellationToken ct)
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

        await CefHost.Instance.RunOnCefThreadTaskAsync(() =>
        {
            tab.Browser.CloseDevTools();
            tab.HostForm.HideDevToolsPanel();
            try { tab.Browser.Focus(); } catch { /* focus is best-effort */ }
            return Task.FromResult(true);
        }).WaitAsync(ct);

        // 记忆布局（P2）：仅翻转 docked 标记，保留 side/ratio/activePanel 供无参重开恢复
        var st = GetDtState(tab);
        st.Docked = false;

        return new { ok = true, tabId = tab.Id };
    }

    /// <summary>调整已打开的 DevTools 面板比例。</summary>
    public async Task<object> DevToolsResizeAsync(JsonNode? args, CancellationToken ct)
    {
        var tab = Owner.GetTab(args);
        if (tab == null)
        {
            throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        }

        double ratio = (new RpcArgs(args).NullableDouble("ratio") ?? (0.35));
        string? side = new RpcArgs(args).Str("side");
        DockStyle? dock = side == "bottom" ? DockStyle.Bottom : side == "right" ? DockStyle.Right : null;

        try
        {
            await CefHost.Instance.RunOnCefThreadTaskAsync(() =>
            {
                tab.HostForm.ResizeDevToolsPanel(ratio, dock);
                return Task.FromResult(true);
            }).WaitAsync(ct);
        }
        catch (InvalidOperationException ex)
        {
            return new { ok = false, code = "DEVTOOLS_NOT_DOCKED", hint = ex.Message };
        }

        var st = GetDtState(tab);
        st.Ratio = tab.HostForm.LastRatio;
        st.Side = tab.HostForm.LastDock == DockStyle.Bottom ? "bottom" : "right";

        return new
        {
            ok = true,
            ratio = tab.HostForm.LastRatio,
            side = tab.HostForm.LastDock == DockStyle.Bottom ? "bottom" : "right",
            activePanel = st.ActivePanel,
            tabId = tab.Id,
        };
    }

    /// <summary>切换 dock DevTools 前端面板（P0）：在 devtools:// 前端 Runtime.evaluate 切面板。</summary>
    public async Task<object> DevToolsSelectTabAsync(JsonNode? args, CancellationToken ct)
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

        string panel = ((new RpcArgs(args).Str("panel") ?? (""))).Trim().ToLowerInvariant();
        string[] valid = { "elements", "console", "network", "sources", "application" };
        if (panel != "__diag" && !valid.Contains(panel))
        {
            return new { ok = false, code = "INVALID_PANEL", hint = $"panel 须为 {string.Join("|", valid)}，收到'{panel}'" };
        }

        var st = GetDtState(tab);
        if (!st.Docked)
        {
            return new { ok = false, code = "DEVTOOLS_NOT_DOCKED", hint = "RPC 侧 dock 标记为未打开" };
        }

        double? restoreRatio = null;
        bool okSwitch = false;
        string? lastR = null;
        try
        {
            if (st.Ratio < 0.7)
            {
                restoreRatio = st.Ratio;
                await RunDevtoolsResizeAsync(tab, 0.85, ct);
                try { await Task.Delay(500, ct); }
                catch { throw new OperationCanceledException(); }
            }
            (okSwitch, lastR) = await TrySelectDevtoolsPanelAsync(tab, panel, ct);
        }
        catch (InvalidOperationException ex)
        {
            return new { ok = false, code = "DEVTOOLS_NOT_DOCKED", hint = ex.Message };
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogService.Error("[DT] selectTab 内部异常", ex);
            return new { ok = false, code = "INTERNAL_ERROR", hint = ex.Message };
        }
        finally
        {
            if (restoreRatio != null)
            {
                try
                {
                    await RunDevtoolsResizeAsync(tab, restoreRatio.Value, CancellationToken.None);
                    st.Ratio = tab.HostForm.LastRatio;
                }
                catch { /* best-effort devtools cleanup */ }
            }
        }
        if (!okSwitch)
        {
            string code;
            string hint;
            if (lastR != null && lastR.StartsWith("unavail:", StringComparison.Ordinal))
            {
                code = "PANEL_UNAVAILABLE";
                // 清单由前端 DOM 实时回读得到，如实回显而非写死
                string have = st.PanelTabs is { Count: > 0 } ? string.Join("|", st.PanelTabs) : "<unknown>";
                hint = $"DevTools 前端当前仅含 {have} 面板，{panel} 不可用（网络请求请改用 browser.network.* 系列 RPC）";
                st.NetworkPanelAvailable = false;
            }
            else
            {
                code = lastR != null && lastR.StartsWith("miss:", StringComparison.Ordinal)
                    ? "PANEL_NOT_FOUND"
                    : "PANEL_SWITCH_FAILED";
                hint = lastR ?? "前端切面板未生效";
            }

            return new { ok = false, code, hint };
        }

        // ActivePanel 已在 TrySelectDevtoolsPanelAsync 内按 DOM 回读结果写入；此处不回写请求值，
        // 避免「请求的 panel」与「UI 真实高亮」脱节。
        return new { ok = true, activePanel = st.ActivePanel, via = lastR, tabId = tab.Id };
    }

    /// <summary>调整 DevTools dock 尺寸（null side 保持原侧边）</summary>
    private async Task RunDevtoolsResizeAsync(BrowserTab tab, double ratio, CancellationToken ct)
    {
        await CefHost.Instance.RunOnCefThreadTaskAsync(() =>
        {
            tab.HostForm.ResizeDevToolsPanel(ratio, null);
            return Task.FromResult(true);
        }).WaitAsync(ct);
    }

    /// <summary>查询 DevTools dock 状态（P1）：docked/side/ratio/activePanel</summary>
    public async Task<object> DevToolsGetStateAsync(JsonNode? args, CancellationToken ct)
    {
        var tab = Owner.GetTab(args);
        if (tab == null)
        {
            throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        }

        var st = GetDtState(tab);
        // F1: 面板状态一律实时回读前端 DOM（不得缓存旧值，否则与 UI 真实高亮脱节）。
        // 回读失败按「不可用」降级，不静默沿用上次结果。
        if (st.Docked)
        {
            try
            {
                await EnsureNetworkPanelCapabilityAsync(tab, st, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                // 探测失败不阻断 getState；能力按不可用处理
                st.NetworkPanelAvailable = false;
            }
        }

        return new
        {
            ok = true,
            docked = st.Docked,
            side = st.Side,
            ratio = st.Ratio,
            activePanel = st.ActivePanel,
            // D5: Network 子交互状态（selectRequest/selectDetailTab 后非 null）
            selectedRequest = st.SelectedRequest,
            activeDetailTab = st.ActiveDetailTab,
            // F1: Network 可用 = Network tab 存在且已选中（实时回读，无恒 false 静态路径）
            networkPanelAvailable = st.NetworkPanelAvailable ?? false,
            // F1: 面板清单，调用方可据此判断哪些主面板真实存在
            panelTabs = st.PanelTabs ?? new List<string>(),
            tabId = tab.Id,
        };
    }

    /// <summary>切面板表达式（多 fallback + 结构诊断）：API 切换可见 tab 与主文档/同源 iframe 文本 TreeWalker 点击（冒泡激活）</summary>
/// <summary>
    /// 切主面板的前端表达式：递归 shadow root 找到 .tabbed-pane-header-tab，
    /// 按 aria-label / 文本匹配目标面板，派发完整指针事件序列后回读 selected 态。
    /// 返回 ok:doc:id:&lt;panel&gt; 表示强命中（元素真实选中）；miss:no-tab / vf:not-selected 表示未命中。
    /// </summary>
    private static string BuildSelectPanelExpr(string panel)
    {
        string p = System.Text.Json.JsonSerializer.Serialize(panel?.Trim().ToLowerInvariant() ?? "elements");

        return
            "(async function(p){" +
            "function sleep(ms){return new Promise(function(res){setTimeout(res,ms);});}" +
            // 递归 shadow root 收集全部 tab 元素（面板 DOM 在 shadow 内，普通 querySelector 一律 miss）
            "function allTabs(root){var out=[];" +
            "  function rec(r){var ns=null;try{ns=r.querySelectorAll('.tabbed-pane-header-tab');}catch(e){}" +
            "  if(ns){for(var i=0;i<ns.length;i++){out.push(ns[i]);}}" +
            "  var all=null;try{all=r.querySelectorAll('*');}catch(e){}" +
            "  if(all){for(var j=0;j<all.length;j++){var s=null;try{s=all[j].shadowRoot;}catch(e){}if(s){rec(s);}}}}" +
            "  rec(root);return out;}" +
            "function vis(e){try{return !!(e&&e.getClientRects&&e.getClientRects().length);}catch(err){return false;}}" +
            "function nameOf(el){try{var a=el.getAttribute&&(el.getAttribute('aria-label')||el.getAttribute('title'));if(a)return String(a).trim().toLowerCase();}catch(e){}" +
            "  try{return String(el.textContent||'').replace(/\\*/g,'').trim().toLowerCase();}catch(e){return '';}}" +
            "function isSel(el){try{return el.getAttribute('aria-selected')==='true'||String(el.className||'').indexOf('selected')>=0;}catch(e){return false;}}" +
            // 与 F1 回读同一匹配口径：精确优先，其次双向包含（长度≥2）
            "function match(el){var n=nameOf(el);if(!n)return false;if(n===p)return true;if(n.indexOf(p)===0)return true;if(p.indexOf(n)===0&&n.length>=2)return true;return false;}" +
            "function fire(el,cx,cy){var evs=['pointerdown','mousedown','pointerup','mouseup','click'];" +
            "  for(var i=0;i<evs.length;i++){try{var ev;try{ev=new MouseEvent(evs[i],{bubbles:true,cancelable:true,view:window,clientX:cx,clientY:cy,button:0});}" +
            "    catch(e2){ev=document.createEvent('MouseEvents');ev.initMouseEvent(evs[i],true,true,window,0,0,0,cx,cy,false,false,false,false,0,null);}" +
            "    if(evs[i].indexOf('pointer')===0){try{Object.defineProperty(ev,'pointerId',{value:1});Object.defineProperty(ev,'pointerType',{value:'mouse'});}catch(e3){}}" +
            "    el.dispatchEvent(ev);}catch(e4){}}}" +
            "var tabs=allTabs(document);" +
            "if(!tabs.length)return 'miss:no-tab:'+p+'|tabs=0'; " +
            "var cand=null,sawVisible=false;" +
            "for(var i=0;i<tabs.length;i++){if(!vis(tabs[i]))continue;sawVisible=true;if(match(tabs[i])){cand=tabs[i];break;}}" +
            "if(!cand){var names=[];for(var q=0;q<tabs.length;q++){if(vis(tabs[q]))names.push(nameOf(tabs[q]));}" +
            "  return 'miss:no-such-tab:'+p+'|have='+names.join('|');}" +
            "try{var rc=cand.getBoundingClientRect();" +
            "fire(cand,rc.left+Math.max(rc.width,1)/2,rc.top+Math.max(rc.height,1)/2);}catch(e){try{cand.click();}catch(e2){}}" +
            "if(isSel(cand))return 'ok:doc:id:'+nameOf(cand);" +
            "try{cand.click();}catch(e3){}" +
            "await sleep(250);" +
            "if(isSel(cand))return 'ok:doc:id:'+nameOf(cand)+'|sel=click';" +
            // DOM 点击后回读全局选中态（可能被框架重渲染替换了元素）
            "var tabs2=allTabs(document);for(var k=0;k<tabs2.length;k++){if(isSel(tabs2[k])){var sn=nameOf(tabs2[k]);if(match(tabs2[k]))return 'ok:doc:id:'+sn+'|sel=readback';return 'vf:other-selected:'+sn;}}" +
            "return 'vf:not-selected:'+p;" +
            "})(" + p + ")";
    }

    /// <summary>切面板（带前端加载重试），diag 回传前端诊断串。</summary>
    private async Task<(bool ok, string? diag)> TrySelectDevtoolsPanelAsync(BrowserTab tab, string panel, CancellationToken ct)
    {
        var st = GetDtState(tab);
        // F1/F4：以「面板前端真实 tab 清单」判定该面板是否存在，而不是拿 Network 是否已选中当门
        // （后者语义错位：UI 停在 Elements 时 netAvail=false，会把所有非 elements 面板误判为不可用）。
        var dom = await ReadPanelDomStateAsync(tab, ct).ConfigureAwait(false);
        if (dom.Ok)
        {
            st.PanelTabs = dom.Tabs;
            if (!string.IsNullOrEmpty(dom.ActivePanel))
            {
                st.ActivePanel = NormalizePanelName(dom.ActivePanel);
            }

            bool exists = dom.Tabs.Any(t => string.Equals(t, panel, StringComparison.OrdinalIgnoreCase));
            if (!exists)
            {
                return (false, "unavail:PANEL_UNAVAILABLE|tabs=" + string.Join("|", dom.Tabs));
            }
        }
        else
        {
            // 回读失败 → 明确降级为不可用，不静默沿用旧值
            return (false, "unavail:PANEL_UNAVAILABLE|dom-read-failed:" + dom.Diag);
        }

        string? lastResult = null;
        for (int i = 0; i < 4; i++)
        {
            string? r;
            try
            {
                r = await EvalInDevtoolsFrontendAsync(tab, BuildSelectPanelExpr(panel), ct);
            }
            catch (Exception ex)
            {
                r = "ex:" + ex.Message;
            }
            if (r != null)
            {
                lastResult = r;
            }
            if (r != null && r.StartsWith("ok:", StringComparison.Ordinal))
            {
                // F1/F4：ok 之后必须以「前端 DOM 真实回读」为准；回读未生效不算成功，
                // 避免只有-panel 这类弱命中以 ok=true 蒙混过关。
                var after = await ReadPanelDomStateAsync(tab, ct).ConfigureAwait(false);
                if (after.Ok && string.Equals(NormalizePanelName(after.ActivePanel ?? ""), panel, StringComparison.OrdinalIgnoreCase))
                {
                    st.ActivePanel = NormalizePanelName(after.ActivePanel!);
                    return (true, r);
                }

                lastResult = "verify-failed:" + r + "|readback=" + (after.ActivePanel ?? "<none>") + "|" + after.Diag;
                if (i < 3)
                {
                    try { await Task.Delay(500, ct); }
                    catch { return (false, lastResult); }
                }
                else
                {
                    return (false, lastResult);
                }

                continue;
            }
            if (r != null && r.StartsWith("unavail:", StringComparison.Ordinal))
            {
                return (false, r);
            }
            if (i == 0)
            {
                LogService.Warn($"[DT] selectPanel 未生成 panel={panel} r={r ?? "<null>"}");
            }
            try { await Task.Delay(700, ct); }
            catch { return (false, lastResult); }
        }
        return (false, lastResult);
    }

    /// <summary>对 dock 用 devtools:// 前端执行 Runtime.evaluate：多 target 时倒序（新 target 优先）存活探测，逐个尝试直到 ok（防 close 后僵死 target 假成功）</summary>
    private async Task<string?> EvalInDevtoolsFrontendAsync(BrowserTab tab, string expression, CancellationToken ct)
    {
        var mainClient = await Owner.GetDevToolsAsync(tab, ct);
        string? lastR = null;
        // DevTools 前端全局 UI 是异步挂载的：attach 后立刻求值可能命中尚未初始化 UI 的上下文
        // （实测 UI 有时未就绪 → typeof UI==='undefined'），必须先确认 UI 就绪再求值，否则切面板/读状态全失败。
        for (int round = 0; round < 6; round++)
        {
            var targets = await mainClient.Target.GetTargetsAsync();
            var dtInfos = new List<CefSharp.DevTools.Target.TargetInfo>();
            foreach (var t in targets.TargetInfos)
            {
                if (t.Url != null && t.Url.StartsWith("devtools://", StringComparison.OrdinalIgnoreCase))
                {
                    dtInfos.Add(t);
                }
            }
            if (dtInfos.Count != 1)
            {
                LogService.Warn($"[DT] devtools targets({dtInfos.Count}): {string.Join(" || ", dtInfos.Select(x => x.Url))}");
            }

            if (dtInfos.Count == 0)
            {
                if (round < 5)
                {
                    try { await Task.Delay(800, ct); }
                    catch { return null; }
                    continue;
                }
                return null;
            }

            bool triedAny = false;
            for (int i = dtInfos.Count - 1; i >= 0; i--)
            {
                var dtInfo = dtInfos[i];
                // 只在前端 UI 全局就绪的 target 上求值；其余可能是未初始化的子 target（UI 未挂载）
                string? uiReady = null;
                try
                {
                    uiReady = await EvalOnceOnTargetAsync(mainClient, tab, dtInfo,
                        "typeof UI!=='undefined'?'1':'0'", TimeSpan.FromSeconds(4), ct);
                }
                catch (Exception ex)
                {
                    LogService.Warn($"[DT] devtools UI 探测失败: {dtInfo.TargetId} {ex.Message}");
                }
                if (uiReady != "1")
                {
                    LogService.Warn($"[DT] devtools target {dtInfo.TargetId} UI 未就绪，跳过");
                    continue;
                }
                triedAny = true;
                try
                {
                    var r = await EvalOnceOnTargetAsync(mainClient, tab, dtInfo, expression, TimeSpan.FromSeconds(15), ct);
                    if (r != null)
                    {
                        lastR = r;
                    }
                    if (r != null && r.StartsWith("ok:", StringComparison.Ordinal))
                    {
                        return r;
                    }
                }
                catch (Exception ex)
                {
                    LogService.Warn($"[DT] eval devtools target 失败: {ex.Message}");
                }
            }
            if (triedAny) break;
            if (round < 5)
            {
                try { await Task.Delay(800, ct); }
                catch { return lastR; }
            }
        }
        return lastR;
    }

    /// <summary>在指定 devtools target 上执行一次 Runtime.evaluate，返回字符串值。</summary>
    private async Task<string?> EvalOnceOnTargetAsync(CefSharp.DevTools.DevToolsClient mainClient, BrowserTab tab, CefSharp.DevTools.Target.TargetInfo dtInfo, string expression, TimeSpan timeout, CancellationToken ct)
    {
        var attach = await mainClient.Target.AttachToTargetAsync(dtInfo.TargetId, flatten: true);
        string? sid = attach.SessionId;
        if (string.IsNullOrEmpty(sid))
            throw new InvalidOperationException("attachToTarget 未返回 sessionId");

        try
        {
            var mainBrowser = tab.Browser.BrowserCore;
            if (mainBrowser == null)
                throw new InvalidOperationException("主浏览器 BrowserCore 为空");
            var obs = new DevtoolsRawObserver();
            string exprJson = System.Text.Json.JsonSerializer.Serialize(expression);

            CefSharp.IRegistration reg;
            int msgId;
            (reg, msgId) = await global::CefSharp.Cef.UIThreadTaskFactory.StartNew(() =>
            {
                var h = mainBrowser.GetHost();
                var r = h.AddDevToolsMessageObserver(obs);
                int id = h.GetNextDevToolsMessageId();
                string j = $"{{\"id\":{id},\"method\":\"Runtime.evaluate\",\"params\":{{\"expression\":{exprJson},\"returnByValue\":true,\"awaitPromise\":true}},\"sessionId\":\"{sid}\"}}";
                if (!h.SendDevToolsMessage(j))
                    throw new InvalidOperationException("SendDevToolsMessage 返回 false");
                return (r, id);
            }).WaitAsync(ct);

            try
            {
                string resp = await obs.WaitAsync(msgId, timeout, ct);
                using var doc = System.Text.Json.JsonDocument.Parse(resp);
                if (doc.RootElement.TryGetProperty("error", out var errEl))
                    throw new InvalidOperationException("CDP Runtime.evaluate error: " + errEl.ToString());
                if (doc.RootElement.TryGetProperty("exceptionDetails", out var exEl))
                {
                    string desc = "";
                    try
                    {
                        if (exEl.TryGetProperty("exception", out var ie) && ie.TryGetProperty("description", out var d2)) desc = d2.GetString() ?? "";
                        if (desc == "" && exEl.TryGetProperty("text", out var t2)) desc = t2.GetString() ?? "";
                    }
                    catch { /* best-effort devtools cleanup */ }
                    LogService.Warn($"[DT] evaluate exceptionDetails: {desc}");
                    return null;
                }
                if (doc.RootElement.TryGetProperty("result", out var resEl) &&
                    resEl.TryGetProperty("result", out var innerEl) &&
                    innerEl.TryGetProperty("value", out var valEl))
                {
                    return valEl.ValueKind == System.Text.Json.JsonValueKind.String
                        ? valEl.GetString()
                        : valEl.ToString();
                }
                LogService.Warn($"[DT] evaluate ?value, resp={resp.Substring(0, Math.Min(resp.Length, 500))}");
                return null;
            }
            finally
            {
                try
                {
                    await global::CefSharp.Cef.UIThreadTaskFactory.StartNew(() => { reg.Dispose(); return true; })
                        .WaitAsync(CancellationToken.None);
                }
                catch { /* best-effort devtools cleanup */ }
            }
        }
        finally
        {
            try { await mainClient.Target.DetachFromTargetAsync(sid!, null); }
            catch { /* best-effort devtools cleanup */ }
        }
    }

    /// <summary>
    /// G2：向 devtools:// 前端 target 发送任意 CDP 命令（复用 D1 的 attach + SendDevToolsMessage 通道）。
    /// 用于 Input.dispatchMouseEvent —— JS 合成的鼠标事件不会被 DevTools 的 DataGrid 消费（实测 selected 类变了但详情区不展开），
    /// 必须是浏览器输入管线的真实坐标点击。OS 级点击是明令禁止的兜底，本方法不在其列。
    /// 返回原始响应 JSON 字符串，失败返回 null。
    /// </summary>
    private async Task<string?> SendDevtoolsFrontendCommandAsync(
        BrowserTab tab, string method, string paramsJson, CancellationToken ct)
    {
        var mainClient = await Owner.GetDevToolsAsync(tab, ct);
        var targets = await mainClient.Target.GetTargetsAsync();
        var dtInfos = targets.TargetInfos
            .Where(t => t.Url != null && t.Url.StartsWith("devtools://", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (dtInfos.Count == 0)
        {
            return null;
        }

        var mainBrowser = tab.Browser.BrowserCore;
        if (mainBrowser == null)
        {
            return null;
        }

        string? last = null;
        for (int i = dtInfos.Count - 1; i >= 0; i--)
        {
            try
            {
                var attach = await mainClient.Target.AttachToTargetAsync(dtInfos[i].TargetId, flatten: true);
                string? sid = attach.SessionId;
                if (string.IsNullOrEmpty(sid))
                {
                    continue;
                }

                var obs = new DevtoolsRawObserver();
                string methodJson = System.Text.Json.JsonSerializer.Serialize(method);
                string sidJson = System.Text.Json.JsonSerializer.Serialize(sid);
                var (reg, msgId) = await global::CefSharp.Cef.UIThreadTaskFactory.StartNew(() =>
                {
                    var h = mainBrowser.GetHost();
                    var r = h.AddDevToolsMessageObserver(obs);
                    int id = h.GetNextDevToolsMessageId();
                    string j = $"{{\"id\":{id},\"method\":{methodJson},\"params\":{paramsJson},\"sessionId\":{sidJson}}}";
                    if (!h.SendDevToolsMessage(j))
                    {
                        throw new InvalidOperationException("SendDevToolsMessage 返回 false");
                    }

                    return (r, id);
                }).WaitAsync(ct);

                try
                {
                    return await obs.WaitAsync(msgId, TimeSpan.FromSeconds(10), ct);
                }
                finally
                {
                    try
                    {
                        await global::CefSharp.Cef.UIThreadTaskFactory.StartNew(() => { reg.Dispose(); return true; })
                            .WaitAsync(CancellationToken.None);
                    }
                    catch { /* best-effort devtools cleanup */ }
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                last = "err:" + ex.Message;
                LogService.Warn($"[DT] 前端 CDP {method} 失败: {ex.Message}");
            }
        }

        return last;
    }

    /// <summary>
    /// DevTools 前端真实状态回读表达式。
    /// 必须递归 shadow root（面板 DOM 在 shadow 内，普通 querySelector 一律 miss），
    /// 并回读真实选中 tab（.tabbed-pane-header-tab.selected），不再依赖 UI.panels 键。
    /// 返回 JSON：{tabs:[名称...], selected:"名称", ok:bool, err:字符串}
    /// 名称去掉 selected 标记星号并 trim。
    /// </summary>
    private static string DtCapabilityExpr()
    {
        return "(function(){try{"
               + "var out=[],sel=null;"
               + "function walk(root){"
               + "  var ns=null;try{ns=root.querySelectorAll('.tabbed-pane-header-tab');}catch(e){}"
               + "  if(ns){for(var i=0;i<ns.length;i++){var el=ns[i];var t=(el.textContent||'').replace(/\\*/g,'').trim();"
               + "    if(t&&out.indexOf(t)<0){out.push(t);}"
               + "    try{if(!sel&&el.classList&&el.classList.contains('selected')){sel=t;}}catch(e){}"
               + "  }}"
               + "  var all=null;try{all=root.querySelectorAll('*');}catch(e){}"
               + "  if(all){for(var j=0;j<all.length;j++){var s=all[j].shadowRoot;if(s){walk(s);}}}"
               + "}"
               + "walk(document);"
               + "return JSON.stringify({tabs:out,selected:sel,ok:out.length>0});"
               + "}catch(e){return JSON.stringify({tabs:[],selected:null,ok:false,err:String(e)});}})()";
    }

    /// <summary>
    /// 面板真实状态快照（activePanel / 面板清单），全部来自面板前端 DOM 回读。
    /// 回读失败时 ok=false，调用方必须降级为「不可用」，不得静默沿用旧值。
    /// </summary>
    private sealed class PanelDomState
    {
        public bool Ok { get; init; }
        public string? ActivePanel { get; init; }
        public List<string> Tabs { get; init; } = new();
        public string Diag { get; init; } = "";
    }

    /// <summary>
    /// 回读面板前端真实状态（走 D1 已实现的 sessionId 透传路径，不另建 attach 链路）。
    /// </summary>
    private async Task<PanelDomState> ReadPanelDomStateAsync(BrowserTab tab, CancellationToken ct)
    {
        string? r;
        try
        {
            r = await EvalInDevtoolsFrontendAsync(tab, DtCapabilityExpr(), ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new PanelDomState { Ok = false, Diag = "eval-failed:" + ex.Message };
        }

        if (string.IsNullOrEmpty(r) || r[0] != '{')
        {
            return new PanelDomState { Ok = false, Diag = "probe-failed:" + (r ?? "<null>") };
        }

        try
        {
            if (JsonNode.Parse(r) is not JsonObject o)
            {
                return new PanelDomState { Ok = false, Diag = "probe-bad-shape" };
            }

            var tabs = new List<string>();
            if (o["tabs"] is JsonArray ta)
            {
                foreach (var n in ta)
                {
                    if (n?.GetValue<string>() is { } s && !string.IsNullOrEmpty(s))
                    {
                        tabs.Add(s);
                    }
                }
            }

            string? selected = o["selected"]?.GetValue<string>();
            bool ok = o["ok"]?.GetValue<bool>() ?? false;
            string diag = "tabs=" + string.Join("|", tabs) + ";selected=" + (selected ?? "<none>");
            return new PanelDomState { Ok = ok, ActivePanel = selected, Tabs = tabs, Diag = diag };
        }
        catch (Exception ex)
        {
            return new PanelDomState { Ok = false, Diag = "parse-failed:" + ex.Message };
        }
    }

    /// <summary>
    /// 面板可用性判定：Network tab 存在 **且** 该 tab 已选中 才算可用。
    /// 不存在恒 false 的静态路径；每次都实时回读。
    /// </summary>
    private async Task<(bool available, string diag)> EnsureNetworkPanelCapabilityAsync(BrowserTab tab, DevToolsDockState st, CancellationToken ct)
    {
        var dom = await ReadPanelDomStateAsync(tab, ct).ConfigureAwait(false);
        bool hasNetworkTab = dom.Tabs.Contains("Network", StringComparer.OrdinalIgnoreCase);
        bool networkSelected = string.Equals(dom.ActivePanel, "Network", StringComparison.OrdinalIgnoreCase);

        // selected 同步回写到 DockState，使 getState.activePanel 与 UI 真实高亮一致
        if (dom.Ok && !string.IsNullOrEmpty(dom.ActivePanel))
        {
            st.ActivePanel = NormalizePanelName(dom.ActivePanel);
        }

        // 回读失败 → 降级为不可用（不是沿用旧缓存值）
        bool avail = dom.Ok && hasNetworkTab && networkSelected;
        string diag = dom.Ok
            ? dom.Diag + $";networkTab={hasNetworkTab};selected={networkSelected}"
            : "dom-read-failed:" + dom.Diag;

        st.NetworkPanelAvailable = avail;
        st.PanelTabs = dom.Ok ? dom.Tabs : new List<string>();
        return (avail, diag);
    }

    /// <summary>面板显示名 → 规范小写名（Elements* / Network → elements / network）。</summary>
    private static string NormalizePanelName(string raw)
    {
        return raw.Replace("*", string.Empty).Trim().ToLowerInvariant();
    }


    /// <summary>通用 CDP 透传：执行任意 DevTools 命令。</summary>

}
