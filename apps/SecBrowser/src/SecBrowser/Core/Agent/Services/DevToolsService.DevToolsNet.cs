using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using CefSharp;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Logging;

namespace SecBrowser.Core.Agent;

/// <summary>
/// D2/D3/D5：DevTools Network 面板内子交互——点开请求行（selectRequest）、切详情子标签（selectDetailTab）、
/// 状态回读（getState 增量字段）。全部建立在 EvalInDevtoolsFrontendAsync 的 sessionId 注入通道上，
/// 复用 selectTab 已验证路径：shadow root 递归 + 完整鼠标事件序列 + 回读选中态（强命中）。
/// </summary>
internal sealed partial class DevToolsService
{
    /// <summary>D2/D3/D4 共用的前端注入助手（与 selectTab 同款）：shadow root 递归查询 / 可见性 / 完整鼠标事件序列。</summary>
    private const string DtFrontendHelpers =
        "function qa(root,sel){var out=[];try{var e0=root.querySelectorAll(sel);for(var i0=0;i0<e0.length;i0++)out.push(e0[i0]);}catch(e){}" +
        "try{var a0=root.querySelectorAll('*');for(var j0=0;j0<a0.length;j0++){var s0=null;try{s0=a0[j0].shadowRoot;}catch(e){}if(s0){var sub=qa(s0,sel);for(var u=0;u<sub.length;u++)out.push(sub[u]);}}}catch(e){}" +
        "return out;}" +
        "function vis(e){try{return !!(e&&e.getClientRects&&e.getClientRects().length);}catch(err){return false;}}" +
        "function fire(tel,cx,cy){var evs=['pointerdown','mousedown','pointerup','mouseup','click'];for(var ei=0;ei<evs.length;ei++){try{var mev;try{mev=new MouseEvent(evs[ei],{bubbles:true,cancelable:true,view:window,clientX:cx,clientY:cy,button:0});}catch(ee2){mev=document.createEvent('MouseEvents');mev.initMouseEvent(evs[ei],true,true,window,0,0,0,cx,cy,false,false,false,false,0,null);}if(evs[ei].indexOf('pointer')===0){try{Object.defineProperty(mev,'pointerId',{value:1});Object.defineProperty(mev,'pointerType',{value:'mouse'});}catch(ee3){}}tel.dispatchEvent(mev);}catch(ee4){}}}";

    // ===== D2: browser.devtools.selectRequest =====


    /// <summary>
    /// H1a：Network 非当前主面板时先自动切一次（best-effort，复用 selectTab 内部路径）。
    /// Error 为 null 表示切换成功（Switched 表明是否真的发生了切换）；否则 Error 是可直接给调用方的失败响应。
    /// </summary>
    private async Task<(object? Error, bool Switched)> EnsureNetworkPanelActiveAsync(DevToolsDockState st, BrowserTab tab, CancellationToken ct)
    {
        if (string.Equals(st.ActivePanel, "network", StringComparison.OrdinalIgnoreCase))
        {
            return (null, false);
        }

        bool netOk = false;
        string? switchDiag = null;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            var (soOk, soDiag) = await TrySelectDevtoolsPanelAsync(tab, "network", ct).ConfigureAwait(false);
            if (soOk)
            {
                netOk = true;
                break;
            }

            switchDiag = soDiag;
            if (soDiag != null && soDiag.StartsWith("unavail:", StringComparison.Ordinal))
            {
                break;
            }

            try
            {
                await Task.Delay(800, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
        }

        if (netOk)
        {
            return (null, true);
        }

        if (switchDiag != null && switchDiag.StartsWith("unavail:", StringComparison.Ordinal))
        {
            return (new
            {
                ok = false,
                code = "PANEL_UNAVAILABLE",
                hint = $"DevTools 前端无 Network 面板（面板清单: {switchDiag}）；网络请求请改用 browser.network.* 系列 RPC。",
                panelTabs = st.PanelTabs ?? new List<string>(),
                tabId = tab.Id,
            }, false);
        }

        return (new
        {
            ok = false,
            code = "PANEL_NOT_ACTIVE",
            hint = $"自动切 Network 失败: {switchDiag ?? "<null>"}",
            tabId = tab.Id,
        }, false);
    }

    /// <summary>
    /// 防御：DevTools 资源类型筛选是持久化设置，可能被置成子集（如仅 Manifest）而把正常请求全部隐藏，
    /// 表现为面板「0 可见行」——这是静默误判，不是无请求。选中 Network 后强制重置为 All 并清空文本筛选，
    /// 保证后续行回读反映真实请求（不猜、不造假，只清除会误导的筛选状态）。
    /// </summary>
    private async Task ResetNetworkFilterAsync(BrowserTab tab, CancellationToken ct)
    {
        try
        {
            await EvalInDevtoolsFrontendAsync(tab, BuildResetNetworkFilterExpr(), ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            LogService.Warn($"[DT] 重置 Network 筛选失败: {ex.Message}");
        }
    }

    /// <summary>轮询等请求行出现（网络面板可能仍在加载）。超时返回 null。</summary>
    private async Task<List<JsonObject?>?> WaitForRequestRowsAsync(BrowserTab tab, int timeoutMs, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(Math.Max(timeoutMs, 4000));
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                string? geo = await EvalInDevtoolsFrontendAsync(tab, BuildRequestRowExpr(), ct).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(geo) && geo.StartsWith("{") && JsonNode.Parse(geo) is JsonObject gr && gr["status"]?.GetValue<string>() == "rows")
                {
                    var rows = gr["rows"]?.AsArray().Select(n => n as JsonObject).Where(n => n != null).ToList();
                    if (rows != null && rows.Count > 0) { return rows!; }
                }
            }
            catch (Exception ex)
            {
                LogService.Warn($"[DT] selectRequest 读行失败: {ex.Message}");
            }

            try { await Task.Delay(200, ct); }
            catch (OperationCanceledException) { throw; }
        }

        return null;
    }

    /// <summary>
    /// 计算候选目标（H1b：method 不在行 DOM，需打开详情读 Headers 校验；完整 URL 同理）。
    /// index 越界时 Targets 为 null —— 与「候选为空列表」区分，由调用方给出越界响应。
    /// </summary>
    private static (List<JsonObject?>? Targets, bool NeedFullUrl) ResolveCandidates(
        List<JsonObject?> rowList, string? url, string? method, int? index)
    {
        string ul = (url ?? "").ToLowerInvariant();
        string ml = (method ?? "").ToLowerInvariant();
        if (index != null)
        {
            int ix = index.Value;
            if (ix < 0 || ix >= rowList.Count)
            {
                return (null, false);
            }

            return (new List<JsonObject?> { rowList[ix]! }, false);
        }

        if (!string.IsNullOrEmpty(ul))
        {
            var nm = rowList.Where(r =>
                ((r?["name"]?.GetValue<string>() ?? "").ToLowerInvariant().Contains(ul) ||
                 (r?["subtitle"]?.GetValue<string>() ?? "").ToLowerInvariant().Contains(ul))).ToList();
            if (nm.Count > 0)
            {
                return (nm, false);
            }

            // 名称列未命中 → 退化为逐行打开读完整 URL 校验
            return (rowList, true);
        }

        if (!string.IsNullOrEmpty(ml))
        {
            return (rowList, false); // method 不在行 DOM，需逐行打开读 Headers 校验
        }

        return (new List<JsonObject?> { rowList[0]! }, false); // 默认 index 0
    }

    /// <summary>在请求行坐标上做一次真实鼠标点击。</summary>
    private async Task ClickRequestRowAsync(BrowserTab tab, int cx, int cy, CancellationToken ct)
    {
        string ptJson = $"{{\"type\":\"mousePressed\",\"x\":{cx},\"y\":{cy},\"button\":\"left\",\"clickCount\":1}}";
        await SendDevtoolsFrontendCommandAsync(tab, "Input.dispatchMouseEvent", ptJson, ct).ConfigureAwait(false);
        string rtJson = $"{{\"type\":\"mouseReleased\",\"x\":{cx},\"y\":{cy},\"button\":\"left\",\"clickCount\":1}}";
        await SendDevtoolsFrontendCommandAsync(tab, "Input.dispatchMouseEvent", rtJson, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// H1b 根因修复：详情区默认停在 Preview，Headers 懒渲染 → method / 完整 URL / status 仅在 Headers 激活后渲染。
    /// 始终激活 Headers 回读结构化字段（无论按 index/url/method 命中），成功后再还原 Preview（保 H1c previewRect 非 null）。
    /// </summary>
    private async Task<JsonObject> EnsureHeadersReadAsync(BrowserTab tab, JsonObject oo, CancellationToken ct)
    {
        if (string.Equals(oo["activeDetailTab"]?.GetValue<string>(), "headers", StringComparison.OrdinalIgnoreCase))
        {
            return oo;
        }

        if (await ActivateDetailTabAsync(tab, "Headers", ct).ConfigureAwait(false) is JsonObject hoo && hoo["open"]?.GetValue<bool>() == true)
        {
            return hoo;
        }

        return oo;
    }

    /// <summary>校验回读到的 method / url 是否与 match 条件相符。</summary>
    private static (bool MethodOk, bool UrlOk) ValidateRead(
        JsonObject oo, JsonObject cand, string ul, string ml, bool needFullUrl)
    {
        string? readUrl = oo["url"]?.GetValue<string>();
        string? readMethod = oo["method"]?.GetValue<string>();
        bool methodOk = string.IsNullOrEmpty(ml) || (!string.IsNullOrEmpty(readMethod) && readMethod.ToLowerInvariant() == ml);
        bool urlOk;
        if (needFullUrl)
        {
            urlOk = !string.IsNullOrEmpty(readUrl) && readUrl.ToLowerInvariant().Contains(ul);
        }
        else
        {
            urlOk = string.IsNullOrEmpty(ul)
                || (!string.IsNullOrEmpty(readUrl) && readUrl.ToLowerInvariant().Contains(ul))
                || ((cand["name"]?.GetValue<string>() ?? "").ToLowerInvariant().Contains(ul))
                || ((cand["subtitle"]?.GetValue<string>() ?? "").ToLowerInvariant().Contains(ul));
        }

        return (methodOk, urlOk);
    }

    /// <summary>
    /// 逐候选：真实坐标点击 → 等详情区 → 回读 Headers（method/url）→ 校验。
    /// 命中时 Result 为成功响应；未命中时 Result 为 null，Hint 是最后一次不匹配原因（调用方用它兜底）。
    /// </summary>
    private async Task<(object? Result, string? Hint)> ScanRequestCandidatesAsync(
        DevToolsDockState st, BrowserTab tab, List<JsonObject?> targets,
        string? url, string ml, bool needFullUrl, string? prevPanel, bool panelSwitched,
        CancellationToken ct)
    {
        string ul = (url ?? "").ToLowerInvariant();
        string? lastHint = null;
        var scanDeadline = DateTime.UtcNow.AddMilliseconds(30000);

        foreach (var cand in targets)
        {
            if (DateTime.UtcNow > scanDeadline) break;
            if (cand == null) continue;
            int cx = cand["x"]?.GetValue<int>() ?? 0;
            int cy = cand["y"]?.GetValue<int>() ?? 0;
            if (cx == 0 && cy == 0) continue;

            await ClickRequestRowAsync(tab, cx, cy, ct).ConfigureAwait(false);

            for (int wait = 0; wait < 8; wait++)
            {
                try { await Task.Delay(200, ct); }
                catch (OperationCanceledException) { throw; }

                string? openRaw = await EvalInDevtoolsFrontendAsync(tab, BuildRequestOpenedExpr(), ct).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(openRaw) && openRaw!.StartsWith("{") &&
                    JsonNode.Parse(openRaw) is JsonObject oo && (oo["open"]?.GetValue<bool>() ?? false))
                {
                    oo = await EnsureHeadersReadAsync(tab, oo, ct).ConfigureAwait(false);

                    var (methodOk, urlOk) = ValidateRead(oo, cand, ul, ml, needFullUrl);
                    if (methodOk && urlOk)
                    {
                        var hit = await BuildSelectRequestHit(st, tab, cand, oo, prevPanel, panelSwitched, ct)
                            .ConfigureAwait(false);
                        return (hit, null);
                    }

                    string? readUrl = oo["url"]?.GetValue<string>();
                    string? readMethod = oo["method"]?.GetValue<string>();
                    lastHint = $"行 '{(cand["name"]?.GetValue<string>() ?? "?")}' method={readMethod ?? "?"} url={readUrl ?? "?"} 与 match 不符";
                    break;
                }
            }
        }

        return (null, lastHint);
    }

    /// <summary>命中候选后的成功响应组装（H1a / H1c 副作用在此落地）。</summary>
    private async Task<object> BuildSelectRequestHit(
        DevToolsDockState st, BrowserTab tab, JsonObject cand, JsonObject oo,
        string? prevPanel, bool panelSwitched, CancellationToken ct)
    {
        var dtabs = new List<string>();
        if (oo["detailTabs"] is JsonArray dta)
        {
            foreach (var n in dta)
            {
                if (n?.GetValue<string>() is { } sd && !string.IsNullOrEmpty(sd)) dtabs.Add(sd);
            }
        }

        string? httpStatus = oo["status"]?.GetValue<string>();
        string? readUrl = oo["url"]?.GetValue<string>();
        string? readMethod = oo["method"]?.GetValue<string>();
        string activeTab = oo["activeDetailTab"]?.GetValue<string>() ?? "";
        // H1c：命中后还原 Preview 默认子标签，保证 debug.previewRect 非 null（G2b 读 Headers 字段由对应 RPC 自行激活）
        if (!string.Equals(activeTab, "preview", StringComparison.OrdinalIgnoreCase))
        {
            await ActivateDetailTabAsync(tab, "Preview", ct).ConfigureAwait(false);
            activeTab = "Preview";
        }

        st.SelectedRequest = readUrl;
        st.ActiveDetailTab = activeTab;

        return new
        {
            ok = true,
            // 强命中：详情区真实展开（DOM 回读到子标签），不是「点下去没报错」
            via = "ok:doc:id:network-details-view",
            // H1a：面板切换副作用显式声明
            panelSwitched,
            previousPanel = prevPanel,
            activePanel = st.ActivePanel,
            selected = new
            {
                index = cand["index"]?.GetValue<int>(),
                url = readUrl ?? (cand["subtitle"]?.GetValue<string>() ?? ""),
                method = readMethod,
                status = httpStatus,
                name = cand["name"]?.GetValue<string>() ?? "",
                statusColumn = cand["statusColumn"]?.GetValue<string>(),
                detailTabs = dtabs,
                activeDetailTab = string.IsNullOrEmpty(activeTab) ? null : activeTab,
            },
            tabId = tab.Id,
        };
    }

    public async Task<object> DevToolsSelectRequestAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        var st = GetDtState(tab);
        if (!st.Docked)
        {
            return new { ok = false, code = "DEVTOOLS_NOT_DOCKED", hint = "DevTools 未打开（先 browser.openDevTools）" };
        }

        var match = args?["match"] as JsonObject;
        string? url = match?["url"]?.GetValue<string>();
        string? method = match?["method"]?.GetValue<string>();
        int? index = match?["index"]?.GetValue<int>();
        if (string.IsNullOrEmpty(url) && string.IsNullOrEmpty(method) && index == null)
        {
            return new { ok = false, code = "INVALID_MATCH", hint = "match.url / match.method / match.index 三者至少给一个" };
        }

        int timeoutMs = Math.Clamp((new RpcArgs(args).NullableInt("timeoutMs") ?? (1500)), 200, 15000);

        // H1a：记录面板切换副作用（Plan A —— 保留自动切换能力，但返回值显式声明，调用方无需再查 getState）
        string? prevPanel = st.ActivePanel;
        var (panelErr, panelSwitched) = await EnsureNetworkPanelActiveAsync(st, tab, ct).ConfigureAwait(false);
        if (panelErr != null)
        {
            return panelErr;
        }

        await ResetNetworkFilterAsync(tab, ct).ConfigureAwait(false);

        var rowList = await WaitForRequestRowsAsync(tab, timeoutMs, ct).ConfigureAwait(false);
        if (rowList == null || rowList.Count == 0)
        {
            return new { ok = false, code = "REQUEST_ROW_NOT_FOUND", hint = "Network 面板无可见请求行（仍在加载或无请求）", tabId = tab.Id };
        }

        // 计算候选目标（H1b：method 不在行 DOM，需打开详情读 Headers 校验；完整 URL 同理）
        var (targets, needFullUrl) = ResolveCandidates(rowList, url, method, index);
        if (targets == null)
        {
            return new { ok = false, code = "REQUEST_ROW_NOT_FOUND", hint = $"index 超出范围：当前可见请求行 {rowList.Count} 条（虚拟滚动只暴露已渲染行）", tabId = tab.Id };
        }

        // 逐候选：真实坐标点击 → 等详情区 → 回读 Headers（method/url）→ 校验
        var (hit, lastHint) = await ScanRequestCandidatesAsync(
            st, tab, targets, url, (method ?? "").ToLowerInvariant(), needFullUrl,
            prevPanel, panelSwitched, ct).ConfigureAwait(false);
        if (hit != null)
        {
            return hit;
        }

        return new
        {
            ok = false,
            code = "REQUEST_ROW_NOT_FOUND",
            hint = lastHint ?? (needFullUrl
                ? $"url '{url}' 在名称列与完整 URL 中均未命中"
                : string.IsNullOrEmpty(method) ? "无候选请求行匹配" : $"列表内无 method={method} 的请求"),
            tabId = tab.Id,
        };
    }

    /// <summary>
    /// G2a：请求行定位表达式 —— 只负责「找到行 + 回读可点击坐标 + 回读列字段」，不做点击。
    /// 返回 JSON：{status:'located'|'not_found'|'ambiguous', index, x, y, visible, rowText,
    ///              name, status, previews, count, candidates}
    ///
    /// 选择器来源（本轮实测，非推测）：DevTools Network 请求行真实 class 为
    /// `tr.data-grid-data-grid-node`（列类名 name-column/status-column/type-column/
    /// initiator-column/size-column/time-column）。旧实现的 5 种猜法（.request-item /
    /// .network-item-row / [data-url] / .table-row / tbody tr）全部落空即源于此。
    /// 表头行（无该 class）与 filler 行（data-grid-filler-row）均需排除。
    /// </summary>
    /// <summary>
    /// G2a/H1b：请求行枚举表达式 —— 只负责「列出所有可见请求行 + 各自可点击坐标 + name/subtitle/statusColumn」，不做匹配。
    /// 匹配（url/method）改在 C# 侧完成：行 DOM 不含 method（无 method-column、无 data-url、无 aria-label，
    /// 实测 hasDataGridNode=false），method 与完整 URL 只能打开详情后从 Headers 区读到。故 JS 仅返回行清单供 C# 逐候选点击校验。
    /// 返回 JSON：{status:'rows', visible:N, rows:[{index,x,y,name,subtitle,statusColumn}]}
    /// 选择器来源（实测非推测）：tr.data-grid-data-grid-node（排除 filler），name-column / network-cell-subtitle / status-column。
    /// </summary>
    private static string BuildRequestRowExpr()
    {
        return "(function(){" + DtFrontendHelpers +
            "function text(e){return (e.textContent||'').replace(/\\s+/g,' ').trim();}" +
            "function rows(){var trs=qa(document,'tr');var out=[];" +
            "for(var i=0;i<trs.length;i++){var t=trs[i];var c=String(t.className||'');" +
            "if(c.indexOf('data-grid-data-grid-node')<0)continue;" +
            "if(c.indexOf('filler')>=0)continue;" +
            "if(!vis(t))continue;out.push(t);}" +
            "out.sort(function(a,b){var ra=a.getBoundingClientRect(),rb=b.getBoundingClientRect();return ra.top-rb.top||ra.left-rb.left;});" +
            "return out;}" +
            "function cell(t,cls){try{var e=t.querySelector(cls);return e?(e.textContent||'').replace(/\\s+/g,' ').trim():'';}catch(e){return '';}}" +
            "var rv=rows();var out=[];" +
            "for(var i=0;i<rv.length;i++){var r=null;try{r=rv[i].getBoundingClientRect();}catch(e){}" +
            "out.push({index:i," +
            "x:r?Math.round(r.left+Math.min(Math.max(r.width,1)/2,80)):null," +
            "y:r?Math.round(r.top+r.height/2):null," +
            "name:cell(rv[i],'.name-column')," +
            "subtitle:cell(rv[i],'.network-cell-subtitle')," +
            "statusColumn:cell(rv[i],'.status-column')});}" +
            "return JSON.stringify({status:'rows',visible:rv.length,rows:out});})()";
    }

    /// <summary>
    /// 重置 Network 面板筛选为全量：资源类型筛选置 {'All':true}、清空文本筛选、关反转。
    /// 该筛选是 DevTools 持久化设置，若残留为子集（如仅 Manifest）会把正常请求全部隐藏，
    /// 导致行回读为 0（静默误判）。此处只恢复默认可见性，不改动任何请求数据。
    /// </summary>
    private static string BuildResetNetworkFilterExpr()
    {
        return "(function(){" +
            "try{var p=(typeof UI!=='undefined')?UI.panels.network:null;" +
            "  var lv=p&&p.networkLogView;if(!lv)return 'no-net-log-view';" +
            "  try{lv.networkResourceTypeFiltersSetting.set({'All':true});}catch(e){}" +
            "  try{lv.textFilterSetting.set('');}catch(e){}" +
            "  try{lv.networkInvertFilterSetting.set(false);}catch(e){}" +
            "  return 'reset';}catch(e){return 'err:'+e;}})()";
    }

    private static string BuildRequestOpenedExpr()
    {
        return "(function(){" + DtFrontendHelpers +
            "function text(e){return (e.textContent||'').replace(/\\s+/g,' ').trim();}" +
            "function isSel(e){var c=String(e.className||'');return c.indexOf('selected')>=0||e.getAttribute('aria-selected')==='true';}" +
            "var views=qa(document,'.network-details-view');" +
            "var view=null;for(var i=0;i<views.length;i++){if(vis(views[i])){view=views[i];break;}}" +
            "var tabs=[],active=null;" +
            "if(view){var ts=qa(view,'.tabbed-pane-header-tab');" +
            "for(var j=0;j<ts.length;j++){var c=String(ts[j].className||'');" +
            "if(c.indexOf('tabbed-pane-header-tabs')>=0)continue;" +
            "if(!vis(ts[j]))continue;" +
            "var t=text(ts[j]);if(!t)continue;" +
            "if(tabs.indexOf(t)<0)tabs.push(t);" +
            "if(isSel(ts[j])&&!active)active=t;}}" +
            // Headers 明细：.row 里 .header-name 与其兄弟 .header-value 成对出现（实测）
            "var url=null,method=null,status=null;" +
            "if(view){var ns=qa(view,'.header-name');" +
            "for(var k=0;k<ns.length;k++){var n=text(ns[k]);if(!n)continue;" +
            "var pn=ns[k].parentElement;if(!pn)continue;var sib=null;" +
            "for(var c2=0;c2<pn.children.length;c2++){if(pn.children[c2]!==ns[k]){sib=pn.children[c2];break;}}" +
            "if(!sib)continue;var v=text(sib);if(!v)continue;" +
            "if(n==='Request URL'&&!url)url=v;" +
            "else if(n==='Request Method'&&!method)method=v;" +
            "else if(n==='Status Code'&&!status)status=v;}}" +
            "var selText=null;var trs=qa(document,'tr');" +
            "for(var q=0;q<trs.length;q++){var cn=String(trs[q].className||'');" +
            "if(cn.indexOf('data-grid-data-grid-node')>=0&&cn.indexOf('filler')<0&&isSel(trs[q])){selText=text(trs[q]).slice(0,200);break;}}" +
            "return JSON.stringify({open:!!(view&&tabs.length>0),detailTabs:tabs,activeDetailTab:active," +
            "url:url,method:method,status:status,selText:selText});})()";
    }

    /// <summary>H1b/H1c 共用：经 BuildDetailTabExpr 定位 + CDP 真实点击激活指定详情子标签，回读并等待其成为 active。
    /// 返回激活后的 BuildRequestOpenedExpr 结果（含 method/url/activeDetailTab）；失败或超时返回 null，绝不抛异常中断主流程。</summary>
    private async Task<JsonObject?> ActivateDetailTabAsync(BrowserTab tab, string name, CancellationToken ct)
    {
        try
        {
            string? loc = await EvalInDevtoolsFrontendAsync(tab, BuildDetailTabExpr(name), ct).ConfigureAwait(false);
            JsonObject? hd = (loc != null && loc.StartsWith("{")) ? JsonNode.Parse(loc) as JsonObject : null;
            if (hd == null || hd["status"]?.GetValue<string>() != "located")
            {
                return null;
            }

            int x = hd["x"]?.GetValue<int>() ?? 0;
            int y = hd["y"]?.GetValue<int>() ?? 0;
            if (x == 0 && y == 0) return null;

            string pt = $"{{\"type\":\"mousePressed\",\"x\":{x},\"y\":{y},\"button\":\"left\",\"clickCount\":1}}";
            await SendDevtoolsFrontendCommandAsync(tab, "Input.dispatchMouseEvent", pt, ct).ConfigureAwait(false);
            string rt = $"{{\"type\":\"mouseReleased\",\"x\":{x},\"y\":{y},\"button\":\"left\",\"clickCount\":1}}";
            await SendDevtoolsFrontendCommandAsync(tab, "Input.dispatchMouseEvent", rt, ct).ConfigureAwait(false);

            for (int w = 0; w < 6; w++)
            {
                try { await Task.Delay(200, ct); }
                catch (OperationCanceledException) { throw; }

                string? back = await EvalInDevtoolsFrontendAsync(tab, BuildRequestOpenedExpr(), ct).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(back) && back!.StartsWith("{") &&
                    JsonNode.Parse(back) is JsonObject bo && bo["open"]?.GetValue<bool>() == true &&
                    string.Equals(bo["activeDetailTab"]?.GetValue<string>(), name, StringComparison.OrdinalIgnoreCase))
                {
                    return bo;
                }
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            LogService.Warn($"[DT] ActivateDetailTab({name}) 失败: {ex.Message}");
        }

        return null;
    }

    // ===== D3: browser.devtools.selectDetailTab =====

    /// <summary>
    /// D3：在 DevTools 前端里定位详情子标签坐标并回读 —— 只定位 + 回读，不点击。
    /// 定位失败（注入无响应）返回 null，由调用方转为 INTERNAL_ERROR。
    /// </summary>
    private async Task<JsonObject?> EvalDetailTabOnceAsync(BrowserTab tab, string name, CancellationToken ct)
    {
        string? resp = null;
        try
        {
            resp = await EvalInDevtoolsFrontendAsync(tab, BuildDetailTabExpr(name), ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            LogService.Warn($"[DT] selectDetailTab 定位失败: {ex.Message}");
        }

        if (!string.IsNullOrEmpty(resp) && resp!.StartsWith("{") && JsonNode.Parse(resp) is JsonObject o)
        {
            return o;
        }

        return null;
    }

    /// <summary>
    /// D3：点击已定位的子标签坐标，然后回读真实 activeDetailTab（不靠「点下去没报错」判定）。
    /// 回读不到选中态时返回 null，由调用方转为 DETAIL_TAB_SWITCH_FAILED。
    /// </summary>
    private async Task<string?> ClickDetailTabAsync(BrowserTab tab, int x, int y, string target, CancellationToken ct)
    {
        // 真实坐标点击走浏览器输入管线
        string ptJson = $"{{\"type\":\"mousePressed\",\"x\":{x},\"y\":{y},\"button\":\"left\",\"clickCount\":1}}";
        await SendDevtoolsFrontendCommandAsync(tab, "Input.dispatchMouseEvent", ptJson, ct)
            .ConfigureAwait(false);
        string rtJson = $"{{\"type\":\"mouseReleased\",\"x\":{x},\"y\":{y},\"button\":\"left\",\"clickCount\":1}}";
        await SendDevtoolsFrontendCommandAsync(tab, "Input.dispatchMouseEvent", rtJson, ct)
            .ConfigureAwait(false);

        for (int wait = 0; wait < 6; wait++)
        {
            try { await Task.Delay(200, ct); }
            catch (OperationCanceledException) { throw; }

            string? back = await EvalInDevtoolsFrontendAsync(tab, BuildRequestOpenedExpr(), ct)
                .ConfigureAwait(false);
            if (!string.IsNullOrEmpty(back) && back!.StartsWith("{") &&
                JsonNode.Parse(back) is JsonObject bo &&
                !string.IsNullOrEmpty(bo["activeDetailTab"]?.GetValue<string>()))
            {
                string activeTab = bo["activeDetailTab"]!.GetValue<string>();
                if (string.Equals(activeTab, target, StringComparison.OrdinalIgnoreCase))
                {
                    return activeTab;
                }
            }
        }

        return null;
    }

    /// <summary>
    /// D3：按定位结果状态分派 —— located 走点击+回读，其余状态直接返回对应的不可/未知响应。
    /// </summary>
    private async Task<object> ResolveDetailTabResultAsync(DevToolsDockState st, BrowserTab tab, JsonObject resp, string name, CancellationToken ct)
    {
        switch (resp["status"]?.GetValue<string>() ?? "")
        {
            case "located":
            {
                int x = resp["x"]?.GetValue<int>() ?? 0;
                int y = resp["y"]?.GetValue<int>() ?? 0;
                string target = resp["name"]?.GetValue<string>() ?? name;

                string? activeTab = await ClickDetailTabAsync(tab, x, y, target, ct).ConfigureAwait(false);
                if (activeTab == null)
                {
                    return new
                    {
                        ok = false,
                        code = "DETAIL_TAB_SWITCH_FAILED",
                        hint = $"已点击子标签 '{target}'，但回读不到选中态（面板可能过窄或被遮挡，可调大 ratio 后重试）",
                        tabId = tab.Id,
                    };
                }

                st.ActiveDetailTab = activeTab;
                return new
                {
                    ok = true,
                    // 强命中：DOM 回读到该子标签真实 selected
                    via = "ok:doc:id:detail-tab:" + activeTab,
                    activeTab,
                    requested = target,
                    tabId = tab.Id,
                };
            }

            case "no_request":
                return new
                {
                    ok = false,
                    code = "NO_REQUEST_SELECTED",
                    hint = "Network 面板没有选中请求行，详情区不存在——先 browser.devtools.selectRequest",
                    tabId = tab.Id,
                };

            case "no_detail_tabs":
                return new
                {
                    ok = false,
                    code = "DETAIL_TAB_UNAVAILABLE",
                    hint = "详情区已存在但没有渲染出子标签（本版本前端可能不支持请求详情视图）",
                    available = resp["available"]?.AsArray().Select(n => n?.GetValue<string>() ?? "").ToList()
                                ?? new List<string>(),
                    tabId = tab.Id,
                };

            default:
            {
                var available = resp["available"]?.AsArray().Select(n => n?.GetValue<string>() ?? "").ToList()
                                ?? new List<string>();
                return new
                {
                    ok = false,
                    code = "DETAIL_TAB_UNKNOWN",
                    hint = $"未找到子标签 '{name}'；当前可用: {string.Join(" | ", available)}（以 DOM 实际渲染为准）",
                    available,
                    activeTab = resp["activeTab"]?.GetValue<string>(),
                    tabId = tab.Id,
                };
            }
        }
    }

    public async Task<object> DevToolsSelectDetailTabAsync(JsonNode? args, CancellationToken ct)
    {
        if (!Owner._automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = Owner.GetTab(args) ?? throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        var st = GetDtState(tab);
        if (!st.Docked)
        {
            return new { ok = false, code = "DEVTOOLS_NOT_DOCKED", hint = "DevTools 未打开（先 browser.openDevTools）" };
        }

        string name = ((new RpcArgs(args).Str("name") ?? (""))).Trim();
        if (name.Length == 0)
        {
            return new { ok = false, code = "INVALID_NAME", hint = "name 必填（如 Preview/Headers/Response，大小写不敏感）" };
        }

        // 精简前端只有 Elements 面板：Network 详情子标签不存在，直接返回明确不可用（不伪装成未知错误）
        var (netAvail, _) = await EnsureNetworkPanelCapabilityAsync(tab, st, ct).ConfigureAwait(false);
        if (!netAvail)
        {
            return new
            {
                ok = false,
                code = "PANEL_UNAVAILABLE",
                hint = $"DevTools 前端无 Network 面板或 Network 未选中（面板清单: {string.Join(" | ", st.PanelTabs ?? new List<string>())}）；"
                     + "网络请求请改用 browser.network.* 系列 RPC。",
                panelTabs = st.PanelTabs ?? new List<string>(),
                tabId = tab.Id,
            };
        }

        double? restoreRatio = null;
        try
        {
            var resp = await EvalDetailTabOnceAsync(tab, name, ct).ConfigureAwait(false);
            if (resp == null)
            {
                return new { ok = false, code = "INTERNAL_ERROR", hint = "DevTools 前端注入无响应", tabId = tab.Id };
            }

            // 窄面板：目标子标签可能因溢出不可见而落到 unknown —— 临时调宽重试一次，完成后恢复比例
            if ((resp["status"]?.GetValue<string>() ?? "") == "unknown" && st.Ratio < 0.85)
            {
                restoreRatio = st.Ratio;
                await RunDevtoolsResizeAsync(tab, 0.85, ct).ConfigureAwait(false);
                try { await Task.Delay(500, ct); }
                catch (OperationCanceledException) { throw; }

                resp = await EvalDetailTabOnceAsync(tab, name, ct).ConfigureAwait(false);
                if (resp == null)
                {
                    return new { ok = false, code = "INTERNAL_ERROR", hint = "DevTools 前端注入无响应（调宽后）", tabId = tab.Id };
                }
            }

            return await ResolveDetailTabResultAsync(st, tab, resp, name, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            LogService.Error("[DT] selectDetailTab 内部异常", ex);
            return new { ok = false, code = "INTERNAL_ERROR", hint = ex.Message, tabId = tab.Id };
        }
        finally
        {
            if (restoreRatio != null)
            {
                try
                {
                    await RunDevtoolsResizeAsync(tab, restoreRatio.Value, CancellationToken.None).ConfigureAwait(false);
                    st.Ratio = tab.HostForm.LastRatio;
                }
                catch { /* best-effort devtools cleanup */ }
            }
        }
    }

    /// <summary>
    /// G2c：详情子标签定位表达式 —— 只定位 + 回读坐标，不点击。
    /// 返回 JSON：{status:'located'|'no_request'|'no_detail_tabs'|'unknown', name, x, y, available, active}
    ///
    /// 实测依据：详情区容器真实 class 为 `.network-details-view`，其内子标签为 `.tabbed-pane-header-tab`
    /// （Headers / Preview / Response / Initiator / Timing）。
    /// 旧实现用 `mains{}` 黑名单猜主面板名，既可能漏判也可能误判；这里改为「先锁定详情区容器，再在其中找子标签」。
    /// </summary>
    private static string BuildDetailTabExpr(string name)
    {
        string nameJson = System.Text.Json.JsonSerializer.Serialize(name);
        return "(function(){" + DtFrontendHelpers +
            "var want=" + nameJson + ".trim().toLowerCase();" +
            "function text(e){return (e.textContent||'').replace(/\\s+/g,' ').trim();}" +
            "function isSel(e){var c=String(e.className||'');return c.indexOf('selected')>=0||e.getAttribute('aria-selected')==='true';}" +
            // 先确认是否有选中请求行（没有行 = 没选中请求，而不是「子标签未知」）
            "var trs=qa(document,'tr'),hasSel=false;" +
            "for(var i=0;i<trs.length;i++){var c=String(trs[i].className||'');" +
            "if(c.indexOf('data-grid-data-grid-node')>=0&&c.indexOf('filler')<0&&isSel(trs[i])){hasSel=true;break;}}" +
            "var views=qa(document,'.network-details-view');" +
            "var view=null;for(var v=0;v<views.length;v++){if(vis(views[v])){view=views[v];break;}}" +
            "if(!view){return JSON.stringify(hasSel?{status:'no_detail_tabs'}:{status:'no_request'});}" +
            "var ts=qa(view,'.tabbed-pane-header-tab');" +
            "var avail=[],active=null,items=[];" +
            "for(var j=0;j<ts.length;j++){var tc=String(ts[j].className||'');" +
            "if(tc.indexOf('tabbed-pane-header-tabs')>=0)continue;" +
            "if(!vis(ts[j]))continue;" +
            "var t=text(ts[j]);if(!t)continue;" +
            "if(avail.indexOf(t)<0)avail.push(t);" +
            "if(isSel(ts[j])&&!active)active=t;" +
            "items.push({t:t,el:ts[j]});}" +
            "if(!items.length){return JSON.stringify({status:'no_detail_tabs',available:avail});}" +
            "var tgt=null;" +
            "for(var k=0;k<items.length;k++){if(items[k].t.toLowerCase()===want){tgt=items[k];break;}}" +
            "if(!tgt){for(var m=0;m<items.length;m++){if(items[m].t.toLowerCase().indexOf(want)>=0){tgt=items[m];break;}}}" +
            "if(!tgt){return JSON.stringify({status:'unknown',available:avail,activeTab:active});}" +
            "var r=null;try{r=tgt.el.getBoundingClientRect();}catch(e){}" +
            "return JSON.stringify({status:'located',name:tgt.t,x:r?Math.round(r.left+Math.max(r.width,1)/2):null," +
            "y:r?Math.round(r.top+r.height/2):null,available:avail,activeTab:active});})()";
    }

    // ===== D4: Network 面板几何（withDevTools 截图 debug 字段原料） =====

    /// <summary>D4: 取选中请求行 / 详情区 / Preview 内容区的 rect（DevTools 前端 CSS 坐标）。
    /// 取不到一律 null，绝不因坐标失败中断截图。</summary>
    private static string BuildNetworkGeometryExpr()
    {
        return "(function(){" + DtFrontendHelpers +
            "function rectOf(e){try{var r=e.getBoundingClientRect();return [Math.round(r.left),Math.round(r.top),Math.round(r.width),Math.round(r.height)];}catch(e){return null;}}" +
            "function firstVisible(els){for(var i=0;i<els.length;i++){if(vis(els[i]))return els[i];}return null;}" +
            "function text(e){return (e.textContent||'').replace(/\\s+/g,' ').trim();}" +
            "function isSel(e){var c=String(e.className||'');return c.indexOf('selected')>=0||e.getAttribute('aria-selected')==='true';}" +
            "var out={cssW:(document.documentElement&&document.documentElement.clientWidth)||0,request:null,detail:null,preview:null};" +
            "var selRow=firstVisible(qa(document,'.data-grid-data-grid-node.selected'));" +
            "if(selRow)out.request=rectOf(selRow);" +
            "var itemView=firstVisible(qa(document,'.network-details-view'));" +
            "if(itemView){out.detail=rectOf(itemView);" +
            "var tabs=qa(itemView,'[role=tab],[class*=tabbed-pane-header-tab]');" +
            "for(var i=0;i<tabs.length;i++){if(vis(tabs[i])&&isSel(tabs[i])){out.previewActive=text(tabs[i]).toLowerCase().indexOf('preview')>=0;break;}}" +
            "if(out.previewActive){var pf=firstVisible(qa(itemView,'.html-preview-frame'));" +
            "if(pf){out.preview=rectOf(pf);}else{var contents=qa(itemView,'.tabbed-pane-content');" +
            "for(var j=0;j<contents.length;j++){var best=null,ba=0;var kids=contents[j].children;" +
            "for(var k=0;k<kids.length;k++){if(vis(kids[k])){try{var r=kids[k].getBoundingClientRect();var a=r.width*r.height;if(a>ba){ba=a;best=kids[k];}}catch(e){}}}" +
            "if(best){out.preview=rectOf(best);break;}}}}}" +
            "return JSON.stringify(out);})()";
    }
}
