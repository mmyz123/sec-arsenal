using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Interop;
using SecBrowser.Core.Logging;

namespace SecBrowser.Core.Agent;

/// <summary>
/// DevTools 截图域：dock 校验、设备像素尺寸自校验、D4 几何映射、GDI 合成与面板 target 截取。
/// </summary>
internal sealed partial class DevToolsService
{
    private DevToolsDockState GetDtState(BrowserTab tab)
    {
        lock (Owner._dtStates)
        {
            if (!Owner._dtStates.TryGetValue(tab.Id, out var st))
            {
                st = new DevToolsDockState();
                Owner._dtStates[tab.Id] = st;
            }
            return st;
        }
    }
    /// <summary>
    /// withDevTools 合成截图：页面路（已有捕获结果）+ DevTools 面板路（复用 CDP Page.captureScreenshot），
    /// 纯渲染层 GDI 拼接，与窗口遮挡/最小化状态无关
    /// </summary>
    /// <summary>
    /// D4/F3 字段契约的「不可得」形态。
    /// 自校验字段（dsf/canvas/pageSrc/panelSrc）与区域字段（三个 rect）必须**同时出现**，
    /// 否则调用方无法区分「没这个字段」与「值为 null」；此处一律 null，不做猜测兜底。
    /// </summary>
    private static Dictionary<string, object?> EmptyRectDebug() => new()
    {
        ["dsf"] = null,
        ["canvas"] = null,
        ["pageSrc"] = null,
        ["panelSrc"] = null,
        ["requestRect"] = null,
        ["detailRect"] = null,
        ["previewRect"] = null,
    };

    /// <summary>Build the devtools + debug DTOs for a composed screenshot. The field
    /// names and shapes are the D4 contract with VulnShot and must stay verbatim.</summary>
    private static (object Devtools, object Debug) BuildComposedDtos(
        ComposeResult composed, double dsf, int ctlW, int ctlH, int[]? pageExp, string side)
    {
        var devtoolsDto = new
        {
            docked = true,
            side,
            panel = new[] { composed.PanelW, composed.PanelH },
            composite = new[] { composed.CompW, composed.CompH },
        };

        // D4 字段契约（secbrowser ↔ VulnShot 逐字一致）：合成图坐标系，缺失为 null
        var debugDto = new
        {
            pageSrc = new[] { composed.PageWOut, composed.PageHOut },
            panelSrc = new[] { composed.PanelWOut, composed.PanelHOut },
            dsf,
            canvas = new[] { composed.CompW, composed.CompH },
            panelCtl = new[] { ctlW, ctlH },
            viewportExp = pageExp,
            requestRect = composed.RequestRect,
            detailRect = composed.DetailRect,
            previewRect = composed.PreviewRect,
        };

        return (devtoolsDto, debugDto);
    }

    /// <summary>Wrap the composed PNG into the RPC response. In economy mode the image
    /// goes to ScreenshotStore instead of the base64 field, and the optional warn is
    /// attached when present.</summary>
    private async Task<object> BuildComposedResponseAsync(
        BrowserTab tab, ComposeResult composed, object devtoolsDto, object debugDto, CancellationToken ct)
    {
        string? warn = composed.Warn;
        byte[] finalPng = composed.Png;

        bool strip = Economy.Enabled && Economy.StripBase64;
        if (strip)
        {
            // O80: 统一走 ScreenshotStore 异步落盘
            string file = await ScreenshotStore.SaveAsync(finalPng, ct).ConfigureAwait(false);

            if (warn != null)
            {
                return new
                {
                    ok = true,
                    format = "png",
                    data = (string?)null,
                    savedPath = file,
                    url = tab.Address,
                    stripped = true,
                    fullPage = false,
                    mode = "page+devtools",
                    chrome = false,
                    devtools = devtoolsDto, debug = debugDto,
                    warn,
                };
            }

            return new
            {
                ok = true,
                format = "png",
                data = (string?)null,
                savedPath = file,
                url = tab.Address,
                stripped = true,
                fullPage = false,
                mode = "page+devtools",
                chrome = false,
                devtools = devtoolsDto, debug = debugDto,
            };
        }

        if (warn != null)
        {
            return new
            {
                ok = true,
                format = "png",
                data = Convert.ToBase64String(finalPng),
                url = tab.Address,
                fullPage = false,
                mode = "page+devtools",
                chrome = false,
                devtools = devtoolsDto, debug = debugDto,
                warn,
            };
        }

        return new
        {
            ok = true,
            format = "png",
            data = Convert.ToBase64String(finalPng),
            url = tab.Address,
            fullPage = false,
            mode = "page+devtools",
            chrome = false,
            devtools = devtoolsDto, debug = debugDto,
        };
    }

    internal async Task<object> ComposeScreenshotWithDevToolsAsync(
        BrowserTab tab,
        byte[] pagePng,
        CefSharp.DevTools.Page.Viewport? pageRetryClip,
        bool pageRetryBeyond,
        string pageMode,
        CancellationToken ct)
    {
        var dock = ValidateDevToolsDock(tab);
        if (!dock.Docked)
        {
            return new
            {
                ok = false,
                code = "DEVTOOLS_NOT_DOCKED",
                hint = dock.Hint,
                debug = EmptyRectDebug(),
            };
        }

        string side = dock.Side;

        // ---- 页面路：空白检测，fromSurface:false 降级重试一次 ----
        var page = await CapturePageWithFallbackAsync(tab, pagePng, pageRetryClip, pageRetryBeyond, ct).ConfigureAwait(false);
        if (page.Bytes == null)
        {
            return page.Failure!;
        }
        pagePng = page.Bytes;

        // ---- DevTools 路：宿主控件 BrowserCore 恒空（devtools 为外置 native popup），
        //      改走主浏览器 CDP：Target.getTargets → devtools:// target → attachToTarget →
        //      sessioned Page.captureScreenshot（SendDevToolsMessage 手写带 sessionId 的消息）----
        var panel = await CapturePanelWithFallbackAsync(tab, ct).ConfigureAwait(false);
        if (panel.Bytes == null)
        {
            return panel.Failure!;
        }
        byte[] dtPng = panel.Bytes;

        // ---- 设备像素基准自校验（dsf=DeviceDpi/96；WinForms ClientSize 为设备像素，FixDevToolsNativeSize）----
        var panelCtl = tab.HostForm.DevToolsPanel!; // 已通过 ValidateDevToolsDock 校验
        double dsf = panelCtl.DeviceDpi / 96.0;
        int ctlW = panelCtl.ClientSize.Width;
        int ctlH = panelCtl.ClientSize.Height;

        // 页面期望尺寸（CSS×dsf）：viewport → Layout.getViewportSize；clip/selector → clip 尺寸；fullPage 跳过
        int[]? pageExp = await ComputeExpectedSizesAsync(tab, pageMode, pageRetryClip, dsf, ct).ConfigureAwait(false);

        var composed = await ComposePanelAndPageAsync(
            tab, pagePng, dtPng, pageExp, dsf, ctlW, ctlH, side, ct).ConfigureAwait(false);

        var (devtoolsDto, debugDto) = BuildComposedDtos(composed, dsf, ctlW, ctlH, pageExp, side);

        return await BuildComposedResponseAsync(tab, composed, devtoolsDto, debugDto, ct).ConfigureAwait(false);
    }

    private readonly record struct DockCheck(bool Docked, string Side, string Hint);

    private readonly record struct PageCapture(byte[]? Bytes, object? Failure);

    private readonly record struct PanelCapture(byte[]? Bytes, object? Failure);

    private sealed record ComposeResult(
        byte[] Png,
        int PanelW,
        int PanelH,
        int CompW,
        int CompH,
        int PageWOut,
        int PageHOut,
        int PanelWOut,
        int PanelHOut,
        int[]? RequestRect,
        int[]? DetailRect,
        int[]? PreviewRect,
        string? Warn);

    /// <summary>判断 DevTools 是否已 dock 在当前 tab 的宿主窗口上（hint 仅用于诊断）。</summary>
    private static DockCheck ValidateDevToolsDock(BrowserTab tab)
    {
        var hostForm = tab.HostForm;
        var panelCtl = hostForm.DevToolsPanel;
        bool visibleOk = panelCtl != null && panelCtl.Visible; // 仅诊断：最小化/遮挡时为 false，不参与 dock 判定
        bool ownerOk = ReferenceEquals(hostForm.DevToolsOwner, tab.Browser);
        bool browserOk = hostForm.DevToolsHostControl != null;
        if (ownerOk && browserOk)
        {
            string side = hostForm.LastDock == DockStyle.Bottom ? "bottom" : "right";
            return new DockCheck(true, side, "");
        }

        string ctlInfo = "";
        try
        {
            var hostCtlProbe = hostForm.DevToolsHostControl;
            if (hostCtlProbe != null)
            {
                ctlInfo = $" ctl0={hostCtlProbe.GetType().FullName}";
            }
            else if (panelCtl != null)
            {
                ctlInfo = panelCtl.Controls.Count > 0 ? $" cnt={panelCtl.Controls.Count}" : " ctl0=none";
            }
        }
        catch { /* 跨线程读取失败仅影响诊断信息 */ }

        return new DockCheck(false, "right", $"visible={visibleOk} owner={ownerOk} browser={browserOk}{ctlInfo}");
    }

    /// <summary>页面截图空白时用 fromSurface:false 重试一次；仍白则返回失败对象。</summary>
    private async Task<PageCapture> CapturePageWithFallbackAsync(
        BrowserTab tab,
        byte[] pagePng,
        CefSharp.DevTools.Page.Viewport? pageRetryClip,
        bool pageRetryBeyond,
        CancellationToken ct)
    {
        if (!IsBlankPng(pagePng))
        {
            return new PageCapture(pagePng, null);
        }

        var pageClient = await Owner.GetDevToolsAsync(tab, ct).ConfigureAwait(false);
        var retry = await pageClient.Page.CaptureScreenshotAsync(
            format: CefSharp.DevTools.Page.CaptureScreenshotFormat.Png,
            fromSurface: false,
            captureBeyondViewport: pageRetryBeyond,
            clip: pageRetryClip).ConfigureAwait(false);
        if (retry?.Data != null && retry.Data.Length > 0 && !IsBlankPng(retry.Data))
        {
            return new PageCapture(retry.Data, null);
        }

        object failure = new
        {
            ok = false,
            code = "PAGE_CAPTURE_BLANK",
            hint = "页面截图空白（窗口被遮挡/CEF 合成器停摆时常见）；已试 fromSurface:false 仍白，可激活窗口唤醒后重试",
            debug = EmptyRectDebug(),
        };
        return new PageCapture(null, failure);
    }

    /// <summary>
    /// DevTools 面板截图：宿主控件 BrowserCore 恒空（devtools 为外置 native popup），
    /// 改走主浏览器 CDP，空白时降级 fromSurface:false 再试一次。
    /// </summary>
    private async Task<PanelCapture> CapturePanelWithFallbackAsync(BrowserTab tab, CancellationToken ct)
    {
        byte[]? dtPng;
        try
        {
            dtPng = await CaptureDevtoolsTargetPngAsync(tab, fromSurface: true, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            LogService.Error("[DT] withDevTools 面板截图通道失败", ex);
            object channelFailure = new
            {
                ok = false,
                code = "DEVTOOLS_CAPTURE_ERROR",
                hint = $"面板截图通道获取失败: {ex.Message}",
                debug = EmptyRectDebug(),
            };
            return new PanelCapture(null, channelFailure);
        }

        if (dtPng != null && dtPng.Length > 0 && !IsBlankPng(dtPng))
        {
            return new PanelCapture(dtPng, null);
        }

        byte[]? retry;
        try
        {
            retry = await CaptureDevtoolsTargetPngAsync(tab, fromSurface: false, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            LogService.Error("[DT] withDevTools 面板截图降级失败", ex);
            object retryFailure = new
            {
                ok = false,
                code = "DEVTOOLS_CAPTURE_ERROR",
                hint = $"面板截图降级失败: {ex.Message}",
                debug = EmptyRectDebug(),
            };
            return new PanelCapture(null, retryFailure);
        }

        if (retry != null && retry.Length > 0 && !IsBlankPng(retry))
        {
            return new PanelCapture(retry, null);
        }

        // F2 ②：面板侧原始截图非空却判白，说明失败点在面板侧 CDP 截图本身（非 GDI 拼接）。
        // 两段字节数一并回显，便于定位是「通道空」还是「通道有帧但全白」。
        int firstLen = dtPng?.Length ?? 0;
        int retryLen = retry?.Length ?? 0;
        bool channelEmpty = firstLen == 0 && retryLen == 0;
        string stage = channelEmpty ? "channel-empty" : "channel-all-blank";
        LogService.Warn($"[DT] withDevTools 面板截图空白 stage={stage} firstLen={firstLen} retryLen={retryLen}");
        string hint = channelEmpty
            ? "DevTools 面板截图通道未返回任何数据（面板可能未真正显示）；可 close 后重新 openDevTools 再试"
            : "DevTools 面板截图通道返回了数据但判定为空白（面板被遮挡/渲染停摆时常见）；已尝试 fromSurface:false 仍白，可激活窗口唤醒后重试";
        object blankFailure = new
        {
            ok = false,
            code = "DEVTOOLS_CAPTURE_BLANK",
            hint,
            debug = EmptyRectDebug(),
            captureStage = stage,
            firstBytes = firstLen,
            retryBytes = retryLen,
        };
        return new PanelCapture(null, blankFailure);
    }

    /// <summary>
    /// 页面期望尺寸（CSS×dsf）：viewport → Layout.getViewportSize；clip/selector → clip 尺寸；fullPage 跳过。
    /// </summary>
    private async Task<int[]?> ComputeExpectedSizesAsync(
        BrowserTab tab,
        string pageMode,
        CefSharp.DevTools.Page.Viewport? pageRetryClip,
        double dsf,
        CancellationToken ct)
    {
        if (pageMode == "viewport")
        {
            try
            {
                var pageClient = await Owner.GetDevToolsAsync(tab, ct).ConfigureAwait(false);
                var lm = await pageClient.Page.GetLayoutMetricsAsync().ConfigureAwait(false);
                var vv = lm.CssVisualViewport;
                if (vv != null && vv.ClientWidth > 0 && vv.ClientHeight > 0)
                {
                    return new[] { (int)Math.Round(vv.ClientWidth * dsf), (int)Math.Round(vv.ClientHeight * dsf) };
                }
            }
            catch { /* 视口取不到则跳过页面路校验 */ }
        }
        else if (pageRetryClip != null)
        {
            return new[]
            {
                (int)Math.Round(pageRetryClip.Width * pageRetryClip.Scale * dsf),
                (int)Math.Round(pageRetryClip.Height * pageRetryClip.Scale * dsf),
            };
        }

        return null;
    }

    /// <summary>
    /// 尺寸自校验 + D4 几何映射 + GDI 合成。
    /// 设备像素基准：dsf=DeviceDpi/96；WinForms ClientSize 为设备像素（FixDevToolsNativeSize）。
    /// </summary>
    private async Task<ComposeResult> ComposePanelAndPageAsync(
        BrowserTab tab,
        byte[] pagePng,
        byte[] dtPng,
        int[]? pageExp,
        double dsf,
        int ctlW,
        int ctlH,
        string side,
        CancellationToken ct)
    {
        string? warn = null;
        void AddWarn(string w) => warn = warn == null ? w : warn + "; " + w;

        byte[] finalPng;
        int panelW, panelH, compW, compH;
        int pageWOut, pageHOut, panelWOut, panelHOut;
        // D4: 面板源图坐标系下的几何（合成时再加页面图偏移）
        int[]? requestRectPanel = null, detailRectPanel = null, previewRectPanel = null;
        using (var pageMs = new System.IO.MemoryStream(pagePng))
        using (var pageBmp = new System.Drawing.Bitmap(pageMs))
        using (var dtMs = new System.IO.MemoryStream(dtPng))
        using (var dtBmp = new System.Drawing.Bitmap(dtMs))
        {
            int pw = pageBmp.Width, ph = pageBmp.Height;
            int dw = dtBmp.Width, dh = dtBmp.Height;
            pageWOut = pw; pageHOut = ph; panelWOut = dw; panelHOut = dh;

            string? sizeWarn = BuildSizeWarnings(pw, ph, dw, dh, pageExp, dsf, ctlW, ctlH);
            if (sizeWarn != null)
            {
                AddWarn(sizeWarn);
            }

            panelW = dw;
            panelH = dh;

            // D4: Network 选中行/详情区/Preview 几何（前端 CSS px → 面板源图 px）。
            var panelRects = await TryMapNetworkRectsAsync(tab, dw, ct).ConfigureAwait(false);
            requestRectPanel = panelRects.Request;
            detailRectPanel = panelRects.Detail;
            previewRectPanel = panelRects.Preview;

            compW = side == "right" ? pw + dw : Math.Max(pw, dw);
            compH = side == "right" ? Math.Max(ph, dh) : ph + dh;
            finalPng = CompositePng(pageBmp, dtBmp, side, compW, compH);
        }

        // D4: 面板源图坐标 → 合成图坐标（页面图在 (0,0)，面板贴在右侧/下侧）
        int[]? OffsetToComposite(int[]? r)
        {
            if (r == null)
            {
                return null;
            }

            int ox = side == "right" ? pageWOut : 0;
            int oy = side == "bottom" ? pageHOut : 0;
            return new[] { r[0] + ox, r[1] + oy, r[2], r[3] };
        }

        return new ComposeResult(
            finalPng,
            panelW,
            panelH,
            compW,
            compH,
            pageWOut,
            pageHOut,
            panelWOut,
            panelHOut,
            OffsetToComposite(requestRectPanel),
            OffsetToComposite(detailRectPanel),
            OffsetToComposite(previewRectPanel),
            warn);
    }

    /// <summary>
    /// 尺寸自校验（纯函数）：面板源图应对齐控件设备像素，页面源图应对齐 CSS 视口×dsf。
    /// 面板宽容 4px；页面宽容忍滚动条带（约 17 CSS px），高严判 4px。返回 null 表示全部通过。
    /// </summary>
    internal static string? BuildSizeWarnings(
        int pageW,
        int pageH,
        int panelW,
        int panelH,
        int[]? pageExp,
        double dsf,
        int ctlW,
        int ctlH)
    {
        var parts = new List<string>();

        // 面板源图期望 = 控件设备像素（双候选：ClientSize=设备像素；或 ClientSize=DIP ×dsf）
        int ctlScaledW = (int)Math.Round(ctlW * dsf);
        int ctlScaledH = (int)Math.Round(ctlH * dsf);
        bool panelOkW = Math.Abs(panelW - ctlW) <= 4 || Math.Abs(panelW - ctlScaledW) <= 4;
        bool panelOkH = Math.Abs(panelH - ctlH) <= 4 || Math.Abs(panelH - ctlScaledH) <= 4;
        if (!panelOkW || !panelOkH)
        {
            parts.Add($"panel src={panelW}x{panelH} vs ctl={ctlW}x{ctlH}(x dsf={ctlScaledW}x{ctlScaledH}) 均不匹配" +
                      $"(dx={panelW - ctlW},dy={panelH - ctlH},dxScaled={panelW - ctlScaledW},dyScaled={panelH - ctlScaledH})");
        }

        // 页面宽含滚动条（约 17 CSS px），dx 容忍滚动条带；高/其余方向严判
        if (pageExp != null && pageExp.Length >= 2
            && (Math.Abs(pageW - pageExp[0]) > 21 || Math.Abs(pageH - pageExp[1]) > 4))
        {
            parts.Add($"page src={pageW}x{pageH} vs 预期(cssViewport x dsf)={pageExp[0]}x{pageExp[1]}" +
                      $"(dx={pageW - pageExp[0]},dy={pageH - pageExp[1]};dx>21或dy>4 才报,滚动条约21内属正常)");
        }

        return parts.Count == 0 ? null : string.Join("; ", parts);
    }

    private readonly record struct PanelRects(int[]? Request, int[]? Detail, int[]? Preview);

    /// <summary>
    /// D4: 取 Network 面板选中行/详情区/Preview 几何，并把前端 CSS px 映射到面板源图 px。
    /// 取不到一律 null；任何失败只记日志，绝不中断截图。
    /// </summary>
    private async Task<PanelRects> TryMapNetworkRectsAsync(BrowserTab tab, int panelWidth, CancellationToken ct)
    {
        try
        {
            var stGeo = GetDtState(tab);
            if (!string.Equals(stGeo.ActivePanel, "network", StringComparison.OrdinalIgnoreCase))
            {
                return default;
            }

            string? geo = await EvalInDevtoolsFrontendAsync(tab, BuildNetworkGeometryExpr(), ct).ConfigureAwait(false);
            if (string.IsNullOrEmpty(geo) || !geo.StartsWith("{") || JsonNode.Parse(geo) is not JsonObject g)
            {
                return default;
            }

            double cssW = g["cssW"]?.GetValue<double>() ?? 0;
            if (cssW <= 0)
            {
                return default;
            }

            double scale = panelWidth / cssW;
            int[]? MapRect(string key)
            {
                if (g[key] is not JsonArray a || a.Count != 4)
                {
                    return null;
                }

                try
                {
                    return new[]
                    {
                        (int)Math.Round(a[0]!.GetValue<double>() * scale),
                        (int)Math.Round(a[1]!.GetValue<double>() * scale),
                        (int)Math.Round(a[2]!.GetValue<double>() * scale),
                        (int)Math.Round(a[3]!.GetValue<double>() * scale),
                    };
                }
                catch
                {
                    return null;
                }
            }

            return new PanelRects(MapRect("request"), MapRect("detail"), MapRect("preview"));
        }
        catch (Exception exGeo)
        {
            LogService.Warn($"[DT] D4 几何取坐标失败（不影响截图）: {exGeo.Message}");
            return default;
        }
    }

    /// <summary>
    /// 1:1 无拉伸贴图；白底填充消除 1-2px 舍入缝与 clip 空区黑块。
    /// O15-残：合成画布 Bitmap 池化（Clear 全幅覆写，失败不归还）。
    /// </summary>
    private static byte[] CompositePng(System.Drawing.Bitmap pageBmp, System.Drawing.Bitmap dtBmp, string side, int compW, int compH)
    {
        int pw = pageBmp.Width;
        int ph = pageBmp.Height;
        var canvas = BitmapPool.Rent(compW, compH);
        bool canvasUseable = false;
        try
        {
            using (var g = System.Drawing.Graphics.FromImage(canvas))
            {
                g.Clear(System.Drawing.Color.White);
                g.DrawImageUnscaled(pageBmp, 0, 0);
                if (side == "right")
                {
                    g.DrawImageUnscaled(dtBmp, pw, 0);
                }
                else
                {
                    g.DrawImageUnscaled(dtBmp, 0, ph);
                }
            }

            using var outMs = new System.IO.MemoryStream();
            canvas.Save(outMs, System.Drawing.Imaging.ImageFormat.Png);
            canvasUseable = true;
            return outMs.ToArray();
        }
        finally
        {
            BitmapPool.Return(canvas, canvasUseable);
        }
    }

    /// <summary>经主浏览器 CDP 会话截取 devtools:// 前端画面（attachToTarget + sessioned Page.captureScreenshot）。</summary>
    private async Task<byte[]?> CaptureDevtoolsTargetPngAsync(BrowserTab tab, bool fromSurface, CancellationToken ct)
    {
        var mainClient = await Owner.GetDevToolsAsync(tab, ct);
        var targets = await mainClient.Target.GetTargetsAsync();
        CefSharp.DevTools.Target.TargetInfo? dtInfo = null;
        foreach (var t in targets.TargetInfos)
        {
            if (t.Url != null && t.Url.StartsWith("devtools://", StringComparison.OrdinalIgnoreCase))
            {
                dtInfo = t;
                break;
            }
        }
        if (dtInfo == null) return null;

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

            // observer 注册、id 分配、SendDevToolsMessage 必须在 CEF UI 线程执行
            // （MultiThreadedMessageLoop=true，CEF UI 线程独立于应用 UI 线程
            CefSharp.IRegistration reg;
            int msgId;
            (reg, msgId) = await global::CefSharp.Cef.UIThreadTaskFactory.StartNew(() =>
            {
                var h = mainBrowser.GetHost();
                var r = h.AddDevToolsMessageObserver(obs);
                int id = h.GetNextDevToolsMessageId();
                string j = fromSurface
                    ? $"{{\"id\":{id},\"method\":\"Page.captureScreenshot\",\"params\":{{\"format\":\"png\"}},\"sessionId\":\"{sid}\"}}"
                    : $"{{\"id\":{id},\"method\":\"Page.captureScreenshot\",\"params\":{{\"format\":\"png\",\"fromSurface\":false}},\"sessionId\":\"{sid}\"}}";
                if (!h.SendDevToolsMessage(j))
                    throw new InvalidOperationException("SendDevToolsMessage 返回 false");
                return (r, id);
            }).WaitAsync(ct);

            try
            {
                string resp = await obs.WaitAsync(msgId, TimeSpan.FromSeconds(20), ct);
                using var doc = System.Text.Json.JsonDocument.Parse(resp);
                if (doc.RootElement.TryGetProperty("error", out var errEl))
                    throw new InvalidOperationException("CDP Page.captureScreenshot error: " + errEl.ToString());
                if (!doc.RootElement.TryGetProperty("result", out var resEl) ||
                    !resEl.TryGetProperty("data", out var dataEl))
                    return null;
                string? b64 = dataEl.GetString();
                return string.IsNullOrEmpty(b64) ? null : Convert.FromBase64String(b64);
            }
            finally
            {
                try
                {
                    await global::CefSharp.Cef.UIThreadTaskFactory.StartNew(() =>
                    {
                        reg.Dispose();
                        return true;
                    }).WaitAsync(CancellationToken.None);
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
    /// 空白帧判定：基于**图像退化程度**（唯一色数 + 通道方差），不使用「颜色够不够多」这类主观阈值，
    /// 也不靠少量采样点猜测。正常浅色 UI（DevTools 面板主色 248,250,253 / 237,242,250）色数上千，
    /// 真实停摆白帧/黑帧色数为个位数——两者相差三个数量级，判据稳。
    /// 参考基准：正常面板图约 2146 色；真实空白帧为个位数色。
    /// </summary>
    private static bool IsBlankPng(byte[] png)
    {
        try
        {
            using var ms = new System.IO.MemoryStream(png);
            using var bmp = new System.Drawing.Bitmap(ms);
            int w = bmp.Width, h = bmp.Height;
            if (w < 5 || h < 5) return false;

            // 稀疏网格采样（步长按尺寸自适应，最多约 64x64 点），统计唯一色与通道方差
            int stepX = Math.Max(1, w / 64);
            int stepY = Math.Max(1, h / 64);
            var colors = new HashSet<int>();
            double sqR = 0, sqG = 0, sqB = 0;
            long sumR = 0, sumG = 0, sumB = 0, n = 0;

            for (int y = 0; y < h; y += stepY)
            {
                for (int x = 0; x < w; x += stepX)
                {
                    var c = bmp.GetPixel(x, y);
                    colors.Add((c.R << 16) | (c.G << 8) | c.B);
                    sumR += c.R; sumG += c.G; sumB += c.B;
                    sqR += (double)c.R * c.R; sqG += (double)c.G * c.G; sqB += (double)c.B * c.B;
                    n++;
                }
            }

            if (n == 0) return false;

            // 通道方差：单色帧为 0；有渐变或任何内容则显著大于 0
            double mr = sumR / (double)n, mg = sumG / (double)n, mb = sumB / (double)n;
            double maxVar = Math.Max(sqR / n - mr * mr, Math.Max(sqG / n - mg * mg, sqB / n - mb * mb));

            // 退化 = 颜色种类极少 且 通道几乎无变化；任一不成立即视为有内容
            // 色数阈值取 8：真实空白帧个位数色，正常 UI 上千色，中间无重叠地带
            bool degenerate = colors.Count <= 8 && maxVar < 4.0;
            if (!degenerate) return false;

            LogService.Warn($"[DT] 空白帧判定命中 colors={colors.Count} maxVar={maxVar:F2} size={w}x{h}");
            return true;
        }
        catch
        {
            // 解码失败不等于空白：宁可继续合成，也不要把异常帧当空白丢弃
            return false;
        }
    }

    /// <summary>打开 DevTools 停靠面板（右侧/底部，像 Chrome）</summary>
}
