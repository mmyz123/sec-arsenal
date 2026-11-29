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

internal sealed partial class BrowserService
{
    public async Task<object> ScreenshotAsync(JsonNode? args, CancellationToken ct)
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

        // headless（windowless/OSR）模式未挂 RenderHandler，无画面可截——显式失败，禁止返回空图假成功
        if (Core.Cef.CefHost.Headless)
        {
            return new
            {
                ok = false,
                code = "SCREENSHOT_HEADLESS_UNSUPPORTED",
                hint = "headless 模式（windowless）不支持截图：无 RenderHandler 画面。改用 browser.getDom / browser.",
            };
        }

        // O15(2026-10-14): 截图并发限流——多 agent 同时截图压住 GDI/LOH 与线程池
        await ScreenshotGate.WaitAsync(ct);
        try
        {
            return await ScreenshotBodyAsync(args, tab, ct);
        }
        finally
        {
            ScreenshotGate.Release();
        }
    }

    private static async Task<byte[]> CaptureChromeWindowAsync(BrowserTab tab, CancellationToken ct)
    {
        try
        {
            return await Task.Run(() =>
            {
                var hwnd = tab.HostFormHandle;
                if (hwnd == IntPtr.Zero) throw new InvalidOperationException("浏览器窗口句柄无");
                if (!NativeMethods.GetWindowRect(hwnd, out var rect))
                    throw new InvalidOperationException("GetWindowRect 失败");
                int w = rect.Right - rect.Left;
                int h = rect.Bottom - rect.Top;
                if (w <= 0 || h <= 0) throw new InvalidOperationException($"窗口尺寸无效: {w}x{h}");
                // O15-残：Bitmap 池化复用（CopyFromScreen 全幅覆写，失败不归还）
                var bmp = BitmapPool.Rent(w, h);
                bool useable = false;
                try
                {
                    using (var g = System.Drawing.Graphics.FromImage(bmp))
                    {
                        g.CopyFromScreen(rect.Left, rect.Top, 0, 0, new System.Drawing.Size(w, h));
                    }

                    using var ms = new System.IO.MemoryStream();
                    bmp.Save(ms, System.Drawing.Imaging.ImageFormat.Png);
                    useable = true;
                    return ms.ToArray();
                }
                finally
                {
                    BitmapPool.Return(bmp, useable);
                }
            }, ct);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"chrome:true 整窗截屏失败: {ex.Message}");
        }
    }

    private async Task<object> ScreenshotBodyAsync(JsonNode? args, BrowserTab tab, CancellationToken ct)
    {
        bool fullPage = (new RpcArgs(args).NullableBool("fullPage") ?? (false));
        int maxHeight = (new RpcArgs(args).NullableInt("maxHeight") ?? (12000));
        string? selector = new RpcArgs(args).Str("selector");
        bool chrome = (new RpcArgs(args).NullableBool("chrome") ?? (false));
        bool withDevTools = (new RpcArgs(args).NullableBool("withDevTools") ?? (false));

        // withDevTools 互斥检查（在任何捕获动作之前返回结构化错误，禁止假成功）
        if (withDevTools && chrome)
        {
            return new { ok = false, code = "PARAM_CONFLICT", hint = "chrome ?withDevTools 互斥" };
        }
        if (withDevTools && fullPage)
        {
            return new { ok = false, code = "PARAM_CONFLICT", hint = "fullPage ?withDevTools 互斥" };
        }

        // 解析 clip 参数：{ x, y, width, height, scale }
        CefSharp.DevTools.Page.Viewport? userClip = null;
        var clipNode = args?["clip"];
        if (clipNode is JsonObject clipObj)
        {
            userClip = new CefSharp.DevTools.Page.Viewport
            {
                X = clipObj["x"]?.GetValue<double>() ?? 0,
                Y = clipObj["y"]?.GetValue<double>() ?? 0,
                Width = clipObj["width"]?.GetValue<double>() ?? 800,
                Height = clipObj["height"]?.GetValue<double>() ?? 600,
                Scale = clipObj["scale"]?.GetValue<double>() ?? 1
            };
        }

        // 优先级：fullPage > selector > clip > 默认视口

        if (fullPage && selector != null)
        {
            throw new ArgumentException("fullPage  selector 互斥，请只传一");
        }
        if (fullPage && userClip != null)
        {
            throw new ArgumentException("fullPage  clip 互斥，请只传一");
        }

        // chrome:true 为整窗截屏（含地址栏/标签栏），走屏幕采集而非 CDP
        if (chrome)
        {
            byte[] wholeWindowPng = await CaptureChromeWindowAsync(tab, ct);
            return await BuildPngResponseAsync(wholeWindowPng, tab.Address, fullPage: false, mode: "window", chrome: true, ct);
        }

        var capture = await CapturePageScreenshotAsync(tab, fullPage, maxHeight, selector, userClip, ct);
        var resp = capture.Resp;
        string mode = capture.Mode;

        if (resp == null || resp.Data == null || resp.Data.Length == 0)
        {
            if (withDevTools)
            {
                return new { ok = false, code = "PAGE_CAPTURE_ERROR", hint = "页面截图无返回数据（窗口被遮挡或 CEF 停摆时可能），可激活窗口唤醒后重试" };
            }
            throw RpcException.State("截图失败：无返回数据",
                "截图未返回数据，重试；持续失败改用 selector 截图或关闭整窗模式");
        }

        // withDevTools：页面 + DevTools 面板纯渲染层合成（不依赖窗口可见性）
        if (withDevTools)
        {
            try
            {
                return await Owner.ComposeScreenshotWithDevToolsAsync(tab, resp.Data!, capture.RetryClip, capture.RetryBeyond, mode, ct);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                LogService.Error("[DT] withDevTools 合成失败", ex);
                return new { ok = false, code = "DEVTOOLS_CAPTURE_ERROR", hint = ex.Message };
            }
        }

        return await BuildPngResponseAsync(resp.Data!, tab.Address, fullPage, mode, chrome: false, ct);
    }
    /// <summary>
    /// CDP 页面截图：按 fullPage > selector > clip > 默认视口 优先级选一条捕获路径，
    /// 并带回「页面空白降级重试」所需的 clip 与 captureBeyondViewport（withDevTools 合成路径使用）。
    /// </summary>

    /// <summary>T2: full-page capture. Take the layout content size (clamped to
    /// maxHeight), then captureBeyondViewport so the whole document is included.</summary>
    private static async Task<(CefSharp.DevTools.Page.CaptureScreenshotResponse? Resp,
        CefSharp.DevTools.Page.Viewport? RetryClip, bool RetryBeyond)> CaptureFullPageAsync(
        CefSharp.DevTools.DevToolsClient devTools, int maxHeight)
    {
        var page = devTools.Page;

        // T2: 整页截图 → 先取布局尺寸，再 captureBeyondViewport
        var metrics = await page.GetLayoutMetricsAsync();
        var content = metrics?.CssContentSize ?? metrics?.ContentSize;
        double w = content?.Width ?? 1920;
        double h = Math.Min(content?.Height ?? 1200, maxHeight);

        var fullClip = new CefSharp.DevTools.Page.Viewport
        {
            X = 0,
            Y = 0,
            Width = w,
            Height = h,
            Scale = 1
        };

        var resp = await page.CaptureScreenshotAsync(
            format: CefSharp.DevTools.Page.CaptureScreenshotFormat.Png,
            fromSurface: true,
            captureBeyondViewport: true,
            clip: fullClip);
        return (resp, fullClip, true);
    }

    /// <summary>Selector capture: read the element rect via eval, unwrap the double-quoted
    /// JSON CefSharp may return, reject NOT_FOUND / ERR / zero-size, then clip to it.</summary>
    private static async Task<(CefSharp.DevTools.Page.CaptureScreenshotResponse? Resp,
        CefSharp.DevTools.Page.Viewport? RetryClip, bool RetryBeyond)> CaptureSelectorAsync(
        BrowserTab tab, CefSharp.DevTools.DevToolsClient devTools, string selector, CancellationToken ct)
    {
        var page = devTools.Page;

        // selector: eval getBoundingClientRect ?CDP clip
        string safeSel = JsonEscape(selector);
        var rectJson = await EvalScriptAsync(tab,
            "(function(){try{var el=document.querySelector('" + safeSel + "');if(!el)return 'NOT_FOUND';var r=el.getBoundingClientRect();return JSON.stringify({x:r.x,y:r.y,width:r.width,height:r.height});}catch(e){return 'ERR:'+e.message;}})()", ct);

        if (string.IsNullOrEmpty(rectJson))
        {
            throw RpcException.State($"selector eval 返回空 {selector}",
                "selector 未取到 rect：确认元素已渲染且可见，或换 selector");
        }

        // 处理 CefSharp 可能返回双引号包裹的 JSON 字符串
        string parsed = rectJson.Trim();
        if (parsed.Length >= 2 && parsed[0] == '"' && parsed[parsed.Length - 1] == '"')
        {
            try { parsed = System.Text.Json.JsonSerializer.Deserialize<string>(parsed) ?? parsed; }
            catch { /* 已经是裸 JSON */ }
        }

        if (parsed == "NOT_FOUND" || parsed == "null")
        {
            throw new InvalidOperationException($"selector 未找到元素 {selector}");
        }
        if (parsed.StartsWith("ERR:"))
        {
            throw RpcException.State($"selector eval 出错: {parsed} (selector={selector})",
                "selector 求值出错：确认 selector 合法且页面已加载");
        }

        System.Text.Json.JsonDocument rect;
        try
        {
            rect = System.Text.Json.JsonDocument.Parse(parsed);
        }
        catch (System.Text.Json.JsonException ex)
        {
            throw RpcException.State($"selector 结果解析失败: raw={rectJson}, parsed={parsed}, err={ex.Message}",
                "selector 返回值不是预期 JSON：确认元素已渲染，或换 selector");
        }

        double sx = rect.RootElement.GetProperty("x").GetDouble();
        double sy = rect.RootElement.GetProperty("y").GetDouble();
        double sw = rect.RootElement.GetProperty("width").GetDouble();
        double sh = rect.RootElement.GetProperty("height").GetDouble();

        if (sw <= 0 || sh <= 0)
        {
            throw new InvalidOperationException($"selector 元素尺寸为零: {selector}");
        }

        var selClip = new CefSharp.DevTools.Page.Viewport
        {
            X = sx,
            Y = sy,
            Width = sw,
            Height = sh,
            Scale = 1
        };

        var resp = await page.CaptureScreenshotAsync(
            format: CefSharp.DevTools.Page.CaptureScreenshotFormat.Png,
            fromSurface: true,
            captureBeyondViewport: false,
            clip: selClip);
        return (resp, selClip, false);
    }

    /// <summary>Explicit clip capture, or the plain viewport capture when no clip was
    /// given. The default path is unchanged: no clip, no captureBeyondViewport.</summary>
    private static async Task<(CefSharp.DevTools.Page.CaptureScreenshotResponse? Resp,
        CefSharp.DevTools.Page.Viewport? RetryClip, bool RetryBeyond)> CaptureClipAsync(
        CefSharp.DevTools.DevToolsClient devTools, CefSharp.DevTools.Page.Viewport? userClip)
    {
        var page = devTools.Page;

        if (userClip != null)
        {
            var resp = await page.CaptureScreenshotAsync(
                format: CefSharp.DevTools.Page.CaptureScreenshotFormat.Png,
                fromSurface: true,
                captureBeyondViewport: false,
                clip: userClip);
            return (resp, userClip, false);
        }

        var plain = await page.CaptureScreenshotAsync(
            format: CefSharp.DevTools.Page.CaptureScreenshotFormat.Png,
            fromSurface: true,
            captureBeyondViewport: false);
        return (plain, null, false);
    }

    private async Task<(CefSharp.DevTools.Page.CaptureScreenshotResponse? Resp, string Mode,
        CefSharp.DevTools.Page.Viewport? RetryClip, bool RetryBeyond)>
        CapturePageScreenshotAsync(BrowserTab tab, bool fullPage, int maxHeight,
            string? selector, CefSharp.DevTools.Page.Viewport? userClip, CancellationToken ct)
    {
        var devTools = await Owner.GetDevToolsAsync(tab, ct);

        CefSharp.DevTools.Page.CaptureScreenshotResponse? resp;
        string mode;
        // （页面路空白降级重试所需的捕获参数，仅 withDevTools 路径使用；默认路径行为不变）
        CefSharp.DevTools.Page.Viewport? pageRetryClip = null;
        bool pageRetryBeyond = false;

        if (fullPage)
        {
            (resp, pageRetryClip, pageRetryBeyond) = await CaptureFullPageAsync(devTools, maxHeight).ConfigureAwait(false);
            mode = "fullPage";
        }
        else if (selector != null)
        {
            (resp, pageRetryClip, pageRetryBeyond) = await CaptureSelectorAsync(tab, devTools, selector, ct).ConfigureAwait(false);
            mode = "selector";
        }
        else
        {
            (resp, pageRetryClip, pageRetryBeyond) = await CaptureClipAsync(devTools, userClip).ConfigureAwait(false);
            mode = userClip != null ? "clip" : "viewport";
        }

        return (resp, mode, pageRetryClip, pageRetryBeyond);
    }

    /// <summary>
    /// 截图响应体的落盘/base64 二选一：economy 开启时强制落盘并回 savedPath（不回 base64，省 token），
    /// 否则回 base64。chrome 整窗路径与 CDP 路径共用（原先各写一遍，字段与顺序完全一致）。
    /// </summary>
    private static async Task<object> BuildPngResponseAsync(
        byte[] png, string url, bool fullPage, string mode, bool chrome, CancellationToken ct)
    {
        // O80: 统一走 ScreenshotStore 异步落盘（原同步 WriteAllBytes 钉住调用线程）
        if (Economy.Enabled && Economy.StripBase64)
        {
            string file = await ScreenshotStore.SaveAsync(png, ct).ConfigureAwait(false);
            return new
            {
                ok = true,
                format = "png",
                data = (string?)null,
                savedPath = file,
                url,
                stripped = true,
                fullPage,
                mode,
                chrome,
            };
        }

        return new
        {
            ok = true,
            format = "png",
            data = Convert.ToBase64String(png),
            url,
            fullPage,
            mode,
            chrome,
        };
    }
}
