using CefSharp;
using CefSharp.WinForms;
using SecBrowser.Core.Diag;
using SecBrowser.Core.Logging;
using System.Collections.Concurrent;
using System.Windows.Forms;

using static SecBrowser.Core.Constants;

namespace SecBrowser.Core.Cef;

internal sealed class CefHost : IDisposable
{
    private static readonly Lazy<CefHost> _instance = new(() => new CefHost());
    public static CefHost Instance => _instance.Value;

    private readonly object _gate = new();
    private Thread? _cefThread;
    private CefHostForm? _hostForm;
    private CefSettings? _settings;
    private int _nextTabId = 1;
    private bool _initialized;

    // O3(2026-10-14): 标签回收池——复用已关标签的 form+browser，避免每 newTab 重建 renderer。
    // 仅 headless 默认启用(TabPoolMax>0)；禁用时走旧路径零行为变化。
    // 不做 form 重父级化(曾致 libcef AV)，仅 Hide + about:blank 后入池。
    private readonly ConcurrentQueue<(ChromiumWebBrowser browser, CefHostForm form)> _tabPool = new();

    /// <summary>池容量；0=禁用(默认，旧行为)。headless 启动时置 3。</summary>
    public static int TabPoolMax { get; set; }

    public int TabPoolCount => _tabPool.Count;

    private CefHost()
    {
    }

    public bool IsInitialized => _initialized;

    /// <summary>Upstream proxy (host:port) applied at CEF init via --proxy-server.
    /// Set before <see cref="Initialize"/> for reliable chaining to Burp/Caido.</summary>
    public static string? UpstreamProxy { get; set; }

    /// <summary>When true, CEF logs at Verbose level (heavy). Enable with the
    /// --verbose-cef launch arg only when reproducing a native crash, so the
    /// fault shows up in %LocalAppData%\SecBrowser\cef.log.</summary>
    public static bool VerboseCef { get; set; }

    /// <summary>Windowless (OSR) mode for non-interactive sessions: CEF runs without
    /// an interactive desktop. Navigation/DOM/packet-capture/repeater/CDP stay
    /// functional; no RenderHandler is attached so painting is skipped.</summary>
    public static bool Headless { get; set; }

    /// <summary>O50: Chromium 特性裁剪开关（默认开；--no-cef-trim 关闭回退旧行为）。</summary>
    public static bool CefTrim { get; set; } = true;

    /// <summary>--disable-http2：强制 HTTP/1.1，使 MITM 能明文查看/改写请求与响应。</summary>
    public static bool DisableHttp2 { get; set; }

    /// <summary>When true, the Chromium Sessions directory is cleared before CEF
    /// init so a previous (possibly crashed) session's tabs are not restored.</summary>
    public static bool NoRestore { get; set; }

    /// <summary>True when launched under the launch.ps1 -KeepAlive supervisor
    /// (echoed by agent.health so callers know relaunch supervision is active).</summary>
    public static bool KeepAliveMonitor { get; set; }

    /// <summary>O3（2026-10-24）：实例是否受监督——true=launch.ps1 -KeepAlive 起了 relaunch 监督（
    /// 进程意外死亡会被拉回）；false=裸启动，进程随调用方会话/Job 回收而消失。
    /// 由 launch.ps1 通过 <c>SECBROWSER_SUPERVISED=1</c> 环境变量注入，agent.health 直接回显。</summary>
    public static bool Supervised { get; set; }

    /// <summary>O3：期望存活时长（秒）；null=不预期自动消失。等于 launch.ps1 -Detach 的
    /// <c>--expected-lifetime-sec</c> 参数。</summary>
    public static int? ExpectedLifetimeSec { get; set; }

    /// <summary>The WinForms host form HWND (used to embed it into the WinUI window).</summary>
    public IntPtr HostFormHandle
    {
        get
        {
            var form = _hostForm;
            if (form == null || form.IsDisposed)
            {
                return IntPtr.Zero;
            }

            if (form.InvokeRequired)
            {
                return (IntPtr)form.Invoke(() => form.Handle)!;
            }

            return form.Handle;
        }
    }


    /// <summary>NoRestore: wipe the session cookies so the next launch starts clean. A
    /// failure to clear is logged, not fatal — CEF still initialises.</summary>
    private static void ClearSessionsForNoRestore(string cacheRoot)
    {
        if (NoRestore)
        {
            try
            {
                string sessions = Path.Combine(cacheRoot, "Default", "Sessions");
                if (Directory.Exists(sessions))
                {
                    foreach (var f in Directory.GetFiles(sessions))
                    {
                        File.Delete(f);
                    }
                }

                BootLog.Step("no_restore", $"sessions_cleared dir={sessions}");
            }
            catch (Exception ex)
            {
                BootLog.Step("no_restore", $"FAILED reason=\"{ex.Message}\"");
            }
        }
    }

    /// <summary>Build the CEF settings: cache/log paths, zh-CN locale, session cookies, and
    /// the command-line flags. Do NOT add --no-sandbox / --disable-gpu-sandbox: without the
    /// Chromium sandbox the GPU/compositor process is unstable and hits a deterministic
    /// libcef access violation (0xc0000005) during heavy rendering.</summary>
    private static CefSettings BuildCefSettings(string baseDir, string cacheRoot, string cachePath)
    {
        var settings = new CefSettings
        {
            BrowserSubprocessPath = Path.Combine(baseDir, "CefSharp.BrowserSubprocess.exe"),
            RootCachePath = cacheRoot,
            CachePath = cachePath,
            LogFile = Path.Combine(cacheRoot, "cef.log"),
            LogSeverity = VerboseCef ? LogSeverity.Verbose : LogSeverity.Warning,
            MultiThreadedMessageLoop = true,
            ExternalMessagePump = false,
            Locale = "zh-CN",
            PersistSessionCookies = true,
        };
        // NOTE: do NOT pass --no-sandbox / --disable-gpu-sandbox. Running without
        // the sandbox makes the GPU/compositor process unstable and causes a
        // deterministic libcef access violation (0xc0000005) in the browser
        // process during heavy rendering (scrolling large pages). The default
        // Chromium sandbox is stable on Windows.
        settings.CefCommandLineArgs.Add("disable-gpu");
        if (DisableHttp2)
        {
            // HTTP/2 帧对 CEF/CefSharp 不可见；关掉 h2/QUIC 后流量降到 HTTP/1.1，
            // 内置 MITM 才能做 match-replace 与拦截改写。
            settings.CefCommandLineArgs.Add("disable-http2");
            settings.CefCommandLineArgs.Add("disable-quic");
        }
        // Disable Chromium's own crash reporter (crashpad). Its vectored
        // exception handler otherwise sits in front of ours and terminates
        // the process on a libcef AV before our native dump handler runs.
        settings.CefCommandLineArgs.Add("disable-crash-reporter");

        // O50(2026-10-16): Chromium 特性裁剪（默认开；--no-cef-trim 关）——仅追加，不动既有
        // disable-gpu / disable-crash-reporter（红线）。扩展/插件/后台网络/组件更新/翻译/BFCache
        // 对渗透场景无用且持续耗内存与 IO；磁盘缓存封顶 128MB 防长会话增长。
        if (CefTrim)
        {
            settings.CefCommandLineArgs.Add("disable-extensions");
            settings.CefCommandLineArgs.Add("disable-plugins");
            settings.CefCommandLineArgs.Add("disable-background-networking");
            settings.CefCommandLineArgs.Add("disable-component-update");
            settings.CefCommandLineArgs.Add("disable-default-apps");
            settings.CefCommandLineArgs.Add("disable-features", "Translate,BackForwardCache");
            settings.CefCommandLineArgs.Add("disk-cache-size", "134217728");
            if (Headless)
            {
                // headless 无真实 GPU 合成面，补裁两个渲染特性（OSR 截图经回归实测验证）。
                settings.CefCommandLineArgs.Add("disable-gpu-compositing");
                settings.CefCommandLineArgs.Add("disable-software-rasterizer");
            }

            BootLog.Step("cef_trim", "enabled=true");
        }

        if (Headless)
        {
            settings.WindowlessRenderingEnabled = true;
            BootLog.Step("cef_init", "mode=headless windowless=true");
        }

        if (!string.IsNullOrWhiteSpace(UpstreamProxy))
        {
            settings.CefCommandLineArgs.Add("proxy-server", UpstreamProxy!);
            // Don't send the local agent/UI traffic through the upstream proxy.
            settings.CefCommandLineArgs.Add("proxy-bypass-list", $"{LocalHost};localhost");
        }

        return settings;
    }

    /// <summary>Start the CEF message pump and wait for Cef.Initialize to complete on that
    /// thread. A pump timeout is reported and rethrown as a failure.</summary>
    private void InitializeCefOnPump(CefSettings settings, TimeSpan timeout)
    {
        CefSharpSettings.ConcurrentTaskExecution = true;
        CefSharpSettings.ShutdownOnExit = false;

        _settings = settings;
        BootLog.Step("cef_init", "begin");
        StartMessagePump();

        // Wait until Cef.Initialize has completed on the pump thread.
        SpinWait.SpinUntil(() => Volatile.Read(ref _initialized), timeout);
        if (!_initialized)
        {
            Logging.BootLog.Step("cef_init", $"FAILED reason=pump_timeout timeout_ms={timeout}");
            throw new InvalidOperationException("Cef.Initialize failed.");
        }
    }

    public void Initialize()
    {
        lock (_gate)
        {
            if (_initialized)
            {
                return;
            }

            string baseDir = AppContext.BaseDirectory;
            string cacheRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SecBrowser");
            string cachePath = Path.Combine(cacheRoot, "cef-cache");
            Directory.CreateDirectory(cacheRoot);

            ClearSessionsForNoRestore(cacheRoot);

            var settings = BuildCefSettings(baseDir, cacheRoot, cachePath);
            InitializeCefOnPump(settings, CefInitTimeout);
        }
    }

    /// <summary>The WinForms host form (valid only when called on the CEF pump thread).</summary>
    public CefHostForm? HostForm => _hostForm;

    private void StartMessagePump()
    {
        _cefThread = new Thread(() =>
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            // Cef.Initialize MUST run on the same thread that creates the
            // ChromiumWebBrowser controls (this pump thread). Doing it elsewhere
            // leaves CEF's input pipeline unable to hook the control's messages,
            // so manual mouse/keyboard input never reaches the renderer.
            if (!CefSharp.Cef.Initialize(_settings!, performDependencyCheck: true, browserProcessHandler: null))
            {
                BootLog.Step("cef_init", "FAILED reason=cef_initialize_returned_false");
                return;
            }

            // Install the native crash-dump handler AFTER Cef.Initialize: Chromium
            // registers its own vectored exception handler (crashpad) during init and
            // puts it at the front of the chain. Registering ours after init means ours
            // runs first, so we capture a minidump of the 0xc0000005 before Chromium
            // terminates the process (crashpad dumps are disabled in this build).
            NativeCrashDump.Install();

            BootLog.Step("cef_init", "ok");

            Volatile.Write(ref _initialized, true);

            // This form is ONLY the message-pump host (it never holds a browser).
            // Force its handle to be created on the CEF pump thread so that
            // RunOnCefThread's Invoke marshaling is always cross-thread-safe.
            _hostForm = new CefHostForm();
            _ = _hostForm.Handle;
            F12Hook.Install();
            Application.Run(_hostForm);
            F12Hook.Uninstall();

            if (CefSharp.Cef.IsInitialized == true)
            {
                CefSharp.Cef.Shutdown();
            }
        })
        {
            Name = "CefHostMessagePump",
            IsBackground = true,
        };
        _cefThread.SetApartmentState(ApartmentState.STA);
        _cefThread.Start();

        // Wait until the host form is created so callers can marshal to it.
        SpinWait.SpinUntil(() => Volatile.Read(ref _hostForm) != null, CefInitTimeout);
        if (_hostForm == null)
        {
            throw new InvalidOperationException("Failed to start CEF message pump.");
        }
    }

    public BrowserTab CreateBrowser(string? initialUrl, object? requestHandler, Action<string>? onPopup = null)
    {
        EnsureInitialized();
        BrowserTab? result = null;
        Exception? error = null;

        RunOnCefThread(() =>
        {
            try
            {
                // O3 池：优先复用已回收标签（同一 form+browser，不重父级化）
                if (TabPoolMax > 0 && _tabPool.TryDequeue(out var pooled))
                {
                    BootLog.Step("tab_pool", $"hit");
                    var pform = pooled.form;
                    var pbrowser = pooled.browser;
                    if (pform.IsDisposed || pbrowser.IsDisposed)
                    {
                        try { pbrowser.Dispose(); } catch { /* dispose during shutdown is best-effort */ }
                        try { pform.Dispose(); } catch { /* dispose during shutdown is best-effort */ }
                    }
                    else
                    {
                        pbrowser.MenuHandler = new NoContextMenuHandler();
                        pbrowser.KeyboardHandler = new DevToolsKeyHandler(pform);
                        pbrowser.RequestHandler = requestHandler != null ? (IRequestHandler)requestHandler : null;
                        pbrowser.LifeSpanHandler = onPopup != null ? new PopupLifeSpanHandler(onPopup) : null;
                        pform.Show();
                        int pid = _nextTabId++;
                        result = new BrowserTab(pid, pbrowser, pform);
                        if (!string.IsNullOrEmpty(initialUrl))
                        {
                            pbrowser.Load(initialUrl!);
                        }
                        return;
                    }
                }
                else if (TabPoolMax > 0)
                {
                    BootLog.Step("tab_pool", "miss");
                }

                // Each browser gets its OWN host form. Cramming multiple
                // ChromiumWebBrowser controls into a single shared form and then
                // reparenting that form caused a deterministic libcef access
                // violation (0xc0000005) on the second browser — i.e. opening a
                // new tab / popup crashed the whole process.
                var form = new CefHostForm();
                var browser = new ChromiumWebBrowser(initialUrl ?? "about:blank")
                {
                    Dock = DockStyle.Fill,
                    Margin = Padding.Empty,
                    MenuHandler = new NoContextMenuHandler(),
                    KeyboardHandler = new DevToolsKeyHandler(form),
                };
                if (requestHandler != null)
                {
                    browser.RequestHandler = (IRequestHandler)requestHandler;
                }

                if (onPopup != null)
                {
                    browser.LifeSpanHandler = new PopupLifeSpanHandler(onPopup);
                }

                form.Controls.Add(browser);
                form.Controls.SetChildIndex(browser, 0);
                form.Show();

                // O21(2026-10-15): 此调用保留但 NativeCrashDump.Install() 已幂等——
                // 首次（Cef.Initialize 之后）注册后不再叠加 vectored handler，
                // 避免 handler 链随开标签数增长 / dump 路径随时间戳抖动。
                NativeCrashDump.Install();

                int id = _nextTabId++;
                result = new BrowserTab(id, browser, form);
            }
            catch (Exception ex)
            {
                error = ex;
            }
        });

        if (error != null)
        {
            throw error;
        }

        return result!;
    }

    /// <summary>O3: 尝试把已关标签的 form+browser 返还池（Hide+about:blank）。
    /// 返回 false 时调用方应走正常 Dispose。不做重父级化。</summary>
    public bool TryReturnToPool(ChromiumWebBrowser browser, CefHostForm form)
    {
        if (TabPoolMax <= 0 || browser == null || form == null)
        {
            return false;
        }

        if (form.IsDisposed || browser.IsDisposed || _tabPool.Count >= TabPoolMax)
        {
            return false;
        }

        try
        {
            RunOnCefThread(() =>
            {
                try
                {
                    browser.RequestHandler = null;
                    browser.LifeSpanHandler = null;
                    browser.Load("about:blank");
                    form.Hide();
                }
                catch
                {
                    // ignore — caller will dispose
                }
            });
            _tabPool.Enqueue((browser, form));
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void RunOnCefThread(Action action)
    {
        EnsureInitialized();
        var form = _hostForm;
        if (form == null || form.IsDisposed)
        {
            throw new InvalidOperationException("CEF message pump is not running.");
        }

        if (form.InvokeRequired)
        {
            form.Invoke(action);
        }
        else
        {
            action();
        }
    }

    public T RunOnCefThread<T>(Func<T> action)
    {
        EnsureInitialized();
        var form = _hostForm;
        if (form == null || form.IsDisposed)
        {
            throw new InvalidOperationException("CEF message pump is not running.");
        }

        if (form.InvokeRequired)
        {
            return (T)form.Invoke(action)!;
        }

        return action();
    }

    public Task<T> RunOnCefThreadAsync<T>(Func<T> action)
    {
        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            var form = _hostForm;
            if (form == null || form.IsDisposed)
            {
                tcs.SetException(new InvalidOperationException("CEF message pump is not running."));                return tcs.Task;
            }

            if (form.InvokeRequired)
            {
                form.BeginInvoke((Action)(() =>
                {
                    try
                    {
                        tcs.SetResult(action());
                    }
                    catch (Exception ex)
                    {
                        tcs.SetException(ex);
                    }
                }));
            }
            else
            {
                try
                {
                    tcs.SetResult(action());
                }
                catch (Exception ex)
                {
                    tcs.SetException(ex);
                }
            }
        }
        catch (Exception ex)
        {
            tcs.SetException(ex);
        }

        return tcs.Task;
    }

    /// <summary>
    /// Runs an async action on the CEF pump thread. The action may await
    /// internally (e.g. EvaluateScriptAsync) WITHOUT blocking the pump, which
    /// is required to avoid deadlocks on complex pages.
    /// </summary>
    public Task<T> RunOnCefThreadTaskAsync<T>(Func<Task<T>> asyncAction)
    {
        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            var form = _hostForm;
            if (form == null || form.IsDisposed)
            {
                tcs.SetException(new InvalidOperationException("CEF message pump is not running."));
                return tcs.Task;
            }

            async Task ExecuteAsync()
            {
                try
                {
                    tcs.SetResult(await asyncAction());
                }
                catch (Exception ex)
                {
                    tcs.SetException(ex);
                }
            }

            if (form.InvokeRequired)
            {
                form.BeginInvoke((Action)(() => _ = ExecuteAsync()));
            }
            else
            {
                _ = ExecuteAsync();
            }
        }
        catch (Exception ex)
        {
            tcs.SetException(ex);
        }

        return tcs.Task;
    }

    private void EnsureInitialized()
    {
        lock (_gate)
        {
            if (!_initialized)
            {
                throw new InvalidOperationException("CefHost.Initialize() must be called first.");
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (!_initialized)
            {
                return;
            }

            RunOnCefThread(() =>
            {
                _hostForm?.Controls.Clear();
                _hostForm?.Close();
                _hostForm?.Dispose();
                _hostForm = null;
            });

            _cefThread?.Join(TimeSpan.FromSeconds(5));
            _cefThread = null;

            // Cef.Shutdown() is performed by the pump thread after Application.Run
            // exits, so we must not call it again here.
            _initialized = false;
            LogService.Info("CEF shut down.");
        }
    }
}
