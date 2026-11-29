using Microsoft.UI.Xaml;
using Microsoft.Extensions.DependencyInjection;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Diag;
using SecBrowser.Core.Logging;
using SecBrowser.Core.Packets;
using System;
using System.Threading;

namespace SecBrowser;

public partial class App : Application
{
    public static Window? MainWindow { get; private set; }

    /// <summary>--mitm：启动时拉起内置 MITM 代理，并把 CEF 流量导到它。</summary>
    internal static bool MitmEnabled { get; private set; }
    internal static int MitmPort { get; private set; } = 8899;

    /// <summary>§2.4/§2.5：根容器（App 启动时构建；view-bound 组合根仍在 MainWindow）。</summary>
    public static IServiceProvider Services { get; private set; } = null!;

    // Single-instance guard. Two processes sharing the same CEF cache/profile
    // directory corrupt the profile lock and crash libcef (0xc0000005).
    private const string MutexName = @"Local\SecBrowserAgent_Singleton_8b3f1c2a";
    private const string FocusName = @"Local\SecBrowserAgent_Focus_8b3f1c2a";
    private static Mutex? _singleInstanceMutex;
    private static EventWaitHandle? _focusEvent;

    public App()
    {
        InitializeComponent();
        BuildServices();
        BootLog.Step("start",
            $"interactive={Environment.UserInteractive} session={System.Diagnostics.Process.GetCurrentProcess().SessionId} " +
            $"cmdline=\"{Environment.CommandLine}\"");
        AppDomain.CurrentDomain.ProcessExit += (_, _) => BootLog.Step("exit", "reason=process_exit");
        UnhandledException += (s, e) =>
        {
            LogService.Error("Unhandled UI exception", e.Exception);
            BootLog.Step("unhandled", $"kind=ui msg=\"{Trunc(e.Exception.Message)}\"");
            // O74: 保留 Handled（长时无人值守优先保进程存活），但补一次用户可见信号——
            // 原实现只写日志，UI 线程半损坏时用户零感知。通知本身包 try/catch，不影响 agent 流程。
            e.Handled = true;
            NotifyUiUnhandledOnce();
        };
        AppDomain.CurrentDomain.UnhandledException += (s, e) =>
        {
            LogService.Error("Unhandled AppDomain exception", e.ExceptionObject as System.Exception);
            BootLog.Step("unhandled", $"kind=appdomain msg=\"{Trunc(e.ExceptionObject?.ToString())}\"");
        };
        System.Threading.Tasks.TaskScheduler.UnobservedTaskException += (s, e) =>
        {
            LogService.Error("Unobserved task exception", e.Exception);
            BootLog.Step("unhandled", $"kind=task msg=\"{Trunc(e.Exception.Message)}\"");
            e.SetObserved();
        };
    }

    private static int _uiUnhandledNotified;

    /// <summary>O74: 同会话首次 UI 未处理异常时给一次非阻塞可见提示（改窗口标题，不弹模态框）。</summary>
    private static void NotifyUiUnhandledOnce()
    {
        if (Interlocked.Exchange(ref _uiUnhandledNotified, 1) != 0)
        {
            return;
        }

        try
        {
            var window = MainWindow;
            if (window == null)
            {
                return;
            }

            window.DispatcherQueue?.TryEnqueue(() =>
            {
                try
                {
                    window.Title = "SecBrowser-Agent — 界面出现未处理异常，部分功能可能失效，建议重启";
                }
                catch
                {
                    // 通知失败不影响主流程
                }
            });
        }
        catch
        {
            // 通知失败不影响主流程
        }
    }

    private static string? Trunc(string? s)
    {
        if (s == null) return null;
        s = s.Replace("\r", " ").Replace("\n", " ");
        return s.Length <= 160 ? s : s.Substring(0, 160) + "...";
    }

    /// <summary>§2.5 增量3：容器只接管无 view 依赖的实例服务；
    /// AgentActions/AgentServer 因持有 MainWindow 委托（活动标签/建关切tab）仍由视图组合根构造。</summary>
    private static void BuildServices()
    {
        var sc = new ServiceCollection();
        sc.AddSingleton(LogService.Instance);
        sc.AddSingleton<AutomationController>();
        sc.AddSingleton<PacketInterceptorService>();
        sc.AddSingleton(sp => new LoginGuard(sp.GetRequiredService<AutomationController>()));
        Services = sc.BuildServiceProvider();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        if (!TryAcquireSingleInstance())
        {
            // Another live instance owns the CEF profile. Ask it to focus
            // itself and quit this duplicate (no second browser process).
            BootLog.Step("exit", "reason=duplicate_instance signal=focus_event");
            SignalExistingInstance();
            Environment.Exit(0);
            return;
        }

        BootLog.Step("instance", "acquired=true");

        // Upstream proxy for chaining to Burp/Caido. Must be set before CEF init.
        string? proxy = ParseProxyArg();
        if (!string.IsNullOrWhiteSpace(proxy))
        {
            CefHost.UpstreamProxy = proxy;
            LogService.Info($"启动参数 --proxy 已启用上游代理: {proxy}");
        }

        if (ParseBoolArg("--verbose-cef"))
        {
            CefHost.VerboseCef = true;
            LogService.Info("启动参数 --verbose-cef 已启用：CEF 详细日志将写入 cef.log");
        }

        if (ParseBoolArg("--headless"))
        {
            CefHost.Headless = true;
            // O3(2026-10-14): headless 默认启用标签回收池(容量3)，newTab 复用已关标签 renderer
            CefHost.TabPoolMax = 3;
            LogService.Info("启动参数 --headless 已启用：CEF 离屏（windowless）模式，面向非交互会话");
            BootLog.Step("headless_mode", "enabled=true");
        }

        if (ParseBoolArg("--mitm"))
        {
            MitmEnabled = true;
            MitmPort = ParseIntArg("--mitm-port") ?? 8899;
            if (MitmPort < 1024 || MitmPort > 65535)
            {
                MitmPort = 8899;
            }

            LogService.Info($"启动参数 --mitm 已启用：内置代理端口 {MitmPort}");
            BootLog.Step("mitm_mode", "enabled=true port=" + MitmPort);
        }

        if (WantsDisableHttp2(Environment.GetCommandLineArgs()))
        {
            CefHost.DisableHttp2 = true;
            LogService.Info("启动参数 --disable-http2 已启用：强制 HTTP/1.1 以便 MITM 改写");
            BootLog.Step("cef_http2", "disabled=true");
        }

        if (ParseBoolArg("--no-restore"))
        {
            CefHost.NoRestore = true;
            LogService.Info("启动参数 --no-restore 已启用：启动前清空 Chromium Sessions 目录");
            BootLog.Step("no_restore", "enabled=true");
        }

        if (ParseBoolArg("--no-cef-trim"))
        {
            CefHost.CefTrim = false;
            LogService.Info("启动参数 --no-cef-trim 已启用：跳过 O50 Chromium 特性裁剪（回退旧行为）");
            BootLog.Step("cef_trim", "enabled=false");
        }

        if (ParseBoolArg("--keepalive-monitor"))
        {
            CefHost.KeepAliveMonitor = true;
        }

        // O3（2026-10-24）：实例存活可感知——launch.ps1 用环境变量/参数告诉进程
        // 「你受不受监督」「预期活多久」，agent.health 直接回显，调用方在采集之前就知道
        // 这个实例会不会随会话死，而不是 1 分钟后连接被拒才发现。
        var supervisedEnv = Environment.GetEnvironmentVariable("SECBROWSER_SUPERVISED");
        CefHost.Supervised = CefHost.KeepAliveMonitor
            || ParseBoolArg("--supervised")
            || string.Equals(supervisedEnv, "1", StringComparison.Ordinal);
        CefHost.ExpectedLifetimeSec = ParseIntArg("--expected-lifetime-sec");
        BootLog.Step("supervision", $"supervised={CefHost.Supervised} expectedLifetimeSec={CefHost.ExpectedLifetimeSec?.ToString() ?? "null"}");

        // O18(2026-10-14): --Warmup 启动预热——占好首 renderer 入回收池，首个 newTab 直接命中池。
        // 隐含开启池（池未启用时置 3，同 headless 默认值）；不传该参数时行为完全不变。
        bool warmup = ParseBoolArg("--Warmup");
        if (warmup)
        {
            if (CefHost.TabPoolMax <= 0)
            {
                CefHost.TabPoolMax = 3;
            }

            LogService.Info("启动参数 --Warmup 已启用：启动后预热首 renderer 入标签回收池");
            BootLog.Step("warmup", "requested=true");
        }

        MainWindow = new MainWindow(Services);
        MainWindow.Activate();
        StartFocusListener();

        if (warmup)
        {
            BackgroundWork.Run("warmup-tab-pool", WarmupTabPoolAsync);
        }
    }

    /// <summary>O18: 等 CEF 就绪后创建 about:blank 闲标签并立即入池，供首个 newTab 复用。</summary>
    private static async Task WarmupTabPoolAsync()
    {
        try
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            while (!CefHost.Instance.IsInitialized && sw.Elapsed < TimeSpan.FromSeconds(30))
            {
                await Task.Delay(200).ConfigureAwait(false);
            }

            if (!CefHost.Instance.IsInitialized)
            {
                BootLog.Step("warmup", "SKIPPED reason=cef_not_initialized");
                return;
            }

            // 等 MainWindow 首标签建立（其 renderer 已驻留），再补闲标签入池
            await Task.Delay(1500).ConfigureAwait(false);

            // 先批量创建、再批量入池——避免"边建边入池"被下一次 CreateBrowser 从池里取走（自回收）
            int created = 0;
            int pooled = 0;
            var warm = new System.Collections.Generic.List<Core.Cef.BrowserTab>();
            while (created < 2 && CefHost.Instance.TabPoolCount < CefHost.TabPoolMax)
            {
                warm.Add(CefHost.Instance.CreateBrowser("about:blank", null, null));
                created++;
            }

            foreach (var t in warm)
            {
                if (CefHost.Instance.TryReturnToPool(t.Browser, t.HostForm))
                {
                    pooled++;
                }
                else
                {
                    t.Dispose();
                }
            }

            BootLog.Step("warmup", $"created={created} pooled={pooled} poolCount={CefHost.Instance.TabPoolCount}");
            LogService.Info($"Warmup 完成：创建 {created} 闲标签，入池 {pooled}，池计数 {CefHost.Instance.TabPoolCount}");
        }
        catch (Exception ex)
        {
            LogService.Error("Warmup 预热失败（不影响启动）", ex);
            BootLog.Step("warmup", $"FAILED reason=\"{ex.Message.Replace("\"", "'")}\"");
        }
    }

    /// <summary>Returns true if this process becomes the sole instance.</summary>
    private static bool TryAcquireSingleInstance()
    {
        var mutex = new Mutex(false, MutexName);
        try
        {
            if (mutex.WaitOne(0))
            {
                _singleInstanceMutex = mutex;
                return true;
            }
        }
        catch (AbandonedMutexException)
        {
            // Previous instance crashed without releasing it; we own it now.
            _singleInstanceMutex = mutex;
            return true;
        }

        mutex.Dispose();
        return false;
    }

    private static void SignalExistingInstance()
    {
        try
        {
            using var ev = new EventWaitHandle(false, EventResetMode.AutoReset, FocusName);
            ev.Set();
        }
        catch
        {
            // ignore
        }
    }

    private static bool ParseBoolArg(string name)
    {
        var args = Environment.GetCommandLineArgs();
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i].Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static int? ParseIntArg(string name)
    {
        var args = Environment.GetCommandLineArgs();
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i].Equals(name, StringComparison.OrdinalIgnoreCase)
                && int.TryParse(args[i + 1], out int v) && v >= 0)
            {
                return v;
            }
        }

        return null;
    }

    internal static bool WantsDisableHttp2(string[] args)
    {
        foreach (string arg in args)
        {
            if (string.Equals(arg, "--disable-http2", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string? ParseProxyArg() => NormalizeProxyValue(ParseProxyArgRaw());

    /// <summary>
    /// CEF 的 --proxy-server 需要 scheme；文档里长期写的是 host:port。
    /// 不带 scheme 时补 http://，否则代理不生效且导航直接失败（2026-11 实测）。
    /// </summary>
    internal static string? NormalizeProxyValue(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string value = raw.Trim();
        return value.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase)
            ? value
            : "http://" + value;
    }

    private static string? ParseProxyArgRaw()
    {
        var args = Environment.GetCommandLineArgs();
        for (int i = 0; i < args.Length; i++)
        {
            var a = args[i];
            if (a.Equals("--proxy", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                return args[i + 1];
            }

            if (a.StartsWith("--proxy=", StringComparison.OrdinalIgnoreCase))
            {
                return a.Substring("--proxy=".Length);
            }
        }

        return null;
    }

    private static void StartFocusListener()
    {
        _focusEvent = new EventWaitHandle(false, EventResetMode.AutoReset, FocusName);
        ThreadPool.QueueUserWorkItem(_ =>
        {
            while (true)
            {
                try
                {
                    if (!_focusEvent.WaitOne(Timeout.Infinite))
                    {
                        break;
                    }

                    var w = MainWindow;
                    w?.DispatcherQueue?.TryEnqueue(() => w.Activate());
                }
                catch
                {
                    break;
                }
            }
        });
    }
}