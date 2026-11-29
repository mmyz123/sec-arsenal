using CefSharp;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Logging;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.ViewModels;
using WinRT.Interop;

namespace SecBrowser;

public sealed partial class MainWindow : Window
{
    private readonly PacketInterceptorService _capture;
    private readonly AutomationController _automation;
    private readonly LoginGuard _loginGuard;
    private readonly AgentActions _agentActions;
    private readonly AgentServer _agentServer;
    private readonly List<BrowserTabHost> _tabs = new();
    private readonly Dictionary<BrowserTab, HwndEmbedder> _bridges = new();
    private readonly TabManager _tabManager;
    private readonly MainViewModel _vm;
    private AppWindow? _appWindow;
    private bool _initialized;
    private volatile BrowserTabHost? _activeTabHost;

    public MainWindow(IServiceProvider services)
    {
        InitializeComponent();
        Title = "SecBrowser-Agent";

        // Headless/windowless CEF has no RenderHandler, so the page area stays
        // empty by design. Tell the user instead of leaving a blank panel that
        // looks like a rendering bug.
        if (CefHost.Headless)
        {
            HeadlessNotice.Visibility = Visibility.Visible;
        }

        // §2.4/§2.5：无 view 依赖的服务走 DI 容器；本窗口是 view-bound 组合根
        // （AgentActions 的活动标签/建关切tab 委托必须绑定到本窗口实例）。
        _capture = services.GetRequiredService<PacketInterceptorService>();
        _automation = services.GetRequiredService<AutomationController>();
        _loginGuard = services.GetRequiredService<LoginGuard>();
        _vm = new MainViewModel(_capture);
        // F：导航意图由 VM 决定，窗口只执行「在活动标签里加载」这一视图动作。
        _vm.NavigateRequested += url => CurrentHost?.LoadUrl(url);

        // Create TabManager with delegates for UI-thread browser operations
        _tabManager = new TabManager(
            createBrowser: (url, active) => AgentCreateTab(url),
            closeBrowser: tab => AgentCloseTab(tab),
            switchBrowser: tab => AgentSwitchTab(tab),
            getActiveBrowser: () => _activeTabHost?.Tab);

        // F12 全局钩子（安装在 CEF 泵线程）：无论焦点在哪个窗口，
        // 只要本进程在前台就切换活动标签页的 DevTools 面板。
        F12Hook.ToggleHandler = () =>
        {
            try
            {
                var tab = _activeTabHost?.Tab;
                if (tab == null || tab.HostForm.IsDisposed) return;
                var form = tab.HostForm;
                var browser = tab.Browser;
                if (form.InvokeRequired)
                {
                    form.BeginInvoke((Action)(() => form.ToggleDevTools(browser)));
                }
                else
                {
                    form.ToggleDevTools(browser);
                }
            }
            catch (Exception ex)
            {
                LogService.Error("[F12] toggle 失败", ex);
            }
        };

        _agentActions = new AgentActions(_automation, _loginGuard, _capture.Store, _capture.Intercept,
            _capture.Repeater, _capture.Sources,
            () => _activeTabHost?.Tab,
            ct => Task.CompletedTask,
            _capture.MatchReplace,
            createTab: url => AgentCreateTab(url),
            closeTab: tab => AgentCloseTab(tab),
            switchTab: tab => AgentSwitchTab(tab),
            listTabs: () => RunOnUi(() => _tabs.Select(t => t.Tab).ToList()),
            tabManager: _tabManager,
            router: _capture.InterceptRouter);
        _agentServer = new AgentServer(_agentActions);

        // Window icon from Assets\app.ico
        try
        {
            var iconPath = System.IO.Path.Combine(AppContext.BaseDirectory, "Assets", "app.ico");
            if (System.IO.File.Exists(iconPath))
            {
                var hwnd = WindowNative.GetWindowHandle(this);
                IntPtr hIcon = Core.Interop.NativeMethods.LoadImage(IntPtr.Zero, iconPath,
                    Core.Interop.NativeMethods.IMAGE_ICON, 0, 0, Core.Interop.NativeMethods.LR_LOADFROMFILE);
                if (hIcon != IntPtr.Zero)
                {
                    Core.Interop.NativeMethods.SendMessage(hwnd, Core.Interop.NativeMethods.WM_SETICON,
                        new IntPtr(Core.Interop.NativeMethods.ICON_SMALL), hIcon);
                    Core.Interop.NativeMethods.SendMessage(hwnd, Core.Interop.NativeMethods.WM_SETICON,
                        new IntPtr(Core.Interop.NativeMethods.ICON_BIG), hIcon);
                }
            }
        }
        catch
        {
            // non-fatal
        }

        _capture.Store.PacketAdded += OnPacketAdded;
        Closed += OnWindowClosed;

        RootGrid.Loaded += OnLoaded;
    }

    private void OnWindowClosed(object sender, WindowEventArgs args)
    {
        BootLog.Step("shutdown", "reason=window_closed");

        // 先给已登记的后台任务 2s 收尾（日志落盘/临时文件），再拆 CEF，
        // 否则任务可能在宿主进程退出时被杀在半路。
        try
        {
            bool drained = Core.Agent.BackgroundWork.AwaitAllAsync(TimeSpan.FromSeconds(2))
                .GetAwaiter().GetResult();
            if (!drained)
            {
                Core.Logging.LogService.Warn("[shutdown] 后台任务未在 2s 内完成，继续退出");
            }
        }
        catch (Exception ex)
        {
            Core.Logging.LogService.Warn($"[shutdown] 等待后台任务失败: {ex.Message}");
        }

        if (_appWindow != null)
        {
            _appWindow.Changed -= OnAppWindowChanged;
            _appWindow = null;
        }

        _capture.Store.PacketAdded -= OnPacketAdded;
        _agentServer.Dispose();
        CefHost.Instance.Dispose();
        Core.Logging.BootLog.Drain(); // O10: 确保 boot.log 队列刷尽
        Core.Logging.LogService.Drain(); // O19: 确保日志队列刷尽（ProcessExit 兜底之外的关窗路径）
    }

    private void OnAppWindowChanged(AppWindow sender, AppWindowChangedEventArgs args)
    {
        if (!args.DidPositionChange && !args.DidSizeChange)
        {
            return;
        }

        foreach (var embedder in _bridges.Values)
        {
            embedder.Reposition();
        }
    }

    // ===== Agent-facing tab operations (UI is hidden but features stay callable) =====

    /// <summary>O75: 真异步 UI 桥——等待期间不占用调用线程（新 async 路径优先用它）。</summary>
    private async Task<T> RunOnUiAsync<T>(Func<T> func)
    {
        if (DispatcherQueue.HasThreadAccess)
        {
            return func();
        }

        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!DispatcherQueue.TryEnqueue(() =>
        {
            try
            {
                tcs.TrySetResult(func());
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        }))
        {
            throw new InvalidOperationException("UI 队列不可用（窗口已关闭？）");
        }

        return await tcs.Task.ConfigureAwait(false);
    }

    /// <summary>O75: 真异步 UI 桥（void 重载）。</summary>
    private async Task RunOnUiAsync(Action action)
    {
        if (DispatcherQueue.HasThreadAccess)
        {
            action();
            return;
        }

        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!DispatcherQueue.TryEnqueue(() =>
        {
            try
            {
                action();
                tcs.TrySetResult();
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        }))
        {
            throw new InvalidOperationException("UI 队列不可用（窗口已关闭？）");
        }

        await tcs.Task.ConfigureAwait(false);
    }

    /// <summary>O75: 同步桥仅供 TabManager 的同步契约调用方使用；加 30s 上限，
    /// 把"UI 拥塞时无限阻塞 RPC 线程"降级为明确超时（消除死锁类问题）。</summary>
    private T RunOnUi<T>(Func<T> func)
    {
        if (DispatcherQueue.HasThreadAccess)
        {
            return func();
        }

        var task = RunOnUiAsync(func);
        try
        {
            if (!task.Wait(TimeSpan.FromSeconds(30)))
            {
                throw new TimeoutException("UI 线程 30s 未响应（RunOnUi）");
            }
        }
        catch (AggregateException)
        {
            // 原始异常由下面的 GetAwaiter().GetResult() 按原语义抛出
        }

        return task.GetAwaiter().GetResult();
    }

    /// <summary>O75: 同步桥（void），上限 30s 防死锁。</summary>
    private void RunOnUi(Action action)
    {
        if (DispatcherQueue.HasThreadAccess)
        {
            action();
            return;
        }

        var task = RunOnUiAsync(action);
        try
        {
            if (!task.Wait(TimeSpan.FromSeconds(30)))
            {
                throw new TimeoutException("UI 线程 30s 未响应（RunOnUi）");
            }
        }
        catch (AggregateException)
        {
            // 原始异常由下面的 GetAwaiter().GetResult() 按原语义抛出
        }

        task.GetAwaiter().GetResult();
    }

    private BrowserTab? AgentCreateTab(string? url)
    {
        return RunOnUi(() =>
        {
            try
            {
                AddTab(string.IsNullOrWhiteSpace(url) ? "about:blank" : url, select: true);
                var host = _tabs[^1];
                EmbedTab(host);
                return host.Tab;
            }
            catch (Exception ex)
            {
                LogService.Error("Agent 新建标签页失败", ex);
                return null;
            }
        });
    }

    /// <summary>O76: 关 tab 的非 UI 副作用（拦截通道 + per-tab Agent 状态）——两条路径共用。
    /// 在调用线程执行，不占 UI 线程（DropAll 可能触发 CEF 回调）。</summary>
    private void CleanupTabSideEffects(int tabId)
    {
        try
        {
            _capture.InterceptRouter.RemoveChannel(tabId);
        }
        catch (Exception ex)
        {
            LogService.Error("清理拦截通道失败", ex);
        }

        try
        {
            _agentActions.OnTabClosed(tabId);
        }
        catch (Exception ex)
        {
            LogService.Error("清理 per-tab Agent 状态失败", ex);
        }
    }

    /// <summary>O76: 关 tab 的 UI 侧收尾（必须 UI 线程）——agent 关与手动关共用，杜绝两份清理清单漂移。</summary>
    private void CloseTabCore(BrowserTabHost host)
    {
        var item = BrowserTabs.TabItems.OfType<TabViewItem>()
            .FirstOrDefault(i => i.DataContext == host);
        if (item != null)
        {
            BrowserTabs.TabItems.Remove(item);
        }

        _tabManager.UntrackTab(host.Tab);

        if (_bridges.TryGetValue(host.Tab, out var bridge))
        {
            bridge.Dispose();
            _bridges.Remove(host.Tab);
        }

        host.Dispose();
        _tabs.Remove(host);

        if (_tabs.Count == 0)
        {
            _initialized = false;
        }
    }

    private void AgentCloseTab(BrowserTab tab)
    {
        CleanupTabSideEffects(tab.Id);
        RunOnUi(() =>
        {
            var host = _tabs.FirstOrDefault(t => t.Tab == tab);
            if (host != null)
            {
                CloseTabCore(host);
            }
        });
    }

    private void AgentSwitchTab(BrowserTab tab)
    {
        RunOnUi(() =>
        {
            var host = _tabs.FirstOrDefault(t => t.Tab == tab);
            if (host == null)
            {
                return;
            }

            var item = BrowserTabs.TabItems.OfType<TabViewItem>()
                .FirstOrDefault(i => i.DataContext == host);
            if (item != null)
            {
                BrowserTabs.SelectedItem = item;
            }
        });
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        RootGrid.Loaded -= OnLoaded;

        // Initialize the browser FIRST so the window is always usable, even if
        // the agent server fails to start (e.g. port conflict, or a second
        // instance). Previously a failed AgentServer.Start() aborted this handler
        // before the browser was created, leaving a blank window.
        try
        {
            await InitializeBrowserAsync("http://127.0.0.1/pikachu/index.php");
        }
        catch (Exception ex)
        {
            // async void: never let an exception escape and crash the process.
            LogService.Error("Unhandled error while initializing browser", ex);
            BootLog.Step("cef_init", "FAILED reason=unhandled msg=\"" + ex.Message.Replace("\"", "'") + "\"");
        }

        try
        {
            _agentServer.Start();
            BootLog.Step("ready", "ui_loaded=true");
        }
        catch (Exception ex)
        {
            LogService.Error("Agent 服务启动失败（浏览器仍可正常使用）", ex);
            BootLog.Step("ready", "rpc_failed=true reason=\"" + ex.Message.Replace("\"", "'") + "\"");
        }

        // Keep the embedded CEF windows aligned with the main window while it is
        // dragged or resized. A top-level owned window does not follow its owner
        // automatically (only WS_CHILD does), so we reposition every embedder when
        // the app window's position/size changes.
        try
        {
            IntPtr hwnd = WindowNative.GetWindowHandle(this);
            _appWindow = AppWindow.GetFromWindowId(Win32Interop.GetWindowIdFromWindow(hwnd));
            _appWindow.Changed += OnAppWindowChanged;
        }
        catch
        {
            // non-fatal
        }
    }

    // ===== Browser tab management =====

    private async Task InitializeBrowserAsync(string url)
    {
        if (_initialized)
        {
            return;
        }

        _initialized = true;
        try
        {
            LogService.EnsureStarted();
            LogService.Info($"Opening: {url}");

            if (App.MitmEnabled)
            {
                // 在 CEF 初始化之前把代理拉起来并设为上游，这样浏览器全部流量都经 MITM。
                var started = JsonNode.Parse(JsonSerializer.Serialize(
                    _agentActions.MitmSvc.Start(JsonNode.Parse(
                        "{\"port\":" + App.MitmPort + ",\"decryptSsl\":true}"))))!.AsObject();
                if (started["ok"]?.GetValue<bool>() == true)
                {
                    CefHost.UpstreamProxy = $"http://127.0.0.1:{App.MitmPort}";
                    // 根证书默认不信任；本地代理场景由请求处理器放行自签证书。
                    RequestCaptureHandler.IgnoreCertErrors = true;
                    BootLog.Step("mitm_mode", "proxy_ready port=" + App.MitmPort);
                }
                else
                {
                    BootLog.Step("mitm_mode", "FAILED reason=" + (started["code"]?.ToString() ?? "unknown"));
                }
            }

            CefHost.Instance.Initialize();

            var root = (FrameworkElement)RootGrid;
            IntPtr windowHwnd = WindowNative.GetWindowHandle(this);

            AddTab(url, select: true);

            if (_tabs.Count > 0 && !CefHost.Headless)
            {
                // §3.2 启动优化：原固定 Task.Delay(4000) 改为宿主句柄就绪轮询（典型 ~0.1–0.5s，
                // 4s 上限兜底后仍照旧嵌入，行为不劣于原版）。
                var first = _tabs[0];
                var sw = System.Diagnostics.Stopwatch.StartNew();
                while ((first.Tab.HostFormHandle == IntPtr.Zero || first.Tab.HostForm.IsDisposed)
                       && sw.Elapsed < TimeSpan.FromSeconds(4))
                {
                    await Task.Delay(50);
                }

                EmbedTab(_tabs[0]);
            }
        }
        catch (Exception ex)
        {
            LogService.Error("Failed to initialize browser", ex);
            BootLog.Step("cef_init", "FAILED reason=browser_path msg=\"" + ex.Message.Replace("\"", "'").Substring(0, Math.Min(120, ex.Message.Length)) + "\"");
            LoadingRing.IsActive = false;
            var dialog = new ContentDialog
            {
                Title = "初始化失败",
                Content = ex.Message,
                CloseButtonText = "确定",
                XamlRoot = RootGrid.XamlRoot,
            };
            await dialog.ShowAsync();
        }
    }

    private void AddTab(string url, bool select)
    {
        var host = new BrowserTabHost(url, _capture, OpenPopupAsTab);
        _tabs.Add(host);
        _tabManager.TrackTab(host.Tab);

        var item = new TabViewItem
        {
            Header = "新标签页",
            IconSource = new SymbolIconSource { Symbol = Symbol.Home },
            Content = new Grid(),
            IsClosable = true,
        };
        item.DataContext = host;
        BrowserTabs.TabItems.Add(item);

        // §2.4/F：状态决策在 VM，视图只把结果搬到控件上。
        host.TitleChanged += (s, e) => DispatcherQueue.TryEnqueue(() =>
        {
            _vm.UpdateTabTitle(host.Title);
            item.Header = _vm.TabTitle;
        });
        host.AddressChanged += (s, e) => DispatcherQueue.TryEnqueue(() =>
        {
            if ((TabViewItem?)BrowserTabs.SelectedItem == item)
            {
                SyncActiveTabState(host);
            }
        });
        host.LoadingChanged += (s, e) => DispatcherQueue.TryEnqueue(() =>
        {
            if ((TabViewItem?)BrowserTabs.SelectedItem == item)
            {
                SyncActiveTabState(host);
            }
        });

        if (select)
        {
            BrowserTabs.SelectedItem = item;
            _activeTabHost = host;
        }
    }

    /// <summary>把 VM 的地址/加载态搬到控件（单向：VM 是唯一真相源）。</summary>
    private void SyncActiveTabState(BrowserTabHost host)
    {
        _vm.AddressText = host.Address;
        _vm.IsLoading = host.IsLoading;
        AddressBar.Text = _vm.AddressText;
        LoadingRing.IsActive = _vm.IsLoading;
    }

    private void EmbedTab(BrowserTabHost host)
    {
        if (host.IsEmbedded)
        {
            return;
        }

        if (CefHost.Headless)
        {
            // §3.2：headless 为 windowless OSR，无可见窗口可嵌——跳过 hwnd 嵌入（导航/eval/抓包均不依赖嵌入）
            return;
        }

        var root = (FrameworkElement)RootGrid;
        IntPtr windowHwnd = WindowNative.GetWindowHandle(this);
        var embedder = new HwndEmbedder(host.Tab, BrowserHost, root, windowHwnd);
        embedder.AttachChild(host.Tab.HostFormHandle);
        _bridges[host.Tab] = embedder;
        host.IsEmbedded = true;
    }

    // Called from the CEF LifeSpanHandler when a link/target=_blank opens a popup.
    // We load it into the CURRENT tab instead of spinning up a second
    // ChromiumWebBrowser. Historically, creating a second browser on some sites
    // caused a deterministic libcef native crash (0xc0000005) that took down the
    // whole process; routing the navigation into the existing browser avoids it.
    private void OpenPopupAsTab(string url)
    {
        RunOnUi(() =>
        {
            try
            {
                if (_activeTabHost != null)
                {
                    _activeTabHost.LoadUrl(url);
                }
                else
                {
                    AddTab(url, select: true);
                    EmbedTab(_tabs[^1]);
                }
            }
            catch (Exception ex)
            {
                LogService.Error("处理弹窗跳转失败", ex);
            }
        });
    }

    private void BrowserTabs_AddTabButtonClick(TabView sender, object args)
    {
        if (!_initialized)
        {
            return;
        }

        AddTab("about:blank", select: true);
        var host = _tabs[^1];
        EmbedTab(host);
    }

    private void BrowserTabs_TabCloseRequested(TabView sender, TabViewTabCloseRequestedEventArgs args)
    {
        var item = args.Tab;
        var host = (BrowserTabHost)item.DataContext;

        // O76: 与 agent 关 tab 共用同一套收尾（两条路径不再各维护一份清理清单）
        CleanupTabSideEffects(host.Tab.Id);
        CloseTabCore(host);
    }

    private void BrowserTabs_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (BrowserTabs.SelectedItem is TabViewItem item && item.DataContext is BrowserTabHost host)
        {
            _activeTabHost = host;
            _tabManager.SetActiveTab(host.Tab);
            SyncActiveTabState(host);

            foreach (var pair in _bridges)
            {
                bool isSelected = pair.Key == host.Tab;
                NativeShowHide(pair.Value.ChildHwnd, isSelected);
                if (isSelected)
                {
                    pair.Value.Reposition();
                }
            }
        }
    }

    private static void NativeShowHide(IntPtr hwnd, bool show)
    {
        if (hwnd != IntPtr.Zero)
        {
            Core.Interop.NativeMethods.ShowWindow(hwnd, show ? Core.Interop.NativeMethods.SW_SHOW : Core.Interop.NativeMethods.SW_HIDE);
        }
    }

    // ===== Address bar / navigation =====

    private void AddressBar_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == Windows.System.VirtualKey.Enter)
        {
            NavigateToAddress();
        }
    }

    private void NavigateToAddress()
    {
        if (!_initialized)
        {
            return;
        }

        _vm.TryRequestNavigate(AddressBar.Text);
    }

    private BrowserTabHost? CurrentHost =>
        BrowserTabs.SelectedItem is TabViewItem item && item.DataContext is BrowserTabHost h ? h : null;

    // ===== Packet capture -> source store (Agent reads via source.* RPCs) =====

    private void OnPacketAdded(PacketModel packet)
    {
        // §2.4：桥接逻辑已抽至 MainViewModel（后台 Task.Run 语义不变）。
        _vm.OnPacketAdded(packet);
    }
}
