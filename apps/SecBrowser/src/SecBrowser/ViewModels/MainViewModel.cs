using CommunityToolkit.Mvvm.ComponentModel;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Logging;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Sources;

namespace SecBrowser.ViewModels;

/// <summary>
/// §2.4 MVVM 增量：地址栏/加载态/抓包桥接等非窗口逻辑从 MainWindow 后台代码抽出。
/// 视图层仅做绑定同步（AddressBar.Text ↔ AddressText、LoadingRing ↔ IsLoading）；
/// CEF/hwnd 嵌入等必须留在 code-behind 的视图职责不迁入。
/// </summary>
public sealed partial class MainViewModel : ObservableObject
{
    private readonly PacketInterceptorService _capture;

    [ObservableProperty]
    private string _addressText = string.Empty;

    [ObservableProperty]
    private bool _isLoading;

    public MainViewModel(PacketInterceptorService capture)
    {
        _capture = capture;
    }

    /// <summary>地址栏输入规范化：无 scheme 补 https://（与原 NavigateToAddress 逻辑等价）。</summary>
    public static string? NormalizeAddress(string? input)
    {
        string? url = input?.Trim();
        if (string.IsNullOrEmpty(url))
        {
            return null;
        }

        if (!url.Contains("://"))
        {
            url = "https://" + url;
        }

        return url;
    }

    /// <summary>
    /// F 阶段：把「地址栏回车 → 打开网址」的决策从窗口后台代码迁到这里。
    /// 视图只负责把输入框文本交进来并执行 <see cref="NavigateRequested"/>。
    /// 返回是否应发起导航（未初始化 / 输入为空时不导航）。
    /// </summary>
    public bool TryRequestNavigate(string? rawAddress)
    {
        string? url = NormalizeAddress(rawAddress);
        if (url == null)
        {
            return false;
        }

        NavigateRequested?.Invoke(url);
        return true;
    }

    /// <summary>视图订阅：窗口据此在活动标签里加载 <paramref name="url"/>。</summary>
    public event Action<string>? NavigateRequested;

    /// <summary>标签页标题变化（视图据此更新 TabViewItem.Header）。</summary>
    public void UpdateTabTitle(string title) => TabTitle = title;

    /// <summary>当前标签的展示状态（地址栏 + 加载圈），由 ActiveTabChanged 触发。</summary>
    [ObservableProperty]
    private string _tabTitle = string.Empty;

    /// <summary>抓包 → 源码仓桥接（原 MainWindow.OnPacketAdded）：
    /// CEF 网络线程触发，构建源树为非平凡工作——登记到 BackgroundWork 后台化，UI 线程零参与，
    /// 关窗时最多等 2s 收尾。</summary>
    public void OnPacketAdded(PacketModel packet)
    {
        BackgroundWork.Run("sources-add-response", () =>
        {
            try
            {
                _capture.Sources.AddResponse(packet.Url, packet.MimeType, packet.ResponseBody);
            }
            catch (Exception ex)
            {
                LogService.Error("Sources.AddResponse failed", ex);
            }

            return Task.CompletedTask;
        });
    }
}
