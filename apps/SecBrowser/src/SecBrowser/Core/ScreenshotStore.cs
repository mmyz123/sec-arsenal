using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;

namespace SecBrowser.Core;

/// <summary>
/// O80: 截图落盘统一入口。全页 PNG 可达数 MB，原先三处 <c>File.WriteAllBytes</c> 同步写盘
/// 会钉住调用线程（连续截图时叠加），且目录/命名规则复制了三份。统一为异步写。
///
/// H 阶段补充：截图常含登录态/内部接口数据，目录收窄为「仅当前用户」访问，
/// 不再继承父目录可能更宽的 ACL。
/// </summary>
public static class ScreenshotStore
{
    /// <summary>截图目录（%LocalAppData%\SecBrowser\screenshots）。</summary>
    public static string Directory =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SecBrowser",
            "screenshots");

    /// <summary>按时间戳生成不重名的 PNG 路径。</summary>
    public static string NewPath(DateTime? now = null) =>
        Path.Combine(Directory, $"shot_{(now ?? DateTime.Now):yyyyMMdd_HHmmss_ffff}.png");

    /// <summary>异步落盘，返回文件完整路径（失败异常语义与 File.WriteAllBytes 一致）。</summary>
    public static async Task<string> SaveAsync(byte[] png, CancellationToken ct = default)
    {
        EnsurePrivateDirectory(Directory);
        string file = NewPath();
        await File.WriteAllBytesAsync(file, png, ct).ConfigureAwait(false);
        return file;
    }

    /// <summary>
    /// 创建截图目录并确保只有当前用户可访问。
    /// 已存在时仅收紧权限（幂等）；权限设置失败不阻断写盘——截图是诊断输出，
    /// 不该因为 ACL 策略（如非 NTFS 卷）整条 RPC 失败。
    /// </summary>
    internal static void EnsurePrivateDirectory(string path)
    {
        System.IO.Directory.CreateDirectory(path);

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            var info = new DirectoryInfo(path);
            DirectorySecurity security = info.GetAccessControl();

            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                WindowsIdentity.GetCurrent().User!,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            info.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException
                                       or IOException or InvalidOperationException)
        {
            Core.Logging.LogService.Error("截图目录权限收紧失败（继续写盘）", ex);
        }
    }
}
