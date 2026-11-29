using System.Collections.Concurrent;
using System.Text;

namespace SecBrowser.Core.Agent;

/// <summary>
/// 嵌入资源里的注入脚本。脚本从 C# 字符串移到 Assets/Scripts/*.js：
/// 便于 diff、语法高亮和独立测试，运行时通过程序集资源读取，不依赖工作目录。
/// 路径按 "scripts/" 前缀书写，例如 "scripts/cascader/cascader.js"。
/// </summary>
internal static class AgentScripts
{
    private static readonly Lazy<string> _stealth =
        new(LoadStealth, LazyThreadSafetyMode.ExecutionAndPublication);

    private static readonly ConcurrentDictionary<string, Lazy<string>> Cache = new(StringComparer.Ordinal);

    internal static string Stealth => _stealth.Value;

    /// <summary>
    /// 读取并缓存 Assets/Scripts 下的嵌入脚本。找不到资源时抛 <see cref="InvalidOperationException"/>，
    /// 避免把空脚本静默注入页面。
    /// </summary>
    internal static string Load(string relativePath)
    {
        var lazy = Cache.GetOrAdd(
            relativePath,
            static path => new Lazy<string>(() => ReadResource(ToResourceName(path)), LazyThreadSafetyMode.ExecutionAndPublication));
        return lazy.Value;
    }

    internal static string ToResourceName(string relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath))
        {
            throw new ArgumentException("脚本路径不能为空", nameof(relativePath));
        }

        string normalized = relativePath.Replace('\\', '/').TrimStart('/');
        const string scriptsPrefix = "scripts/";
        if (normalized.StartsWith(scriptsPrefix, StringComparison.OrdinalIgnoreCase))
        {
            normalized = normalized.Substring(scriptsPrefix.Length);
        }

        return "SecBrowser.Assets.Scripts." + normalized.Replace('/', '.');
    }

    private static string ReadResource(string resourceName)
    {
        using Stream? stream = typeof(AgentScripts).Assembly.GetManifestResourceStream(resourceName);
        if (stream == null)
        {
            throw new InvalidOperationException($"缺少嵌入脚本资源: {resourceName}");
        }

        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private static string LoadStealth() => ReadResource(ToResourceName("scripts/stealth.js"));
}
