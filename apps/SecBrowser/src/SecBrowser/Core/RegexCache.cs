using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace SecBrowser.Core;

/// <summary>
/// 进程内共享的正则缓存。把"每次调用 new Regex(pattern, options)"改为按 (pattern, options[, matchTimeout]) 复用已编译实例，
/// 避免重复编译开销。行为与直接 new Regex(...) 完全一致（同一 pattern + options 产出同一匹配结果）。
/// O16(2026-10-14): 增加 matchTimeout 重载——带超时的调用点也能进缓存而不改变超时语义。
/// </summary>
public static class RegexCache
{
    private static readonly ConcurrentDictionary<string, Regex> _cache = new();

    /// <summary>O60: 缓存条目上限——键来自调用方（grep 模式等），无界会永久沉淀编译正则（每条数 KB）。</summary>
    private const int MaxPatterns = 512;

    public static Regex Get(string pattern, RegexOptions options = RegexOptions.None)
    {
        // O42: 统一 OR 进 Compiled——未传 Compiled 的调用方（PacketStore 过滤器、domSearch 等热路径）
        // 由解释器升级为编译正则；key 仍按调用方原始 options 分桶，命中行为不变。
        string key = (int)options + "\u0001" + pattern;
        return GetOrAdd(key, () => new Regex(pattern, options | RegexOptions.Compiled));
    }

    public static Regex Get(string pattern, RegexOptions options, TimeSpan matchTimeout)
    {
        string key = (int)options + "\u0001" + matchTimeout.TotalMilliseconds + "\u0001" + pattern;
        return GetOrAdd(key, () => new Regex(pattern, options | RegexOptions.Compiled, matchTimeout));
    }

    /// <summary>O60: 超上限时淘汰一个条目（缓存只影响复用率，不影响匹配语义）。</summary>
    private static Regex GetOrAdd(string key, Func<Regex> factory)
    {
        if (_cache.Count >= MaxPatterns && !_cache.ContainsKey(key))
        {
            foreach (var k in _cache.Keys)
            {
                _cache.TryRemove(k, out _);
                break;
            }
        }

        return _cache.GetOrAdd(key, _ => factory());
    }
}
