using System.Text.RegularExpressions;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Logging;

namespace SecBrowser.Core.Whitebox;

/// <summary>
/// 白盒联动：把"黑盒请求"映射到本地源码的 handler 文件:行。
/// 机制：(1) 按语言建索引（文件内容 + 路由表）；(2) 由 URL 路径定位脚本文件
/// （框架路由注解/REST 映射优先），再按请求参数名在 handler 内定位到具体行。
/// 索引结果按 repoPath 缓存（修改时间失效），避免重复全量解析。
/// </summary>
public sealed class WhiteboxService
{
    private sealed class FileEntry
    {
        public string RelPath = "";
        public string FullPath = "";
        public string[] Lines = Array.Empty<string>();
        public DateTime Mtime;
    }

    private sealed class RouteEntry
    {
        public string Method = "";
        public string Path = "";
        public string File = "";
        public int Line;
    }

    private sealed class IndexData
    {
        public string Repo = "";
        public DateTime Mtime;
        public List<FileEntry> Files = new();
        public List<RouteEntry> Routes = new();
        public int Symbols;
    }

    private readonly Dictionary<string, IndexData> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    /// <summary>O78: 索引缓存 LRU 上限——每个 IndexData 持有整仓文件行数组，按 repoPath 无界缓存会持续吃内存。</summary>
    private const int MaxCachedIndexes = 3;

    private readonly LinkedList<string> _cacheLru = new();

    /// <summary>O78: 须在 _gate 内调用——刷新访问次序。</summary>
    private void TouchCacheLocked(string repoPath)
    {
        _cacheLru.Remove(repoPath);
        _cacheLru.AddFirst(repoPath);
    }

    /// <summary>O78: 须在 _gate 内调用——超上限淘汰最久未用的索引。</summary>
    private void EvictCacheLocked()
    {
        while (_cache.Count > MaxCachedIndexes && _cacheLru.Last != null)
        {
            string key = _cacheLru.Last.Value;
            _cacheLru.RemoveLast();
            _cache.Remove(key);
        }
    }

    private static readonly Dictionary<string, string[]> LangExt = new(StringComparer.OrdinalIgnoreCase)
    {
        ["php"] = new[] { ".php", ".php3", ".php4", ".phtml" },
        ["js"] = new[] { ".js", ".ts", ".tsx", ".jsx", ".mjs" },
        ["java"] = new[] { ".java", ".kt" },
        ["py"] = new[] { ".py" },
    };

    // 路由注解/映射：METHOD PATH  -> (method, pathTemplate)
    private static readonly Regex RouteRegex = new(
        "(?i)\\b(?:app|router|group|server|r)\\b[^;{]*?\\.(?:get|post|put|delete|patch|options|head)\\s*\\(\\s*[\"']([^\"']+)[\"']" +
        "|@(?:Get|Post|Put|Delete|Patch|RequestMapping)\\s*(?:\\([^)]*?value\\s*=\\s*)?[\"']([^\"']+)[\"']" +
        "|@(?:GetMapping|PostMapping|PutMapping|DeleteMapping)\\s*\\([\"']([^\"']+)[\"']",
        RegexOptions.Compiled);

    /// <summary>O40：同步保留（内部转发 IndexAsync），新路径请用 IndexAsync。</summary>
    public object Index(string repoPath, string lang, bool force)
        => IndexAsync(repoPath, lang, force, CancellationToken.None).GetAwaiter().GetResult();

    /// <summary>O40：文件读取走 ReadAllLinesAsync（大仓库索引不再阻塞派发线程）。</summary>
    public async Task<object> IndexAsync(string repoPath, string lang, bool force, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(repoPath) || !Directory.Exists(repoPath))
        {
            throw RpcException.NotFound($"仓库路径不存在: {repoPath}", "repoPath");
        }

        var di = new DirectoryInfo(repoPath);
        DateTime mtime = di.LastWriteTimeUtc;
        lock (_gate)
        {
            if (!force && _cache.TryGetValue(repoPath, out var existing) && existing.Mtime == mtime)
            {
                TouchCacheLocked(repoPath);
                return new { ok = true, cached = true, files = existing.Files.Count, symbols = existing.Symbols, routes = existing.Routes.Count, indexedAt = existing.Mtime.ToString("o") };
            }
        }

        var exts = LangExt.TryGetValue(lang, out var e) ? e : null;
        var files = new List<FileEntry>();
        var routes = new List<RouteEntry>();

        foreach (var fi in Walk(repoPath))
        {
            ct.ThrowIfCancellationRequested();
            if (exts != null && !exts.Contains(fi.Extension, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            if (fi.Length > 4 * 1024 * 1024)
            {
                continue; // skip huge files
            }

            string[] lines;
            try
            {
                lines = await File.ReadAllLinesAsync(fi.FullName, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                continue;
            }

            var rel = MakeRelative(repoPath, fi.FullName);
            files.Add(new FileEntry { RelPath = rel, FullPath = fi.FullName, Lines = lines, Mtime = fi.LastWriteTimeUtc });

            // 路由扫描
            for (int i = 0; i < lines.Length; i++)
            {
                var m = RouteRegex.Match(lines[i]);
                if (m.Success)
                {
                    string path = m.Groups[1].Value ?? m.Groups[2].Value ?? m.Groups[3].Value ?? "";
                    if (!string.IsNullOrEmpty(path))
                    {
                        string method = InferMethod(lines[i]);
                        routes.Add(new RouteEntry { Method = method, Path = NormalizeRoute(path), File = rel, Line = i + 1 });
                    }
                }
            }
        }

        int symbols = files.Sum(f => f.Lines.Length);
        var idx = new IndexData { Repo = repoPath, Mtime = mtime, Files = files, Routes = routes, Symbols = symbols };
        lock (_gate)
        {
            _cache[repoPath] = idx;
            TouchCacheLocked(repoPath);
            EvictCacheLocked();
        }

        LogService.Info($"whitebox 索引完成: {repoPath} ({files.Count} 文件, {routes.Count} 路由)");
        return new { ok = true, cached = false, files = files.Count, symbols, routes = routes.Count, indexedAt = mtime.ToString("o") };
    }

    /// <summary>O40：同步保留（转发 MapAsync），新路径请用 MapAsync。</summary>
    public object Map(string repoPath, string method, string url, bool force)
        => MapAsync(repoPath, method, url, force, CancellationToken.None).GetAwaiter().GetResult();

    /// <summary>Ensure the index for this repo path is available: reuse the cache unless
    /// force is set, otherwise index (guessing the language by extension) first.</summary>
    private async Task<IndexData> EnsureIndexAsync(string repoPath, bool force, CancellationToken ct)
    {
        IndexData? idx = null;
        lock (_gate)
        {
            if (!force && _cache.TryGetValue(repoPath, out idx))
            {
                TouchCacheLocked(repoPath);
            }
        }

        if (idx == null || force)
        {
            // 默认按扩展名猜测语言再索引
            string lang = GuessLang(repoPath);
            await IndexAsync(repoPath, lang, force, ct).ConfigureAwait(false);
            lock (_gate)
            {
                if (!_cache.TryGetValue(repoPath, out idx))
                {
                    throw new InvalidOperationException("索引失败");
                }

                TouchCacheLocked(repoPath);
            }
        }

        return idx!;
    }

    /// <summary>Split the request URL into a normalised route path and its query parameter
    /// names. A full URL has scheme+host stripped first; a path-only input is unchanged.</summary>
    private static (string NormPath, string ScriptName, List<string> ParamNames) ParseRequestTarget(string url)
    {
        // 解析 URL：路径 + 参数（全 URL 输入先剥 scheme+host，#23 修复；path-only 行为不变）
        string pathOnly = StripSchemeHost(url);
        var qIndex = pathOnly.IndexOf('?');
        var paramNames = new List<string>();
        if (qIndex >= 0)
        {
            var q = pathOnly.Substring(qIndex + 1);
            pathOnly = pathOnly.Substring(0, qIndex);
            foreach (var kv in q.Split('&'))
            {
                if (kv.Length == 0)
                {
                    continue;
                }

                var name = kv.Split('=')[0];
                if (!string.IsNullOrEmpty(name) && !paramNames.Contains(name))
                {
                    paramNames.Add(name);
                }
            }
        }

        return (NormalizeRoute(pathOnly), Path.GetFileName(pathOnly).ToLowerInvariant(), paramNames);
    }

    /// <summary>Locate the handler: route table match first (method + path prefix), then by
    /// script file name. Returns the route (nullable), target file, handler line and file.</summary>
    private static (RouteEntry? Route, FileEntry? Target, int HandlerLine, string FileOut) LocateTarget(
        IndexData idx, string method, string normPath, string scriptName)
    {
        // 1) 路由匹配（method+路径前缀）
        RouteEntry? route = null;
        foreach (var rt in idx.Routes)
        {
            if ((string.IsNullOrEmpty(rt.Method) || string.IsNullOrEmpty(method) ||
                 string.Equals(rt.Method, method, StringComparison.OrdinalIgnoreCase)) &&
                RouteMatches(rt.Path, normPath))
            {
                route = rt;
                break;
            }
        }

        FileEntry? target = null;
        int handlerLine = 0;
        string fileOut = "";
        if (route != null)
        {
            target = idx.Files.FirstOrDefault(f => f.RelPath == route.File);
            handlerLine = route.Line;
            fileOut = route.File;
        }
        else
        {
            // 2) 按脚本文件名定位
            target = idx.Files.FirstOrDefault(f => f.RelPath.ToLowerInvariant().EndsWith(scriptName))
                     ?? idx.Files.FirstOrDefault(f => Path.GetFileName(f.RelPath).ToLowerInvariant() == scriptName);
            if (target != null)
            {
                fileOut = target.RelPath;
            }
        }

        return (route, target, handlerLine, fileOut);
    }

    /// <summary>Build the evidence trail: route hit, per-parameter usage lines (matched or
    /// explicitly reported as not found), and the SQL execution point near the handler.</summary>
    private static (List<object> CallChain, List<object> Matches) BuildCallChain(
        IndexData idx, RouteEntry? route, FileEntry? target, int handlerLine, List<string> paramNames)
    {
        var callChain = new List<object>();
        var matches = new List<object>();

        if (route != null)
        {
            callChain.Add(new { file = route.File, line = route.Line, kind = "route" });
        }

        // 3) 按参数名定位用法行
        foreach (var p in paramNames)
        {
            var found = FindParamUsage(idx, target, p);
            if (found != null)
            {
                matches.Add(new { param = p, file = found.File, line = found.Line, snippet = found.Snippet });
                callChain.Add(new { file = found.File, line = found.Line, kind = "param:" + p });
            }
            else
            {
                matches.Add(new { param = p, file = (string?)null, line = 0, snippet = (string?)null });
            }
        }

        // 4) 简单调用链：handler 附近找 SQL 执行点
        if (target != null)
        {
            var sql = FindSqlExecution(target, handlerLine);
            if (sql != null)
            {
                callChain.Add(new { file = target.RelPath, line = sql.Line, kind = "sql", snippet = sql.Snippet });
            }
        }

        return (callChain, matches);
    }

    /// <summary>O40：缓存未命中时 await IndexAsync（不再在 _gate 锁内 sync-over-async）。</summary>
    public async Task<object> MapAsync(string repoPath, string method, string url, bool force, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(repoPath) || !Directory.Exists(repoPath))
        {
            throw RpcException.NotFound($"仓库路径不存在: {repoPath}", "repoPath");
        }

        var idx = await EnsureIndexAsync(repoPath, force, ct).ConfigureAwait(false);

        var (normPath, scriptName, paramNames) = ParseRequestTarget(url);
        var (route, target, handlerLine, fileOut) = LocateTarget(idx, method, normPath, scriptName);
        var (callChain, matches) = BuildCallChain(idx, route, target, handlerLine, paramNames);

        return new
        {
            ok = true,
            file = fileOut,
            line = handlerLine,
            routes = idx.Routes.Count,
            callChain,
            paramsFound = matches,
        };
    }

    private static IEnumerable<FileInfo> Walk(string root)
    {
        var dir = new DirectoryInfo(root);
        FileInfo[] files;
        try
        {
            files = dir.GetFiles();
        }
        catch
        {
            yield break;
        }

        foreach (var f in files)
        {
            yield return f;
        }

        foreach (var sub in SafeDirs(dir))
        {
            foreach (var f in Walk(sub.FullName))
            {
                yield return f;
            }
        }
    }

    private static IEnumerable<DirectoryInfo> SafeDirs(DirectoryInfo dir)
    {
        DirectoryInfo[] subs;
        try
        {
            subs = dir.GetDirectories();
        }
        catch
        {
            yield break;
        }

        foreach (var s in subs)
        {
            if (s.Name is ".git" or "node_modules" or "vendor" or "bin" or "obj" or ".idea" or "dist" or "build")
            {
                continue;
            }

            yield return s;
        }
    }

    private sealed record ParamHit(string File, int Line, string Snippet);

    /// <summary>O60: 参数名正则统一走 RegexCache（带容量上限），不再按参数名另建无界缓存。</summary>
    private static List<Regex> GetParamPatterns(string param)
    {
        string p = Regex.Escape(param);
        return new List<Regex>
        {
            SecBrowser.Core.RegexCache.Get($@"\$(_GET|_POST|_REQUEST|_COOKIE|HTTP_RAW_POST_DATA|_SERVER)\s*\[['""<]?{p}['""]?\]", RegexOptions.IgnoreCase),
            SecBrowser.Core.RegexCache.Get($@"(?:req\.(?:query|body|params)|request\.(?:args|form|json|values|GET|POST|body|query))\b[^\n;{{}}]*?{p}", RegexOptions.IgnoreCase),
            SecBrowser.Core.RegexCache.Get($@"request\.get(?:Parameter|Attribute)\s*\(\s*['""]{p}['""]", RegexOptions.IgnoreCase),
            SecBrowser.Core.RegexCache.Get($@"(?:get|post|put|delete)[""'\s(]+{p}", RegexOptions.IgnoreCase),
        };
    }

    private static ParamHit? FindParamUsage(IndexData idx, FileEntry? preferred, string param)
    {
        var patterns = GetParamPatterns(param);

        if (preferred != null)
        {
            var hit = ScanFile(preferred, param, patterns);
            if (hit != null)
            {
                return hit;
            }
        }

        foreach (var f in idx.Files)
        {
            var hit = ScanFile(f, param, patterns);
            if (hit != null)
            {
                return hit;
            }
        }

        return null;
    }

    private static ParamHit? ScanFile(FileEntry f, string param, List<Regex> patterns)
    {
        for (int i = 0; i < f.Lines.Length; i++)
        {
            var line = f.Lines[i];
            if (line.Contains(param, StringComparison.OrdinalIgnoreCase) &&
                patterns.Any(p => p.IsMatch(line)))
            {
                return new ParamHit(f.RelPath, i + 1, line.Trim());
            }
        }

        return null;
    }

    private static readonly System.Text.RegularExpressions.Regex _sqlRegex =
        new(@"(?i)(select|insert\s+into|update\s+\w+\s+set|delete\s+from|query\s*\(|mysqli_|->execute|prepare\s*\(|executeQuery)", System.Text.RegularExpressions.RegexOptions.Compiled);

    private static ParamHit? FindSqlExecution(FileEntry f, int nearLine)
    {
        var sqlRe = _sqlRegex;
        int start = Math.Max(0, nearLine - 1);
        int end = Math.Min(f.Lines.Length, start + 40);
        for (int i = start; i < end; i++)
        {
            if (sqlRe.IsMatch(f.Lines[i]))
            {
                return new ParamHit(f.RelPath, i + 1, f.Lines[i].Trim());
            }
        }

        return null;
    }

    private static bool RouteMatches(string routePath, string reqPath)
    {
        if (string.Equals(routePath, reqPath, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // 支持 :param / {param} 模板前缀匹配
        var routeParts = routePath.Split('/');
        var reqParts = reqPath.Split('/');
        if (routeParts.Length != reqParts.Length)
        {
            return false;
        }

        for (int i = 0; i < routeParts.Length; i++)
        {
            if (routeParts[i].StartsWith(":") || routeParts[i].StartsWith("{") || routeParts[i].StartsWith("*"))
            {
                continue;
            }

            if (!string.Equals(routeParts[i], reqParts[i], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private static string InferMethod(string line)
    {
        var m = Regex.Match(line, @"(?i)\b(get|post|put|delete|patch|options|head)\b");
        return m.Success ? m.Groups[1].Value.ToLowerInvariant() : "";
    }

    /// <summary>#23：全 URL 输入（scheme://host[:port]/path）剥为 path 部分；path-only 原样返回，无路径补 "/"。</summary>
    private static string StripSchemeHost(string url)
    {
        int schemeIdx = url.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx < 0)
        {
            return url;
        }

        int pathStart = url.IndexOf('/', schemeIdx + 3);
        return pathStart < 0 ? "/" : url.Substring(pathStart);
    }

    private static string NormalizeRoute(string p)
    {
        p = p.Split('?')[0];
        if (p.Length > 1 && p.EndsWith("/"))
        {
            p = p.Substring(0, p.Length - 1);
        }

        return p.ToLowerInvariant();
    }

    private static string MakeRelative(string root, string full)
    {
        if (full.StartsWith(root, StringComparison.OrdinalIgnoreCase))
        {
            var rel = full.Substring(root.Length).TrimStart('\\', '/');
            return rel;
        }

        return full;
    }

    private static string GuessLang(string repo)
    {
        var dir = new DirectoryInfo(repo);
        if (dir.GetFiles("*.php", SearchOption.TopDirectoryOnly).Length > 0)
        {
            return "php";
        }

        if (dir.GetFiles("*.py", SearchOption.TopDirectoryOnly).Length > 0)
        {
            return "py";
        }

        if (dir.GetFiles("*.java", SearchOption.TopDirectoryOnly).Length > 0)
        {
            return "java";
        }

        return "js";
    }
}
