using System.Collections.Generic;
using System.Linq;
using System.Text;
using Microsoft.UI.Xaml;

namespace SecBrowser.Core.Sources;

/// <summary>A node in the site-source tree: either a folder or a file.</summary>
public sealed class SourceNode
{
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public bool IsFolder { get; set; }
    public string? Content { get; set; }
    public List<SourceNode> Children { get; } = new();

    public Visibility FolderIconVisibility => IsFolder ? Visibility.Visible : Visibility.Collapsed;
    public Visibility FileIconVisibility => IsFolder ? Visibility.Collapsed : Visibility.Visible;
}

/// <summary>
/// Builds a browsable "site source" tree from captured responses. File contents
/// are cached in memory so re-opening a file is instant (no re-fetch), and the
/// same cached store is used by the UI and the Agent (read + search).
/// </summary>
public sealed class SiteSourceStore
{
    private readonly object _gate = new();
    private readonly Dictionary<string, string> _contentByUrl = new();
    private readonly Dictionary<string, SourceNode> _nodesByPath = new();
    private readonly Dictionary<string, SourceNode> _nodeByUrl = new();
    private readonly Queue<string> _order = new();

    /// <summary>Bounds memory on heavy sites: drop content of the oldest file beyond
    /// this count, and never store more than this many bytes of a single file.</summary>
    private const int MaxFiles = 3000;
    private const int MaxContentBytes = 512 * 1024;

    public event Action? Changed;

    public SiteSourceStore()
    {
        // Ensure a root folder exists.
        GetOrCreateFolder("");
    }

    /// <summary>Registers a captured response as a source file if it is textual.</summary>
    public void AddResponse(string url, string mimeType, byte[]? body)
    {
        if (body == null || body.Length == 0)
        {
            return;
        }

        if (!IsTextual(mimeType, body))
        {
            return;
        }

        string content;
        try
        {
            content = Encoding.UTF8.GetString(body);
        }
        catch
        {
            content = Convert.ToBase64String(body);
        }

        // Cap individual file size to bound memory on heavy real-world pages.
        if (content.Length > MaxContentBytes)
        {
            content = content.Substring(0, MaxContentBytes);
        }

        // Only index each URL once (first capture wins, but keep latest on change).
        string key = NormalizeUrl(url);
        bool isNew;
        lock (_gate)
        {
            isNew = !_contentByUrl.ContainsKey(key);
            if (_contentByUrl.TryGetValue(key, out var existing) && existing == content)
            {
                return;
            }

            _contentByUrl[key] = content;
            if (isNew)
            {
                _order.Enqueue(key);
            }

            // Evict oldest file contents beyond the cap (drop body to bound memory).
            while (_contentByUrl.Count > MaxFiles && _order.Count > 0)
            {
                var old = _order.Dequeue();
                if (old != key)
                {
                    _contentByUrl[old] = null!;
                    if (_nodeByUrl.TryGetValue(old, out var oldNode))
                    {
                        oldNode.Content = null;
                    }
                }
            }
        }

        AddToTree(url, content);
    }

    private void AddToTree(string url, string content)
    {
        string path;
        string key = NormalizeUrl(url);
        string name;
        try
        {
            var uri = new Uri(url);
            string host = uri.Host;
            string basePath = host + uri.AbsolutePath;
            path = basePath.TrimEnd('/');
            name = System.IO.Path.GetFileName(uri.AbsolutePath);
            if (string.IsNullOrEmpty(name))
            {
                // Root of a host (e.g. "/") -> treat as index file under the host folder.
                path = host + "/index";
                name = "index.html";
            }
        }
        catch
        {
            path = url;
            name = url;
        }

        string[] segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return;
        }

        SourceNode? node;
        lock (_gate)
        {
            // Walk from root creating folders.
            SourceNode current = GetOrCreateFolder("");
            string currentPath = "";
            for (int i = 0; i < segments.Length - 1; i++)
            {
                currentPath = currentPath + "/" + segments[i];
                current = GetOrCreateFolder(currentPath.TrimStart('/'));
            }

            string filePath = string.Join("/", segments);
            if (_nodesByPath.TryGetValue(filePath, out node))
            {
                node.Content = content;
                return;
            }

            node = new SourceNode
            {
                Name = name,
                Path = filePath,
                IsFolder = false,
                Content = content,
            };
            _nodesByPath[filePath] = node;
            _nodeByUrl[key] = node;
            current.Children.Add(node);
        }

        Changed?.Invoke();
    }

    private SourceNode GetOrCreateFolder(string path)
    {
        if (_nodesByPath.TryGetValue(path, out var existing))
        {
            return existing;
        }

        string name = path;
        if (string.IsNullOrEmpty(path))
        {
            name = "网站源码";
        }
        else
        {
            int idx = path.LastIndexOf('/');
            name = idx >= 0 ? path[(idx + 1)..] : path;
        }

        var folder = new SourceNode
        {
            Name = name,
            Path = path,
            IsFolder = true,
        };
        _nodesByPath[path] = folder;

        // Attach to parent (or root).
        if (!string.IsNullOrEmpty(path))
        {
            int idx = path.LastIndexOf('/');
            string parentPath = idx >= 0 ? path[..idx] : "";
            GetOrCreateFolder(parentPath).Children.Add(folder);
        }

        return folder;
    }

    /// <summary>Returns the top-level nodes (initially shown collapsed).</summary>
    public IReadOnlyList<SourceNode> GetRoots()
    {
        lock (_gate)
        {
            return _nodesByPath.TryGetValue("", out var root) ? root.Children.ToList() : new List<SourceNode>();
        }
    }

    public SourceNode? GetNodeByPath(string path)
    {
        lock (_gate)
        {
            return _nodesByPath.TryGetValue(NormalizePath(path), out var node) ? node : null;
        }
    }

    public string? ReadFile(string path)
    {
        var node = GetNodeByPath(path);
        return node?.Content;
    }

    /// <summary>
    /// Searches all captured file contents for the keyword. Returns up to
    /// maxResults matches with a small context snippet and 1-based line numbers.
    /// Paths use the same "host/path" form as ReadFile/SearchInFile so results
    /// can be passed straight back to readFile.
    ///
    /// Note: the indexed content is the captured HTTP response body (HTML/JS/
    /// CSS/JSON etc.), i.e. what the browser actually received — not the
    /// server-side source. Server-side code (e.g. PHP) is only searchable if it
    /// appears in a response.
    /// </summary>
    public List<SourceMatch> Search(string keyword, int maxResults = 100)
    {
        var results = new List<SourceMatch>();
        if (string.IsNullOrWhiteSpace(keyword))
        {
            return results;
        }

        string needle = keyword;
        List<SourceNode> files;
        lock (_gate)
        {
            files = _nodesByPath.Values.Where(n => !n.IsFolder && n.Content != null).ToList();
        }

        foreach (var file in files)
        {
            string content = file.Content!;
            int searchFrom = 0;
            int line = 1;
            int pos = 0;
            while (results.Count < maxResults)
            {
                int idx = content.IndexOf(needle, searchFrom, StringComparison.OrdinalIgnoreCase);
                if (idx < 0)
                {
                    break;
                }

                // 增量计算行号：从上次扫描位置数到命中位置，整体 O(文件长度) 而非 O(命中数 × 文件长度)。
                for (int i = pos; i < idx; i++)
                {
                    if (content[i] == '\n')
                    {
                        line++;
                    }
                }

                int start = Math.Max(0, idx - 60);
                int len = Math.Min(180, content.Length - start);
                string snippet = (start > 0 ? "…" : "") + content.Substring(start, len).Replace("\n", " ") + "…";

                results.Add(new SourceMatch(file.Path, idx, line, snippet));
                int next = idx + Math.Max(1, needle.Length);
                for (int i = idx; i < next; i++)
                {
                    if (content[i] == '\n')
                    {
                        line++;
                    }
                }

                pos = next;
                searchFrom = next;
            }
        }

        return results;
    }

    /// <summary>
    /// Searches only the given file's content for the keyword, returning every
    /// occurrence with its 1-based line number. Path must use the "host/path"
    /// form (same as ReadFile / source.tree output).
    /// </summary>
    public List<SourceMatch> SearchInFile(string path, string keyword)
    {
        var results = new List<SourceMatch>();
        if (string.IsNullOrWhiteSpace(keyword))
        {
            return results;
        }

        string? content = ReadFile(path);
        if (content == null)
        {
            return results;
        }

        string needle = keyword;
        int searchFrom = 0;
        int line = 1;
        int pos = 0;
        while (true)
        {
            int idx = content.IndexOf(needle, searchFrom, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                break;
            }

            for (int i = pos; i < idx; i++)
            {
                if (content[i] == '\n')
                {
                    line++;
                }
            }

            int start = Math.Max(0, idx - 50);
            int len = Math.Min(160, content.Length - start);
            string snippet = (start > 0 ? "…" : "") + content.Substring(start, len).Replace("\n", " ") + "…";

            results.Add(new SourceMatch(path, idx, line, snippet));
            int next = idx + Math.Max(1, needle.Length);
            for (int i = idx; i < next; i++)
            {
                if (content[i] == '\n')
                {
                    line++;
                }
            }

            pos = next;
            searchFrom = next;
        }

        return results;
    }

    private static bool IsTextual(string mimeType, byte[] body)
    {
        // 性能重构：去掉 ToLowerInvariant() 副本，改用 OrdinalIgnoreCase 包含判断（mime 为 ASCII，语义等价），每次捕获少一次字符串分配。
        var mime = mimeType ?? "";
        if (mime.Contains("text", StringComparison.OrdinalIgnoreCase) ||
            mime.Contains("json", StringComparison.OrdinalIgnoreCase) ||
            mime.Contains("xml", StringComparison.OrdinalIgnoreCase) ||
            mime.Contains("javascript", StringComparison.OrdinalIgnoreCase) ||
            mime.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Heuristic: mostly printable ASCII/UTF-8.
        int binary = 0;
        int sample = Math.Min(body.Length, 512);
        for (int i = 0; i < sample; i++)
        {
            byte b = body[i];
            if (b == 0 || (b < 9))
            {
                binary++;
            }
        }

        return binary < sample / 10;
    }

    private static string NormalizeUrl(string url)
    {
        try
        {
            var uri = new Uri(url);
            return uri.Scheme + "://" + uri.Host + uri.PathAndQuery;
        }
        catch
        {
            return url;
        }
    }

    private static string NormalizePath(string path) => (path ?? "").TrimStart('/');
}

public sealed record SourceMatch(string Path, int Index, int Line, string Snippet);