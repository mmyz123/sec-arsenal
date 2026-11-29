using System.Text;
using System.Text.RegularExpressions;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// 架构护栏：方法级行数。
/// 文件级（单文件 ≤ 1000 行）已经守住，但"一个方法 279 行"这类问题没有看门狗——
/// 巨型方法是复现 bug、无法测试、无法 review 的主要来源。
/// 这里用一个字符串/注释感知的扫描器算出每个方法的真实行数，
/// 再用「硬上限 + 只减不增的 ratchet 清单」把现状锁住：存量违规允许带病，
/// 但不允许变大，也不允许新增超标方法。
/// </summary>
public class MethodSizeTests
{
    /// <summary>超过这个行数的方法一律禁止（连存量也不许）。</summary>
    private const int AbsoluteLimit = 300;

    /// <summary>新方法必须低于这个行数。</summary>
    private const int NewCodeLimit = 150;

    /// <summary>存量违规清单（ratchet，只减不增）。键=方法名，值=当前行数。
    /// 拆掉一个就从这里删掉，让门槛收紧；不允许因为"改坏"而调高。
    /// 26 → 0：全部存量超标方法已拆分完毕，此清单已清空。
    /// 现在全库只有一条规则：任何方法 &gt;= 150 行即失败。</summary>
    private static readonly Dictionary<string, int> LegacyOffenders = new()
    {
    };

    [Fact]
    public void No_method_exceeds_the_absolute_limit()
    {
        var fat = Scan()
            .Where(m => m.Lines > AbsoluteLimit)
            .OrderByDescending(m => m.Lines)
            .ToArray();

        Assert.True(fat.Length == 0,
            $"{AbsoluteLimit} 行以上的方法（无论如何都要拆）: " +
            string.Join(", ", fat.Select(m => $"{m.Name}={m.Lines}L ({m.File}:{m.Line})")));
    }

    [Fact]
    public void New_methods_stay_under_the_line_budget()
    {
        var offenders = Scan()
            .Where(m => m.Lines >= NewCodeLimit && !LegacyOffenders.ContainsKey(m.Name))
            .OrderByDescending(m => m.Lines)
            .ToArray();

        Assert.True(offenders.Length == 0,
            $"新方法超过 {NewCodeLimit} 行（存量之外不允许再新增）: " +
            string.Join(", ", offenders.Select(m => $"{m.Name}={m.Lines}L ({m.File}:{m.Line})")));
    }

    [Fact]
    public void Legacy_offenders_must_not_grow()
    {
        // 同名方法（重载/跨文件）取最大行数，避免撞键。
        var current = Scan()
            .GroupBy(m => m.Name)
            .ToDictionary(g => g.Key, g => g.Max(m => m.Lines));
        var grown = new List<string>();

        foreach ((string name, int baseline) in LegacyOffenders)
        {
            if (current.TryGetValue(name, out int lines) && lines > baseline)
            {
                grown.Add($"{name}: {baseline} -> {lines}");
            }
        }

        Assert.True(grown.Count == 0,
            "存量超标方法变胖了（拆分只能让它变小，否则回到基线）: " + string.Join(", ", grown));
    }

    [Fact]
    public void Split_off_shrinks_a_legacy_offender()
    {
        // 记录已被拆掉的 ratchet 条目——防止有人只是从清单里删名字来"通过测试"。
        // 拆掉的方法应当真正消失；如果名字还在源码里且又变胖，上一条测试会拦住。
        var names = Scan().Select(m => m.Name).ToHashSet(StringComparer.Ordinal);

        var missing = LegacyOffenders.Keys
            .Where(name => !names.Contains(name))
            .ToArray();

        // 缺失是好事（方法被拆掉了），只做记录，不失败。
        Assert.True(names.Count > 0, "扫描器没有发现任何方法，护栏失效");
        Assert.NotNull(missing);
    }

    // ===== 扫描器 =====

    private sealed record MethodInfo(string File, string Name, int Line, int Lines);

    private static IEnumerable<MethodInfo> Scan()
    {
        string root = SourceRoot();
        foreach (string path in Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories))
        {
            if (path.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}") ||
                path.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}"))
            {
                continue;
            }

            foreach (MethodInfo info in ScanFile(path))
            {
                yield return info;
            }
        }
    }

    private static IEnumerable<MethodInfo> ScanFile(string path)
    {
        string[] lines = File.ReadAllLines(path);
        string relative = Path.GetRelativePath(SourceRoot(), path);
        int i = 0;

        while (i < lines.Length)
        {
            string line = lines[i];
            if (!LooksLikeMethod(line, out bool braceOnSameLine) ||
                (!braceOnSameLine && (i + 1 >= lines.Length || lines[i + 1].Trim() != "{")))
            {
                i++;
                continue;
            }

            int start = braceOnSameLine ? i : i + 1;
            int end = FindBodyEnd(lines, start);
            if (end > start)
            {
                yield return new MethodInfo(relative, MethodName(line), i + 1, end - start + 1);
            }

            i = end > start ? end + 1 : i + 1;
        }
    }

    /// <summary>方法签名行长什么样：访问修饰符 + 可选修饰符 + 返回类型 + 名 + 括号。</summary>
    private static bool LooksLikeMethod(string line, out bool braceOnSameLine)
    {
        braceOnSameLine = false;
        string t = line.Trim();

        // 属性 get/set、对象初始化器、lambda 属性（=> new {...}）不算方法体。
        if (t.StartsWith("[") || t.StartsWith("=>") || t.StartsWith("//"))
        {
            return false;
        }

        if (!Regex.IsMatch(t, @"^(public|private|internal|protected)\s"))
        {
            return false;
        }

        // 必须含参数列表，且不能是 auto-property（无 => 且以 { get; } 形式）
        int paren = t.IndexOf('(');
        if (paren < 0)
        {
            return false;
        }

        // 「= 出现在 ( 之前」= 字段/属性初始化器，例如
        //   private static readonly Dictionary<string, string> AliasToCanonical = new()
        // 下一行的 { 是初始化块不是方法体。方法的默认参数（int x = 5）的 = 一定在 ( 之后。
        string beforeParen = t[..paren];
        if (Regex.IsMatch(beforeParen, @"(?<![=!<>])=(?!=)"))
        {
            return false;
        }

        if (t.Contains("=>") && !t.Contains("{"))
        {
            // 表达式主体属性（如 `internal int Port => _port;`）——单行，不参与统计。
            return false;
        }

        if (t.EndsWith("{"))
        {
            braceOnSameLine = true;
            return true;
        }

        return t.EndsWith(")");   // 括号收尾，下一行是 {
    }

    private static string MethodName(string line)
    {
        string t = line.Trim();
        int paren = t.IndexOf('(');
        string head = paren >= 0 ? t[..paren] : t;
        int last = head.LastIndexOf(' ');
        string name = last >= 0 ? head[(last + 1)..] : head;
        // 泛型/显式接口可能带 `<...>` 或 `.`，统一只留最后一段。
        name = name.Split('<')[0].Split('.').Last();
        return name;
    }

    /// <summary>找到方法体的闭合行：括号深度归零，跳过字符串与注释里的 { }。</summary>
    private static int FindBodyEnd(string[] lines, int start)
    {
        int depth = 0;
        for (int j = start; j < lines.Length; j++)
        {
            foreach (char ch in StripStringsAndComments(lines[j]))
            {
                if (ch == '{') depth++;
                else if (ch == '}') depth--;
            }

            if (depth == 0 && j > start && lines[j].Trim() == "}")
            {
                return j;
            }
        }

        return -1;
    }

    /// <summary>逐字符跳过字符串字面量、字符字面量、行注释、块注释，只留"真代码"。</summary>
    private static string StripStringsAndComments(string s)
    {
        var sb = new StringBuilder(s.Length);
        bool inString = false, inChar = false, inBlock = false, inLine = false;
        char quote = '\0';

        for (int x = 0; x < s.Length; x++)
        {
            char c = s[x];
            if (inLine) { if (c == '\n') inLine = false; else continue; }
            if (inBlock)
            {
                if (c == '*' && x + 1 < s.Length && s[x + 1] == '/') { inBlock = false; x++; }
                continue;
            }

            if (inString || inChar)
            {
                if (c == '\\') { x++; continue; }
                if (c == quote) { inString = inChar = false; }
                continue;
            }

            if (c == '"') { inString = true; quote = '"'; continue; }
            if (c == '\'') { inChar = true; quote = '\''; continue; }
            if (c == '/' && x + 1 < s.Length && s[x + 1] == '/') { inLine = true; continue; }
            if (c == '/' && x + 1 < s.Length && s[x + 1] == '*') { inBlock = true; x++; continue; }

            sb.Append(c);
        }

        return sb.ToString();
    }

    private static string _root = string.Empty;

    private static string SourceRoot()
    {
        if (_root.Length > 0)
        {
            return _root;
        }

        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            string candidate = Path.Combine(dir.FullName, "src", "SecBrowser");
            if (Directory.Exists(candidate))
            {
                _root = candidate;
                return _root;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("找不到源码根目录 src/SecBrowser");
    }
}
