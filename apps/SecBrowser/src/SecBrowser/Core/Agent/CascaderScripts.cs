using System.Text;
using System.Text.RegularExpressions;

namespace SecBrowser.Core.Agent;

/// <summary>
/// Ant Design Cascader 的页面脚本模板。模板放在 Assets/Scripts/cascader/cascader.js，
/// 用标记注释分块，这里按块名取出并渲染 {{...}} 占位符。
/// 好处：JS 可单独阅读/校验，C# 侧只剩参数拼装。
/// </summary>
internal static partial class CascaderScripts
{
    private const string ResourcePath = "scripts/cascader/cascader.js";

    internal static string ResolveRoot => AgentScripts.Load("scripts/cascader/resolve-root.js");

    internal static string Render(
        string block,
        IReadOnlyDictionary<string, string> values)
    {
        string template = GetBlock(block);
        return PlaceholderRegex().Replace(template.Trim(), match =>
        {
            string key = match.Groups[1].Value;
            if (!values.TryGetValue(key, out string? value))
            {
                throw new InvalidOperationException($"cascader 脚本块 {block} 缺少占位符值: {key}");
            }

            return value;
        });
    }

    internal static string GetBlock(string block)
    {
        string source = AgentScripts.Load(ResourcePath);
        var match = Regex.Match(
            source,
            @"/\*\s*@" + Regex.Escape(block) + @"\s*\r?\n(?<body>.*?)\*/",
            RegexOptions.Singleline | RegexOptions.CultureInvariant);
        if (!match.Success)
        {
            throw new InvalidOperationException($"cascader 脚本缺少块标记 @{block}");
        }

        return match.Groups["body"].Value;
    }

    internal static string Json(string? value)
    {
        if (value == null)
        {
            return "null";
        }

        var sb = new StringBuilder(value.Length + 2);
        sb.Append('"');
        foreach (char c in value)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < ' ')
                    {
                        sb.Append("\\u").Append(((int)c).ToString("x4"));
                    }
                    else
                    {
                        sb.Append(c);
                    }

                    break;
            }
        }

        sb.Append('"');
        return sb.ToString();
    }

    [GeneratedRegex(@"\{\{(\w+)\}\}", RegexOptions.CultureInvariant)]
    private static partial Regex PlaceholderRegex();
}
