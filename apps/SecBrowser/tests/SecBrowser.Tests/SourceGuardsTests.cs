using System.IO;
using System.Text.RegularExpressions;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>S7（2026-10）：把"接线"固化成会失败的测试，而非报告里的一句"已改完"。
/// S1 之所以出现，是因为上一轮建了 RpcArgs 却没有机制阻止别人绕开它。</summary>
public class SourceGuardsTests
{
    private static readonly string AgentDir = FindAgentDir();

    private static string FindAgentDir()
    {
        // 从测试程序集目录向上查找包含 src/SecBrowser/Core/Agent 的仓库根。
        var dir = AppContext.BaseDirectory;
        for (int i = 0; i < 8; i++)
        {
            var candidate = Path.Combine(dir, "src", "SecBrowser", "Core", "Agent");
            if (Directory.Exists(candidate))
            {
                return candidate;
            }

            var parent = Path.GetDirectoryName(dir);
            if (parent == null)
            {
                break;
            }

            dir = parent;
        }

        throw new InvalidOperationException("找不到 src/SecBrowser/Core/Agent 目录");
    }

    // S1 围栏：RPC 面（Services/**、AgentActions*.cs、AgentServer*.cs）内，读取 RPC args 必须走 RpcArgs。
    // 白名单 = 确实该用裸 API 的地方：
    //   - CDP / 自动化响应 JSON 的节点解析（变量不是 args，如 node?/cdpClick?/jo?/f? 等）
    //   - 数组元素的逐元素解析（x?.GetValue<...>()，x 是数组元素不是 args）
    //   - 对象/数组透传（as JsonArray / as JsonObject / != null 后交 RpcArgs 读）
    //
    // 三种形态都要抓，少一种这条围栏就等于没立：
    //   A 裸取值：args["x"]! / args?["x"]? / args!["x"]! 上的 .GetValue<T>()——类型错直接抛，
    //     经兜底成 -32603 + .NET 原文（无字段名、无修法）。
    //   B 静默跳过：args["x"] is JsonValue v && v.TryGetValue<T>(out _)——类型错**什么都不发生**，
    //     调用方以为设置成功。比 A 更坏：A 至少报错，B 是把错的值当成"没给"。
    //   C 步骤对象：stepObj/stepNode 上的 .GetValue<T>()——sequence 的步参数同属外部输入。
    [Fact]
    public void No_bare_GetValue_on_RPC_args_in_Services_and_AgentActions()
    {
        var offenders = new List<string>();
        var files = Directory.GetFiles(AgentDir, "*.cs", SearchOption.AllDirectories)
            .Where(IsRpcSurface);

        var bareRead = new Regex(@"\bargs[!?]*\[[^\]]+\][!?]?\.GetValue<");
        var silentSkip = new Regex(@"\bargs[!?]*\[[^\]]+\]\s+is\s+JsonValue");
        var stepRead = new Regex(@"\b(?:stepObj|stepNode)\[[^\]]+\][!?]?\.GetValue<");

        foreach (var f in files)
        {
            int lineNo = 0;
            foreach (var line in File.ReadLines(f))
            {
                lineNo++;
                // 整行注释不参与扫描：注释里写出反模式长什么样（「旧写法 xxx 会静默跳过」）
                // 是让人别重犯的最有效手段，不该被这条围栏反过来禁止。行尾注释照扫。
                string t = line.TrimStart();
                if (t.StartsWith("//") || t.StartsWith("*") || t.StartsWith("/*"))
                {
                    continue;
                }

                string? kind = bareRead.IsMatch(line) ? "裸取值"
                    : silentSkip.IsMatch(line) ? "静默跳过"
                    : stepRead.IsMatch(line) ? "步骤对象裸取值"
                    : null;
                if (kind != null)
                {
                    offenders.Add($"[{kind}] {Path.GetFileName(f)}:{lineNo}: {line.Trim()}");
                }
            }
        }

        Assert.True(offenders.Count == 0,
            "RPC 面内仍存在绕过 RpcArgs 的参数读取（应改走 RpcArgs）：\n" +
            string.Join("\n", offenders));
    }

    // S5 围栏：MethodCatalog.cs 内不得再含内部任务号/日期 (20xx-xx ...)。
    [Fact]
    public void MethodCatalog_has_no_internal_task_numbers()
    {
        var mc = Path.Combine(AgentDir, "MethodCatalog.cs");
        var text = File.ReadAllText(mc);
        var hits = Regex.Matches(text, @"\(20\d\d-\d\d");
        Assert.True(hits.Count == 0,
            $"MethodCatalog.cs 仍含 {hits.Count} 处内部任务号/日期（应清除，保留 since: 元数据）：" +
            string.Join(",", hits.Select(m => m.Value)));
    }

    // 目录判定按**目录名**比较，不做路径子串匹配：`Path.GetDirectoryName()` 的返回值
    // 结尾没有分隔符，写成 dir.Contains("/Services/") 会恒为 false——那样 Services 下
    // 每个文件都不在扫描集里，围栏全绿而覆盖为零。
    private static bool IsRpcSurface(string file)
    {
        var name = Path.GetFileName(file);
        if (name.StartsWith("AgentActions") || name.StartsWith("AgentServer"))
        {
            return true;
        }

        return Path.GetFileName(Path.GetDirectoryName(file) ?? "") == "Services";
    }
}
