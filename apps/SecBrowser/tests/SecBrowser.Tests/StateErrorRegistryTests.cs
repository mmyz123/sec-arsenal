using System.Text.RegularExpressions;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// 注册表围栏：InvalidOperationException 只允许「显式决定」的残留。
///
/// 三桶分类（tools/triage_state_errors.py 可复跑）：
///   A = RPC 可达的状态错误 → 必须迁移为 RpcException.State(...)，本类必须为 0；
///   B = RPC 可达的真内部错误 → 保留 InvalidOperationException（-32603 是正确归宿），
///       但必须登记在下方 Registry，注明理由；
///   C = 非 RPC 路径（CefHost/MainWindow/UI 层）→ 异常不达 JSON-RPC 边界，保留并登记。
///
/// 棘轮：不在表内的抛点 → FAIL；表内但源码已不存在的条目 → FAIL（防表过期）。
/// 反向验证：在任一 Services/** 文件加一句 throw new InvalidOperationException("x")
/// → 本测试 FAIL 并点名文件行；删掉后通过。
/// </summary>
public class StateErrorRegistryTests
{
    private static readonly string RepoRoot = FindRepoRoot();

    private static string FindRepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        for (int i = 0; i < 8; i++)
        {
            var candidate = Path.Combine(dir, "src", "SecBrowser");
            if (Directory.Exists(candidate))
            {
                return dir;
            }

            var parent = Path.GetDirectoryName(dir);
            if (parent == null)
            {
                break;
            }

            dir = parent;
        }

        throw new InvalidOperationException("找不到 src/SecBrowser 目录");
    }

    /// <summary>
    /// 注册表键：`相对路径` + `抛出的消息字面量`——**刻意不含行号**。
    ///
    /// 行号是「位置的快照」，在它上方插一行注释、加一个 using，后面整张表全部失配，
    /// 于是一次无关改动换来一串 FAIL。消息字面量是抛点自己的文本，与位置无关。
    ///
    /// 代价（已接受）：同文件同消息的多个抛点无法区分，视为**同一条、同桶**。当前有 3 组
    /// 这样的重复（`Panels.cs` / `CefHost.cs` / `MainWindow.xaml.cs`），桶一致，故合并合法。
    /// 将来若要给同消息配不同桶，先改消息文本使其可区分，再各登一条。
    /// 反向代价：新抛点若复制了已有消息（同文件同文本），会被视为已登记——这是「同一句话
    /// 说明同一件事」的合理假设，可接受。
    /// </summary>
    private static readonly Dictionary<(string Rel, string Msg), string> Registry = new()
    {
        // ===== 桶 B：RPC 可达的真内部错误（编程缺陷 / 不变量破坏 / 协议层异常） =====
        { ("src/SecBrowser/Core/Agent/AgentScripts.cs", "缺少嵌入脚本资源: {resourceName}"), "B" },        // 缺少嵌入脚本资源（打包缺陷）
        { ("src/SecBrowser/Core/Agent/CascaderScripts.cs", "cascader 脚本块 {block} 缺少占位符值: {key}"), "B" },     // cascader 脚本块缺占位符值（服务端 values 构造缺陷）
        { ("src/SecBrowser/Core/Agent/CascaderScripts.cs", "cascader 脚本缺少块标记 @{block}"), "B" },     // cascader 脚本缺块标记（嵌入资源缺陷）
        { ("src/SecBrowser/Core/Agent/Rpc/RpcRegistry.cs", "RPC 方法重复注册: {method}"), "B" },     // RPC 方法重复注册（接线缺陷）
        { ("src/SecBrowser/Core/Agent/Rpc/RpcRegistry.cs", "RPC 注册表与 MethodCatalog 不一致。"), "B" },     // 注册表与 MethodCatalog 不一致（接线缺陷）
        { ("src/SecBrowser/Core/Agent/Services/BrowserService.Dom.cs", "无法提取页面字段"), "B" },      // 无法提取页面字段（解析不变量）
        { ("src/SecBrowser/Core/Agent/Services/BrowserService.Screenshots.cs", "浏览器窗口句柄无"), "B" }, // 窗口句柄缺失（宿主环境）
        { ("src/SecBrowser/Core/Agent/Services/BrowserService.Screenshots.cs", "GetWindowRect 失败"), "B" }, // GetWindowRect 失败（Win32）
        { ("src/SecBrowser/Core/Agent/Services/BrowserService.Screenshots.cs", "窗口尺寸无效: {w}x{h}"), "B" }, // 窗口尺寸无效
        { ("src/SecBrowser/Core/Agent/Services/BrowserService.Screenshots.cs", "chrome:true 整窗截屏失败: {ex.Message}"), "B" }, // 整窗截屏失败（宿主环境）
        { ("src/SecBrowser/Core/Agent/Services/BrowserService.Screenshots.cs", "selector 未找到元素 {selector}"), "B" }, // selector 未找到元素（DOM 状态，非参数错）
        { ("src/SecBrowser/Core/Agent/Services/BrowserService.Screenshots.cs", "selector 元素尺寸为零: {selector}"), "B" }, // selector 元素尺寸为零
        { ("src/SecBrowser/Core/Agent/Services/BrowserService.cs", "domSearch 执行失败"), "B" },           // domSearch 执行失败（CDP 层）
        { ("src/SecBrowser/Core/Agent/Services/BrowserService.cs", "domSearch 返回解析失败"), "B" },           // domSearch 返回解析失败
        { ("src/SecBrowser/Core/Agent/Services/DevToolsService.Cascader.cs", "addScriptToEvaluateOnNewDocument 失败: "), "B" }, // addScriptToEvaluateOnNewDocument 失败（CDP 层）
        { ("src/SecBrowser/Core/Agent/Services/DevToolsService.Events.cs", "主浏览器 BrowserCore 为空"), "B" },    // 主浏览器 BrowserCore 为空（启动时序）
        { ("src/SecBrowser/Core/Agent/Services/DevToolsService.Events.cs", "SendDevToolsMessage 返回 false"), "B" },    // SendDevToolsMessage 返回 false（通道层）
        { ("src/SecBrowser/Core/Agent/Services/DevToolsService.Panels.cs", "attachToTarget 未返回 sessionId"), "B" },   // attachToTarget 未返回 sessionId（协议不变量）
        { ("src/SecBrowser/Core/Agent/Services/DevToolsService.Panels.cs", "主浏览器 BrowserCore 为空"), "B" },   // 主浏览器 BrowserCore 为空
        { ("src/SecBrowser/Core/Agent/Services/DevToolsService.Panels.cs", "SendDevToolsMessage 返回 false"), "B" },   // SendDevToolsMessage 返回 false（同文件 2 处）
        { ("src/SecBrowser/Core/Agent/Services/DevToolsService.Panels.cs", "CDP Runtime.evaluate error: "), "B" },   // CDP Runtime.evaluate error
        { ("src/SecBrowser/Core/Agent/Services/DevToolsService.Screenshots.cs", "attachToTarget 未返回 sessionId"), "B" }, // attachToTarget 未返回 sessionId
        { ("src/SecBrowser/Core/Agent/Services/DevToolsService.Screenshots.cs", "主浏览器 BrowserCore 为空"), "B" }, // 主浏览器 BrowserCore 为空
        { ("src/SecBrowser/Core/Agent/Services/DevToolsService.Screenshots.cs", "SendDevToolsMessage 返回 false"), "B" }, // SendDevToolsMessage 返回 false
        { ("src/SecBrowser/Core/Agent/Services/DevToolsService.Screenshots.cs", "CDP Page.captureScreenshot error: "), "B" }, // CDP Page.captureScreenshot error
        { ("src/SecBrowser/Core/Agent/Services/ExtractService.Params.cs", "页面参数提取失败: "), "B" },    // 页面参数提取失败（DOM 解析层）
        { ("src/SecBrowser/Core/Agent/Services/TabsService.cs", "无法复制标签"), "B" },              // 无法复制标签（宿主创建失败）
        { ("src/SecBrowser/Core/Handoff/ToolHandoff.cs", "handoff 仅支持 mode=\"detect\"（证明存在，禁 dump/读/写/删）"), "B" },      // handoff 仅支持 mode=detect（安全策略）
        { ("src/SecBrowser/Core/Handoff/ToolHandoff.cs", "无法启动工具: {fileName}"), "B" },     // 无法启动工具（进程层）
        { ("src/SecBrowser/Core/Whitebox/WhiteboxService.cs", "索引失败"), "B" }, // 索引失败（源码索引层）

        // ===== 桶 C：非 RPC 路径（异常不达 JSON-RPC 边界） =====
        { ("src/SecBrowser/Core/Cef/CefHost.cs", "Cef.Initialize failed."), "C" },   // Cef.Initialize failed（宿主启动）
        { ("src/SecBrowser/Core/Cef/CefHost.cs", "Failed to start CEF message pump."), "C" },   // Failed to start CEF message pump
        { ("src/SecBrowser/Core/Cef/CefHost.cs", "CEF message pump is not running."), "C" },   // CEF message pump is not running（同文件 2 处）
        { ("src/SecBrowser/Core/Cef/CefHost.cs", "CefHost.Initialize() must be called first."), "C" },   // CefHost.Initialize() must be called first
        { ("src/SecBrowser/Core/Cef/CefHostForm.cs", "DevTools 未打开，请先 openDevTools"), "C" }, // DevTools 未打开（UI 窗体方法）
        { ("src/SecBrowser/MainWindow.xaml.cs", "UI 队列不可用（窗口已关闭？）"), "C" },    // UI 队列不可用（窗口已关闭，同文件 2 处）
    };

    private static readonly Regex ThrowOp = new(@"throw\s+new\s+InvalidOperationException\(", RegexOptions.Compiled);

    /// <summary>语句级提取（字符串字面量感知的括号配平）。</summary>
    private static string ExtractStatement(string text, int ctorStart)
    {
        int open = text.IndexOf('(', ctorStart);
        if (open < 0)
        {
            return string.Empty;
        }

        int depth = 1;
        bool inStr = false;
        bool esc = false;
        int i = open + 1;
        while (i < text.Length && depth > 0)
        {
            var ch = text[i];
            if (inStr)
            {
                if (esc) { esc = false; }
                else if (ch == '\\') { esc = true; }
                else if (ch == '"') { inStr = false; }
            }
            else if (ch == '"') { inStr = true; }
            else if (ch == '(') { depth++; }
            else if (ch == ')') { depth--; }
            i++;
        }

        return text.Substring(ctorStart, i - ctorStart);
    }

    /// <summary>
    /// 把源码里的字面量**原文**还原成它的字符串**值**（`\"` → `"`、`\\` → `\`）。
    /// 必须解码后再比较：注册表里写的是 C# 字面量（编译器会解码），扫描拿到的是源文本
    /// （转义原样保留）。不解码时 `mode=\"detect\"` 这类带引号的消息永远对不上，
    /// 而且失败信息里两边看起来一模一样——最难诊断的一种失配。
    /// </summary>
    private static string UnescapeLiteral(string raw)
    {
        if (raw.IndexOf('\\') < 0)
        {
            return raw;
        }

        return Regex.Replace(raw, @"\\(u[0-9A-Fa-f]{4}|.)", m =>
        {
            var e = m.Groups[1].Value;
            if (e.Length == 5)
            {
                return ((char)Convert.ToInt32(e.Substring(1), 16)).ToString();
            }

            return e switch
            {
                "n" => "\n",
                "r" => "\r",
                "t" => "\t",
                "0" => "\0",
                _ => e,
            };
        });
    }

    /// <summary>
    /// 扫全仓抛点 → `(相对路径, 行号, 消息值)`。
    /// **行号只用于报告**（`file:line` 便于人定位），绝不参与键控。
    /// 消息取语句内第一个字面量并**解码为值**；参数不是字面量时为空串——空串键会让同文件
    /// 多个非字面量抛点互相覆盖，故 `Scan_covers_expected_areas` 里断言「无空消息」守住这个前提。
    /// </summary>
    private static List<(string rel, int line, string msg)> ScanThrows()
    {
        var found = new List<(string, int, string)>();
        var srcRoot = Path.Combine(RepoRoot, "src");
        foreach (var file in Directory.GetFiles(srcRoot, "*.cs", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(RepoRoot, file).Replace("\\", "/");
            var text = File.ReadAllText(file);
            foreach (Match m in ThrowOp.Matches(text))
            {
                var stmt = ExtractStatement(text, m.Index);
                var line = text.Substring(0, m.Index).Count(c => c == '\n') + 1;
                var lit = Regex.Match(stmt, "\"((?:[^\"\\\\]|\\\\.)*)\"");
                found.Add((rel, line, lit.Success ? UnescapeLiteral(lit.Groups[1].Value) : string.Empty));
            }
        }

        return found;
    }

    /// <summary>
    /// 围栏自身的覆盖面：先证明「真的扫到了东西」，再谈「没有漏网的」。
    /// 正则失配或 src 路径变更时，下面两条断言会**平凡通过**（空集合既无未登记项、
    /// 也无过期项），且失败信息会指向别的方向。
    /// </summary>
    [Fact]
    public void Scan_covers_expected_areas()
    {
        var found = ScanThrows();
        Assert.True(found.Count >= 30,
            $"只扫到 {found.Count} 个 InvalidOperationException 抛点——规则或扫描根目录已失配。" +
            "覆盖面归零时「未登记」「表过期」两条断言都会平凡通过。");
        Assert.Contains(found, f => f.rel.Contains("/Services/", StringComparison.Ordinal));
        Assert.Contains(found, f => f.rel.Contains("/Cef/", StringComparison.Ordinal));
        Assert.Contains(found, f => f.rel.Contains("MainWindow", StringComparison.Ordinal));
        Assert.DoesNotContain(found, f => f.msg.Length == 0);
    }

    [Fact]
    public void No_unregistered_InvalidOperationException_throw()
    {
        var found = ScanThrows();
        var unregistered = found
            .Where(f => !Registry.ContainsKey((f.rel, f.msg)))
            .Select(f => $"{f.rel}:{f.line}  \"{f.msg}\"")
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToList();

        Assert.True(unregistered.Count == 0,
            "这些 InvalidOperationException 抛点不在注册表内。桶 A（RPC 可达状态错误）应迁移为 " +
            "RpcException.State(...)；桶 B/C 请在 StateErrorRegistryTests.Registry 登记并注明理由 " +
            "（键 = 文件路径 + 消息字面量，不写行号）：\n  " +
            string.Join("\n  ", unregistered));
    }

    [Fact]
    public void Registry_has_no_stale_entries()
    {
        var found = ScanThrows();
        var scanned = found.Select(f => (f.rel, f.msg)).ToHashSet();
        var stale = Registry.Keys
            .Where(k => !scanned.Contains(k))
            .OrderBy(k => k.Rel, StringComparer.Ordinal)
            .ThenBy(k => k.Msg, StringComparer.Ordinal)
            .ToList();
        if (stale.Count == 0)
        {
            return;
        }

        var byFile = found.GroupBy(f => f.rel)
                          .ToDictionary(g => g.Key, g => g.Select(x => x.msg).Distinct().ToList());
        var rows = stale.Select(k => byFile.TryGetValue(k.Rel, out var msgs)
            ? $"  {k.Rel}  \"{Short(k.Msg)}\"\n      该文件现有抛点：{string.Join(" / ", msgs.Select(m => "\"" + Short(m) + "\""))}"
            : $"  {k.Rel}  \"{Short(k.Msg)}\"\n      该文件已不存在，或其中已无 InvalidOperationException 抛点");

        Assert.Fail("注册表里的条目在源码中已不存在（表过期，会放过真正的新增）。" +
                    "删掉过期行；若是消息文本被改写，按新文本更新该行：\n" +
                    string.Join("\n", rows));
    }

    private static string Short(string s) => s.Length <= 46 ? s : s.Substring(0, 46) + "…";

    /// <summary>
    /// 桶 A（RPC 可达状态错误）必须为 0——注册表里不允许出现状态语义的条目。
    /// 判据锚在**消息文本**上：键里带行号时这条正则跑在 `path:line` 字符串上，
    /// 永远不可能命中，是一条恒真断言。
    /// </summary>
    [Fact]
    public void Registry_contains_no_bucket_A_entries()
    {
        var stateWords = new Regex("没有活动的标签页|Agent 已被终止|标签管理不可|暂停状态");
        var badBucket = Registry.Where(kv => kv.Value is not ("B" or "C"))
            .Select(kv => $"{kv.Key.Rel}  \"{kv.Key.Msg}\"  → {kv.Value}")
            .ToList();
        var stateish = Registry.Where(kv => stateWords.IsMatch(kv.Key.Msg))
            .Select(kv => $"{kv.Key.Rel}  \"{kv.Key.Msg}\"  → 桶 {kv.Value}")
            .ToList();

        Assert.True(badBucket.Count == 0,
            "桶标记只允许 B / C（A 是必须被消灭的一类，不允许登记）：\n  " +
            string.Join("\n  ", badBucket));
        Assert.True(stateish.Count == 0,
            "注册表里出现了状态语义的条目（桶 A）——这些应已迁移为 RpcException.State：\n  " +
            string.Join("\n  ", stateish));
    }

    /// <summary>Services/** 内不得再出现状态类 InvalidOperationException。</summary>
    [Fact]
    public void Services_have_no_state_InvalidOperationException()
    {
        var stateWords = new Regex("没有活动的标签页|Agent 已被终止|标签管理不可|暂停状态|队列不可用|无法获取 DOM");
        var offenders = ScanThrows()
            .Where(f => f.rel.Contains("/Services/", StringComparison.Ordinal) && stateWords.IsMatch(f.msg))
            .Select(f => $"{f.rel}:{f.line}  \"{f.msg}\"")
            .ToList();

        Assert.True(offenders.Count == 0,
            "Services/** 仍抛状态类 InvalidOperationException（应改 RpcException.State）：\n  " +
            string.Join("\n  ", offenders));
    }

    /// <summary>
    /// U2 行为守卫：迁移站点的异常类型已从 InvalidOperationException 换成 RpcException。
    /// 扫源码文本，确认状态消息不再以 `throw new InvalidOperationException("&lt;状态消息&gt;")` 形态出现。
    /// 与上一个测试的区别：这个不限于 Services/**，覆盖全仓（AgentActions/AutomationController/TabManager 等）。
    /// </summary>
    [Fact]
    public void Migrated_sites_throw_RpcException_not_InvalidOperationException()
    {
        var stateWords = new Regex("没有活动的标签页|Agent 已被终止|标签管理不可|暂停状态|无可重开的标签页|无法创建标签");
        var offenders = ScanThrows()
            .Where(f => stateWords.IsMatch(f.msg))
            .Select(f => $"{f.rel}:{f.line}  \"{f.msg}\"")
            .ToList();

        Assert.True(offenders.Count == 0,
            "这些状态消息仍在抛 InvalidOperationException（U2 要求迁为 RpcException.State）：\n  " +
            string.Join("\n  ", offenders));
    }

    /// <summary>
    /// U2：每个 RpcException.State(...) 调用都带 hint——迁移不许留下无提示的状态错误。
    /// 语句级提取（字符串字面量感知），与 tools/migrate_state_errors.py 的产出对齐。
    /// </summary>
    [Fact]
    public void Every_RpcException_State_call_carries_hint()
    {
        var call = new Regex(@"RpcException\.State\(", RegexOptions.Compiled);
        var missing = new List<string>();
        foreach (var file in Directory.GetFiles(Path.Combine(RepoRoot, "src"), "*.cs", SearchOption.AllDirectories))
        {
            var text = File.ReadAllText(file);
            foreach (Match m in call.Matches(text))
            {
                var stmt = ExtractStatement(text, m.Index);
                if (stmt.IndexOf("\"", StringComparison.Ordinal) < 0)
                {
                    continue;
                }

                // 参数个数：按字面量外的逗号计（State(message, hint, doc) 至少要两个实参）
                var args = CountTopLevelArgs(stmt);
                if (args < 2)
                {
                    var line = text.Substring(0, m.Index).Count(c => c == '\n') + 1;
                    missing.Add($"{Path.GetRelativePath(RepoRoot, file)}:{line}  {Short(stmt)}");
                }
            }
        }

        Assert.True(missing.Count == 0,
            "这些 RpcException.State(...) 没给 hint——调用方拿到 STATE 却不知道下一步做什么：\n  " +
            string.Join("\n  ", missing));
    }

    /// <summary>统计语句顶层实参数（跳过字符串字面量与嵌套括号）。</summary>
    private static int CountTopLevelArgs(string stmt)
    {
        int open = stmt.IndexOf('(', StringComparison.Ordinal);
        if (open < 0)
        {
            return 0;
        }

        int depth = 1, args = 1;
        bool inStr = false, esc = false;
        for (int i = open + 1; i < stmt.Length; i++)
        {
            var ch = stmt[i];
            if (inStr)
            {
                if (esc) { esc = false; }
                else if (ch == '\\') { esc = true; }
                else if (ch == '"') { inStr = false; }
                continue;
            }

            if (ch == '"') { inStr = true; continue; }
            if (ch == '(' || ch == '[' || ch == '{') { depth++; continue; }
            if (ch == ')' || ch == ']' || ch == '}')
            {
                depth--;
                if (depth == 0) { break; }
                continue;
            }

            if (ch == ',' && depth == 1) { args++; }
        }

        return args;
    }
}
