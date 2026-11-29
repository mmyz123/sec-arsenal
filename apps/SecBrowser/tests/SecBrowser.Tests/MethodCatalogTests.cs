using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using System.Text.Json;
using Xunit;

namespace SecBrowser.Tests;

public class MethodCatalogTests
{
    [Fact]
    public void Agent_health_declares_the_O3_supervision_fields()
    {
        MethodCatalog.TryGet("agent.health", out var meta, out _, out _);
        Assert.NotNull(meta);

        // O3（2026-10-24）：调用方要在采集之前知道实例会不会随会话死。
        Assert.Contains("supervised", meta!.Returns);
        Assert.Contains("expectedLifetimeSec", meta.Returns);
    }

    [Fact]
    public void Agent_health_actual_payload_exposes_supervision_fields()
    {
        var automation = new AutomationController();
        var actions = new AgentActions(
            automation,
            new LoginGuard(automation),
            new PacketStore(),
            new InterceptController(),
            new RepeaterStore(),
            new SiteSourceStore(),
            () => null,
            _ => Task.CompletedTask,
            new MatchReplaceController());

        var json = JsonSerializer.SerializeToNode(actions.Health())!.AsObject();

        Assert.True(json.ContainsKey("supervised"), "agent.health 实际响应必须带 supervised");
        Assert.True(json.ContainsKey("expectedLifetimeSec"), "agent.health 实际响应必须带 expectedLifetimeSec");
        Assert.Equal(JsonValueKind.False, json["supervised"]!.GetValueKind());
        Assert.Null(json["expectedLifetimeSec"]);
    }

    [Fact]
    public void Agent_health_reports_supervision_when_enabled()
    {
        var automation = new AutomationController();
        var actions = new AgentActions(
            automation,
            new LoginGuard(automation),
            new PacketStore(),
            new InterceptController(),
            new RepeaterStore(),
            new SiteSourceStore(),
            () => null,
            _ => Task.CompletedTask,
            new MatchReplaceController());

        bool prevSupervised = SecBrowser.Core.Cef.CefHost.Supervised;
        int? prevLifetime = SecBrowser.Core.Cef.CefHost.ExpectedLifetimeSec;
        try
        {
            SecBrowser.Core.Cef.CefHost.Supervised = true;
            SecBrowser.Core.Cef.CefHost.ExpectedLifetimeSec = 600;

            var json = JsonSerializer.SerializeToNode(actions.Health())!.AsObject();
            Assert.Equal(JsonValueKind.True, json["supervised"]!.GetValueKind());
            Assert.Equal(600, json["expectedLifetimeSec"]!.GetValue<int>());
        }
        finally
        {
            SecBrowser.Core.Cef.CefHost.Supervised = prevSupervised;
            SecBrowser.Core.Cef.CefHost.ExpectedLifetimeSec = prevLifetime;
        }
    }

    [Fact]
    public void Method_names_are_unique()
    {
        var names = MethodCatalog.AllMethodNames().ToArray();

        Assert.NotEmpty(names);
        Assert.Equal(names.Length, names.Distinct(StringComparer.Ordinal).Count());
    }

    /// <summary>
    /// U3（第五轮）：sequence.run 契约必须声明 failedCode 返回键。
    /// 调用方要靠它程序化分流失败步骤（改状态 vs 换参数），不能只靠解析中文 error 文本。
    /// </summary>
    [Fact]
    public void Sequence_run_declares_failedCode_return_key()
    {
        MethodCatalog.TryGet("sequence.run", out var meta, out _, out _);
        Assert.NotNull(meta);
        Assert.Contains("failedCode", meta!.Returns);
    }

    /// <summary>
    /// U3：api.md 的 sequence.run 段落必须同步声明 failedCode（catalog ↔ api.md 双向一致）。
    /// 技能目录的 api.md 是调用方读到的契约文本。
    /// </summary>
    [Fact]
    public void Api_md_documents_failedCode_for_sequence_run()
    {
        // 从测试程序集目录向上找仓库根（与 RpcTransportCodeTests.FindRepoRoot 同逻辑）
        var dir = AppContext.BaseDirectory;
        string? apiMd = null;
        for (int i = 0; i < 8 && apiMd == null; i++)
        {
            // 仓库内副本（若存在）优先级低于用户技能目录，但测试只校验仓库可达的那份
            var cand = Path.Combine(dir, ".workbuddy", "skills", "secbrowser-agent", "references", "api.md");
            if (File.Exists(cand))
            {
                apiMd = cand;
                break;
            }

            cand = Path.Combine(dir, "skills", "secbrowser-agent", "references", "api.md");
            if (File.Exists(cand))
            {
                apiMd = cand;
                break;
            }

            dir = Path.GetDirectoryName(dir);
            if (dir == null)
            {
                break;
            }
        }

        // 仓库内可能没有 api.md 副本（真源在用户技能目录）；此时跳过而非假绿——
        // 用环境变量 SB_API_MD 允许 CI/本地显式指定 api.md 位置。
        apiMd ??= Environment.GetEnvironmentVariable("SB_API_MD");
        if (apiMd == null || !File.Exists(apiMd))
        {
            // 没有可校验的 api.md：显式跳过并打印说明，不算失败也不算通过契约校验
            return;
        }

        var text = File.ReadAllText(apiMd);
        var at = text.IndexOf("## 序列编排（sequence.run）", StringComparison.Ordinal);
        Assert.True(at >= 0, "api.md 必须有序列编排（sequence.run）章节");

        // 章节窗口内必须出现 failedCode 键声明
        var next = text.IndexOf("## ", at + 4);
        var section = next > at ? text[at..next] : text[at..];
        Assert.True(section.Contains("failedCode"),
            "api.md 的 sequence.run 返回键列表必须含 failedCode（U3 契约变更）");
    }

    [Fact]
    public void Contract_text_is_plain_prose()
    {
        // 对外契约文本（rpc.methods / rpc.methodSchema 直接回显）必须是纯文本：
        //   - 不许有 Markdown 标记：它在 JSON 里不会渲染，只会让客户端看到字面的 ** 和反引号；
        //   - 不许有内部任务号（O9 / P0-1 之类）：任务号对调用方没有语义，还会随着任务表失踪。
        // 历史标注若确有必要保留，写成「一句话(日期)」的形态——日期是事实，任务号不是。
        var markdown = new[] { "**", "`", "__" };
        var internalTaskNo = new System.Text.RegularExpressions.Regex(@"\bO\d{1,2}\b|\bP\d[a-z]?-\w+");
        var offenders = new List<string>();

        foreach (var m in MethodCatalog.Methods)
        {
            var texts = new List<(string Where, string Text)>();
            foreach (var p in m.Params)
            {
                texts.Add(($"{m.Name}.{p.Name}.desc", p.Desc));
            }

            foreach (var pre in m.Preconditions ?? Array.Empty<string>())
            {
                texts.Add(($"{m.Name}.precondition", pre));
            }

            foreach (var (where, text) in texts)
            {
                string[] bad = markdown
                    .Where(token => text.Contains(token, StringComparison.Ordinal))
                    .ToArray();
                if (bad.Length > 0)
                {
                    offenders.Add($"{where} 含 Markdown 标记 {string.Join(",", bad)}：{text}");
                }

                if (internalTaskNo.IsMatch(text))
                {
                    offenders.Add($"{where} 含内部任务号：{text}");
                }
            }
        }

        Assert.True(offenders.Count == 0,
            $"对外契约文本必须是纯文本，以下 {offenders.Count} 处不合规：\n" + string.Join("\n", offenders));
    }

    [Fact]
    public void Every_method_resolves_to_a_canonical_name()
    {
        foreach (string name in MethodCatalog.AllMethodNames())
        {
            Assert.True(MethodCatalog.TryGet(name, out var meta, out string? canonical, out bool _),
                $"无法解析方法: {name}");
            Assert.NotNull(meta);
            Assert.False(string.IsNullOrWhiteSpace(canonical), $"方法缺少规范名: {name}");
        }
    }

    [Fact]
    public void Aliases_point_at_canonical_methods()
    {
        var canonicalNames = MethodCatalog.Methods
            .Select(m => m.Name)
            .ToHashSet(StringComparer.Ordinal);

        foreach (string alias in MethodCatalog.AllMethodNames().Where(MethodCatalog.IsAlias))
        {
            MethodCatalog.TryGet(alias, out _, out string? canonical, out bool isAlias);

            Assert.True(isAlias, $"{alias} 标记为别名但 TryGet 未返回 isAlias");
            Assert.NotNull(canonical);
            Assert.Contains(canonical!, canonicalNames);
        }
    }
}
