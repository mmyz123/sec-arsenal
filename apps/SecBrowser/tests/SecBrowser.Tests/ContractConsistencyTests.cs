using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using SecBrowser.Core.Agent;
using System.Text.Json.Nodes;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// T6（第四轮）：两类"该有却没有"的围栏。
///
/// A. MethodCatalog ↔ api.md 的方法名集合必须互相覆盖：
///    文档里写的方法，代码必须有；代码支持的方法，文档必须写。
///    ——没有这条，文档与实现可以任意漂移而无人发现。
///
/// B. body 三态字段在 4 个通道上口径一致（bool 就是 bool，int 就是 int），
///    且 bodyOmitted=true 时 bodyTruncatedBy 必须为 null。
///    ——第三轮定下"四通道一致"却只有口头约定，所以在 intruder 上原样漏了。
/// </summary>
public class ContractConsistencyTests
{
    // ===== 测试 A：MethodCatalog ↔ api.md =====

    private static readonly Lazy<string> ApiMd = new(() => File.ReadAllText(ApiMdPath()));

    private static string ApiMdPath()
    {
        // 文档在两个位置之一（技能目录优先，仓库 docs 兜底），两者都是"文档"。
        var skill = Path.Combine(
            System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile),
            ".workbuddy", "skills", "secbrowser-agent", "references", "api.md");
        if (File.Exists(skill))
        {
            return skill;
        }

        var local = Path.Combine(RepoRoot(), "docs", "api.md");
        if (File.Exists(local))
        {
            return local;
        }

        throw new FileNotFoundException("找不到 api.md（既不在技能目录也不在 docs/）", skill);
    }

    /// <summary>
    /// api.md 里形如 `xxx.yyy` 的反引号标识符。
    ///
    /// 注意：api.md 里有三类别名式写法，不能一律当成方法名——
    ///   - 命名空间前缀：`packet.intercept`、`match.replace`、`ws.mitm`、`browser.devtools`
    ///     （它们只是 `packet.intercept.list` 等方法的公共前缀）
    ///   - 字段路径：`agent.status.evidenceCount`、`repeater.send.responseBody`
    /// 处理办法：只把"是 catalog 名字、或是 catalog 名字的前缀"的标识符算作方法引用。
    /// </summary>
    private static HashSet<string> ApiMethodNames()
    {
        var catalog = MethodCatalog.AllMethodNames().ToHashSet();
        var re = new Regex(@"`([a-z][a-zA-Z]+(?:\.[a-zA-Z]+)+)`");
        var tokens = re.Matches(ApiMd.Value)
            .Select(m => m.Groups[1].Value)
            .Where(t => !t.EndsWith(".md", System.StringComparison.OrdinalIgnoreCase))
            .ToHashSet();

        var found = new HashSet<string>();
        foreach (var token in tokens)
        {
            if (catalog.Contains(token))
            {
                found.Add(token);
                continue;
            }

            // 命名空间前缀：api.md 里必须有 `token.<member>` 的完整方法写法，
            // 否则它就只是命名空间（如 `match.replace`）或字段路径（`agent.status.evidenceCount`）。
            // 且它本身不是方法名，不能被当成"方法引用"收进集合——否则反向断言会误报。
            bool hasConcreteMember = tokens.Any(t =>
                t.Length > token.Length + 1 &&
                t.StartsWith(token + ".", System.StringComparison.Ordinal) &&
                catalog.Contains(t));

            if (hasConcreteMember)
            {
                // 只登记真实方法；纯命名空间不是方法，跳过。
            }
        }

        return found;
    }

    /// <summary>
    /// 代码支持但 api.md 没写的方法。ratchet：只准减不准增。
    ///
    /// 按第四轮 §五 的要求，这里必须保持为空——文档与实现同一次改动里补齐。
    /// 若将来确需临时豁免，只能往这里加名字，且报告必须说明原因；
    /// 测试会打印剩余豁免数，防止"越豁免越多"。
    /// </summary>
    private static readonly HashSet<string> DocumentedGapOffenders = new()
    {
    };

    [Fact]
    public void Api_doc_only_documents_methods_that_exist()
    {
        var catalog = MethodCatalog.AllMethodNames().ToHashSet();
        var apiNames = ApiMethodNames();

        // 只校验"看起来像本产品方法"的名字：必须以已知命名空间开头。
        var namespaces = catalog.Select(n => n.Split('.')[0]).ToHashSet();
        var unknown = apiNames
            .Where(n => namespaces.Contains(n.Split('.')[0]))
            .Where(n => !catalog.Contains(n))
            .OrderBy(n => n)
            .ToList();

        Assert.True(unknown.Count == 0,
            "api.md 写了代码里不存在的方法（文档在描述不存在的能力）：\n  " +
            string.Join("\n  ", unknown));
    }

    [Fact]
    public void Every_catalog_method_is_documented_in_api_md()
    {
        var apiNames = ApiMethodNames();
        var missing = MethodCatalog.AllMethodNames()
            .Where(n => !apiNames.Contains(n))
            .Where(n => !DocumentedGapOffenders.Contains(n))
            .OrderBy(n => n)
            .ToList();

        Assert.True(missing.Count == 0,
            $"代码支持但 api.md 未记载的方法（{missing.Count} 个，豁免名单 {DocumentedGapOffenders.Count} 个）：\n  " +
            string.Join("\n  ", missing));
    }

    // ===== 测试 B：body 三态跨通道口径 =====

    /// <summary>
    /// 四个通道各自在"没要体 / 要了体"两种形态下，body 相关字段的类型必须一致。
    ///
    /// 这里不启动浏览器：直接调用各通道的组装函数，用最小输入拿到"结果行"。
    /// intruder 走的是 preview 口径，但它也在本清单里——漏掉它正是第三轮的疏漏。
    /// </summary>
    /// <summary>
    /// 顶层通道：repeater.send / browser.packetDetail 的 body 三态就在 result 顶层，
    /// 故断言 catalog 的 returns 含这些键。
    ///
    /// race / intruder **不在**此列——它们的三态在 results 每一行上（见
    /// <see cref="Row_scoped_channels_emit_triplet_in_result_rows"/>）。曾把这两个
    /// 通道也列入本 Theory，结果围栏是假的：字段被放进行内，而顶层 returns 仍声明着，
    /// 测试只核对 catalog 就放行，调用方按 rpc.methodSchema 取顶层依旧拿到空值。
    /// </summary>
    [Theory]
    [InlineData("repeater.send")]
    [InlineData("browser.packetDetail")]
    public void Channel_declares_body_omitted(string channel)
    {
        MethodCatalog.TryGet(channel, out var meta, out _, out _);
        Assert.NotNull(meta);

        Assert.True(meta!.Returns.Contains("bodyOmitted"),
            $"{channel} 缺少 bodyOmitted 字段：调用方无法区分「没要体」与「空体」。当前 returns: " +
            string.Join(",", meta.Returns));
    }

    /// <summary>
    /// race / intruder 的三态在 results 行内（同一批并发/字典的响应长短不一，
    /// 顶层单一值会误导），故围栏必须是**源码级**的：
    ///   ① 成功路径的行内 DTO 真的产出这些键（否则调用方从 results 行取不到）；
    ///   ② 顶层 returns 不得再声明它们（否则又会漂回「声明在顶层、实现在行内」）。
    /// 只断言 catalog 含键是假围栏——本测试就是对那种形态的反向验证。
    /// </summary>
    [Theory]
    [InlineData("repeater.race", "RepeaterService.Race.cs", "!rbEffective",
        "bodyOmitted", "bodyMaxLenEffective", "bodyTruncatedBy")]
    [InlineData("intruder.run", "RepeaterService.Intruder.cs", "previewBody.fullLen",
        "bodyOmitted", "bodyFullLen", "previewTruncated")]
    public void Row_scoped_channels_emit_triplet_in_result_rows(
        string channel, string file, string anchor, string k1, string k2, string k3)
    {
        var src = File.ReadAllText(Path.Combine(
            RepoRoot(), "src", "SecBrowser", "Core", "Agent", "Services", file));
        foreach (var key in new[] { k1, k2, k3 })
        {
            AssertKeyNearAnchor(src, anchor, key, channel, file);
        }

        MethodCatalog.TryGet(channel, out var meta, out _, out _);
        Assert.NotNull(meta);
        foreach (var key in new[] { k1, k2, k3 })
        {
            Assert.False(meta!.Returns.Contains(key),
                $"{channel} 的顶层 returns 又声明了 `{key}`：该键只在 results 行内，顶层声明会让调用方按 schema 取到空值。当前 returns: " +
                string.Join(",", meta.Returns));
        }
    }

    /// <summary>
    /// 以 <paramref name="anchor"/>（成功路径独有的表达式）为锚点取窗口，再在窗口内判键。
    ///
    /// 为什么不能整文件 Contains：intruder 的**错误兜底 DTO** 也写着
    /// `bodyOmitted/bodyFullLen/previewTruncated`（失败组合的字段集合必须与成功行一致），
    /// 于是「整文件里有 `bodyFullLen = `」在成功路径被改坏时依然成立——围栏放行，
    /// 而调用方拿到的成功行已经缺键。实测：把成功路径的 `bodyFullLen = ` 改名成
    /// `bodyFullLenX = `，整文件判据的测试仍 EXIT=0（假绿）；加锚点后才 FAIL。
    /// </summary>
    private static void AssertKeyNearAnchor(
        string src, string anchor, string key, string channel, string file)
    {
        var at = src.IndexOf(anchor, StringComparison.Ordinal);
        Assert.True(at >= 0,
            $"{channel} 的成功路径锚点 `{anchor}` 不在 {file} 里——实现被重构过，请同步更新本围栏");
        var from = Math.Max(0, at - 500);
        var window = src.Substring(from, Math.Min(1200, src.Length - from));
        Assert.True(window.Contains(key + " = ", StringComparison.Ordinal),
            $"{channel} 的成功路径（锚点 `{anchor}` 附近窗口）未产出 `{key} = `——" +
            $"调用方从 results 行取不到该字段。文件：{file}");
    }

    [Theory]
    [InlineData("repeater.send")]
    [InlineData("browser.packetDetail")]
    public void Channel_declares_full_body_triplet(string channel)
    {
        MethodCatalog.TryGet(channel, out var meta, out _, out _);
        Assert.NotNull(meta);

        foreach (var key in new[] { "bodyMaxLenEffective", "bodyTruncatedBy" })
        {
            Assert.True(meta!.Returns.Contains(key),
                $"{channel} 缺少 {key}。当前 returns: " + string.Join(",", meta.Returns));
        }
    }

    [Fact]
    public void Intruder_declares_preview_truncation_and_full_len()
    {
        // T5：intruder 不引入 bodyMaxLen（N×结果的内存风险），
        // 但必须能判"有没有体"与"preview 是不是切片"。
        //
        // 判据必须是**行内**的：previewTruncated / bodyFullLen / bodyOmitted 都挂在
        // results 每一行上（每个 payload 组合各自的响应），顶层不返回它们。此前本测试
        // 断言顶层 returns 含这两键，而实现放进了行内——于是"声明在顶层、实现在行内"，
        // 调用方按 rpc.methodSchema 取顶层永远拿到空值，测试却是绿的（假围栏）。
        // 现在改为源码守卫：行内 DTO 真的产出这两键，且顶层 returns 不得声明它们。
        var src = File.ReadAllText(Path.Combine(
            RepoRoot(), "src", "SecBrowser", "Core", "Agent", "Services", "RepeaterService.Intruder.cs"));
        AssertKeyNearAnchor(src, "previewBody.fullLen", "previewTruncated", "intruder.run", "RepeaterService.Intruder.cs");
        AssertKeyNearAnchor(src, "previewBody.fullLen", "bodyFullLen", "intruder.run", "RepeaterService.Intruder.cs");

        MethodCatalog.TryGet("intruder.run", out var meta, out _, out _);
        Assert.NotNull(meta);
        Assert.False(meta!.Returns.Contains("previewTruncated"),
            "intruder.run 的顶层 returns 又声明了 previewTruncated：该键在 results 行内，顶层声明会让调用方取到空值");
        Assert.False(meta.Returns.Contains("bodyFullLen"),
            "intruder.run 的顶层 returns 又声明了 bodyFullLen：该键在 results 行内，顶层声明会让调用方取到空值");
    }

    [Fact]
    public void ApplyBody_omitted_true_forces_truncated_by_null()
    {
        // 第 5 条不许回退清单：bodyOmitted=true 时 bodyTruncatedBy=null。
        var resp = new Dictionary<string, object?>();
        AgentActions.Economy.ApplyBody(
            resp,
            new AgentActions.DecodedBody(null, false, 4096, null),
            omitted: true,
            effectiveMax: 512,
            truncatedBy: "economy");

        Assert.True((bool)resp["bodyOmitted"]!);
        Assert.Null(resp["bodyTruncatedBy"]);
        Assert.Equal(4096, (int)resp["bodyFullLen"]!);
    }

    [Fact]
    public void ApplyBody_field_types_are_stable()
    {
        var resp = new Dictionary<string, object?>();
        AgentActions.Economy.ApplyBody(
            resp,
            new AgentActions.DecodedBody("abc", true, 100, null),
            omitted: false,
            effectiveMax: 10,
            truncatedBy: "caller");

        Assert.IsType<bool>(resp["bodyOmitted"]);
        Assert.IsType<int>(resp["bodyMaxLenEffective"]);
        Assert.IsType<string>(resp["bodyTruncatedBy"]);
        Assert.IsType<bool>(resp["bodyTruncated"]);
        Assert.IsType<int>(resp["bodyFullLen"]);
    }

    private static string RepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        for (int i = 0; i < 8; i++)
        {
            if (Directory.Exists(Path.Combine(dir, "src", "SecBrowser", "Core", "Agent")))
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

        throw new InvalidOperationException("找不到仓库根目录");
    }
}
