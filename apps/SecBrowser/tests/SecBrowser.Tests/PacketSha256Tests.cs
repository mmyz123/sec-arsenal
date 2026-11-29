using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// O1（2026-10-24）：失败探针的 respSha256 必须是缺失值 null，不是 sha256("") 这种"合法的假值"。
/// 旧实现下 3 个不同 URL 的失败包（status=0）respSha256 逐字节相同（e3b0c442…），
/// verify_ledger.py E13 / evidence_recheck.py D2 会把它们判成"拿到了一份相同的响应"。
/// </summary>
public class PacketSha256Tests
{
    private const string EmptyBodySha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private static AgentActions CreateActions()
    {
        var automation = new AutomationController();
        return new AgentActions(
            automation,
            new LoginGuard(automation),
            new PacketStore(),
            new InterceptController(),
            new RepeaterStore(),
            new SiteSourceStore(),
            () => null,
            _ => Task.CompletedTask,
            new MatchReplaceController());
    }

    private static PacketModel Failed(string url, long id) => new()
    {
        Id = id,
        Url = url,
        Method = "GET",
        StatusCode = 0,
        HasError = true,
        ResponseBody = null,
    };

    private static PacketModel Ok(string url, long id, string body) => new()
    {
        Id = id,
        Url = url,
        Method = "GET",
        StatusCode = 200,
        ResponseBody = System.Text.Encoding.UTF8.GetBytes(body),
    };

    [Fact]
    public void Failed_probe_has_null_respSha256_not_the_empty_body_hash()
    {
        var p = Failed("http://127.0.0.1:8801/a", 1);

        Assert.Null(p.RespSha256);
        Assert.NotEqual(EmptyBodySha256, p.RespSha256);
    }

    [Fact]
    public void Two_failed_probes_do_not_share_a_fingerprint()
    {
        var a = Failed("http://127.0.0.1:8801/a", 1);
        var b = Failed("http://127.0.0.1:8802/b", 2);

        // 旧实现：两者都是 e3b0c442… → 被判"响应一致"。现在都是 null，无法被当成"内容相同"。
        Assert.Null(a.RespSha256);
        Assert.Null(b.RespSha256);
    }

    [Fact]
    public void Status_zero_without_hasError_is_also_missing()
    {
        var p = new PacketModel { Id = 3, Url = "http://127.0.0.1:8803/c", Method = "GET", StatusCode = 0 };

        Assert.Null(p.RespSha256);
    }

    [Fact]
    public void Successful_probe_keeps_a_real_fingerprint()
    {
        var p = Ok("https://example.test/ok", 4, "{\"ok\":true}");

        Assert.NotNull(p.RespSha256);
        Assert.Equal(64, p.RespSha256!.Length);
        Assert.Equal(p.ReqSha256, p.RespSha256);
    }

    [Fact]
    public void ReqSha256_stays_the_legacy_value_on_failure()
    {
        var p = Failed("http://127.0.0.1:8801/a", 1);

        // reqSha256 字段名已 deprecated，但持久化 JSONL 仍写它——现值不动，只让 respSha256 回 null。
        Assert.Equal(EmptyBodySha256, p.ReqSha256);
    }

    [Fact]
    public void Evidence_export_json_serializes_failed_items_with_null_respSha256()
    {
        var actions = CreateActions();
        actions._packetStore.Add(Failed("http://127.0.0.1:8801/a", 1));
        actions._packetStore.Add(Failed("http://127.0.0.1:8802/b", 2));
        actions._packetStore.Add(Ok("https://example.test/ok", 3, "{\"ok\":true}"));

        string path = Path.Combine(Path.GetTempPath(), $"ev_sha_{Guid.NewGuid():N}.json");
        try
        {
            var result = actions.PacketSvc.EvidenceExport(
                new JsonObject { ["format"] = "json", ["path"] = path });
            Assert.NotNull(result);
            Assert.True(System.IO.File.Exists(path), "format=json + path 应真落盘");

            var doc = JsonNode.Parse(System.IO.File.ReadAllText(path))!;
            var items = doc["items"]!.AsArray();
            Assert.Equal(3, items.Count);

            Assert.Null(items[0]!["respSha256"]);
            Assert.Null(items[1]!["respSha256"]);
            Assert.NotNull(items[2]!["respSha256"]);
            Assert.Equal(64, items[2]!["respSha256"]!.GetValue<string>().Length);
            Assert.NotEqual(EmptyBodySha256, items[2]!["respSha256"]!.GetValue<string>());
        }
        finally
        {
            if (System.IO.File.Exists(path))
            {
                System.IO.File.Delete(path);
            }
        }
    }
}
