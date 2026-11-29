using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Sources;
using Xunit;

namespace SecBrowser.Tests;

public class CapturedCodecTests
{
    private static (AgentActions Actions, PacketStore Store) Create()
    {
        var store = new PacketStore();
        var automation = new AutomationController();
        var actions = new AgentActions(
            automation,
            new LoginGuard(automation),
            store,
            new InterceptController(),
            new RepeaterStore(),
            new SiteSourceStore(),
            () => null,
            _ => Task.CompletedTask,
            new MatchReplaceController());
        return (actions, store);
    }

    private static JsonObject Decode(AgentActions actions, string args)
        => JsonNode.Parse(JsonSerializer.Serialize(actions.PacketSvc.CodecDecodeCaptured(JsonNode.Parse(args))))!.AsObject();

    private static byte[] Gzip(string text)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionMode.Compress, true))
        {
            byte[] bytes = Encoding.UTF8.GetBytes(text);
            gz.Write(bytes, 0, bytes.Length);
        }

        return ms.ToArray();
    }

    [Fact]
    public void Gzip_body_is_decompressed_before_decoding()
    {
        var (actions, store) = Create();
        store.Add(new PacketModel
        {
            Id = 1,
            Url = "https://example.test/gzip",
            Method = "GET",
            StatusCode = 200,
            ResponseHeaders = new System.Collections.Specialized.NameValueCollection
            {
                ["Content-Encoding"] = "gzip",
                ["Content-Type"] = "text/plain",
            },
            ResponseBody = Gzip("plain text after gzip"),
        });

        var result = Decode(actions, "{\"id\":1}");

        Assert.Equal("text", result["op"]!.GetValue<string>());
        Assert.Equal("plain text after gzip", result["result"]!.GetValue<string>());
        Assert.Null(result["decodeError"]);
    }

    [Fact]
    public void Auto_detects_base64_in_captured_body()
    {
        var (actions, store) = Create();
        string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes("decoded secret"));
        store.Add(new PacketModel
        {
            Id = 2,
            Url = "https://example.test/b64",
            Method = "GET",
            StatusCode = 200,
            ResponseBody = Encoding.UTF8.GetBytes(encoded),
        });

        var result = Decode(actions, "{\"id\":2}");

        Assert.Equal("base64", result["op"]!.GetValue<string>());
        Assert.Equal("decoded secret", result["result"]!.GetValue<string>());
    }

    [Fact]
    public void Missing_packet_reports_not_found()
    {
        var (actions, _) = Create();
        Assert.Throws<RpcException>(() => actions.PacketSvc.CodecDecodeCaptured(JsonNode.Parse("{\"id\":999}")));
    }

    [Fact]
    public void Request_part_uses_request_body()
    {
        var (actions, store) = Create();
        store.Add(new PacketModel
        {
            Id = 3,
            Url = "https://example.test/post",
            Method = "POST",
            StatusCode = 200,
            RequestBody = Encoding.UTF8.GetBytes("aGVsbG8gd29ybGQ="),
        });

        var result = Decode(actions, "{\"id\":3,\"part\":\"request\"}");

        Assert.Equal("request", result["part"]!.GetValue<string>());
        Assert.Equal("hello world", result["result"]!.GetValue<string>());
    }
}
