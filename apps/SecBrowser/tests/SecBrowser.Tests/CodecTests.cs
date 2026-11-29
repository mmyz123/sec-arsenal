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

public class CodecTests
{
    [Theory]
    [InlineData("")]
    [InlineData("hello world")]
    [InlineData("中文 + emoji 🚀")]
    public void Base64Url_roundtrip(string text)
    {
        byte[] raw = Encoding.UTF8.GetBytes(text);
        string encoded = Codec.Base64UrlEncode(raw);

        Assert.DoesNotContain('+', encoded);
        Assert.DoesNotContain('/', encoded);
        Assert.DoesNotContain('=', encoded);
        Assert.Equal(raw, Codec.Base64UrlDecode(encoded));
    }

    [Theory]
    [InlineData("")]
    [InlineData("deadbeef")]
    [InlineData("0011aaff")]
    public void Hex_roundtrip(string hex)
    {
        byte[] decoded = Codec.HexDecode(hex);
        Assert.Equal(hex, Codec.HexEncode(decoded));
    }

    [Fact]
    public void Hex_encode_is_lowercase()
    {
        Assert.Equal("00ff10", Codec.HexEncode(new byte[] { 0x00, 0xFF, 0x10 }));
    }

    [Fact]
    public void PadBase64_restores_padding()
    {
        Assert.Equal("YQ==", Codec.PadBase64("YQ"));
    }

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

    private static JsonObject Process(string args)
        => JsonNode.Parse(JsonSerializer.Serialize(CreateActions().MiscSvc.CodecProcess(JsonNode.Parse(args))))!.AsObject();

    [Fact]
    public void Codec_process_chains_operations()
    {
        var result = Process("{\"text\":\"hello\",\"steps\":[{\"op\":\"base64-encode\"},{\"op\":\"base64-decode\"}]}");
        Assert.Equal("hello", result["result"]!.GetValue<string>());
        Assert.Equal(2, result["steps"]!.AsArray().Count);
    }

    [Fact]
    public void Codec_process_rot13_wraps_correctly()
    {
        var result = Process("{\"text\":\"Nopqrst\",\"steps\":[{\"op\":\"rot13\"}]}");
        Assert.Equal("Abcdefg", result["result"]!.GetValue<string>());
    }

    [Fact]
    public void Codec_process_unknown_op_is_rejected()
    {
        Assert.Throws<RpcException>(() => CreateActions().MiscSvc.CodecProcess(JsonNode.Parse(
            "{\"text\":\"x\",\"steps\":[{\"op\":\"magic\"}]}")));
    }

    private static JsonObject Verify(string args)
        => JsonNode.Parse(JsonSerializer.Serialize(CreateActions().MiscSvc.JwtVerify(JsonNode.Parse(args))))!.AsObject();

    [Fact]
    public void Jwt_verify_accepts_correct_secret_and_rejects_wrong_one()
    {
        var encoded = JsonNode.Parse(JsonSerializer.Serialize(CreateActions().MiscSvc.CodecEncode(
            new JsonObject { ["op"] = "jwt", ["payload"] = "{\"sub\":\"1\"}", ["secret"] = "s" })))!.AsObject();
        string token = encoded["token"]!.GetValue<string>();

        var good = Verify("{\"token\":\"" + token + "\",\"secret\":\"s\"}");
        var bad = Verify("{\"token\":\"" + token + "\",\"secret\":\"wrong\"}");

        Assert.True(good["valid"]!.GetValue<bool>());
        Assert.False(bad["valid"]!.GetValue<bool>());
        Assert.Equal("HMAC 签名不匹配", bad["error"]!.GetValue<string>());
    }

    [Fact]
    public void Jwt_verify_rejects_alg_none()
    {
        string header = Codec.Base64UrlEncode(Encoding.UTF8.GetBytes("{\"alg\":\"none\",\"typ\":\"JWT\"}"));
        string payload = Codec.Base64UrlEncode(Encoding.UTF8.GetBytes("{\"sub\":\"1\"}"));
        string token = header + "." + payload + ".";

        var result = Verify("{\"token\":\"" + token + "\"}");

        Assert.False(result["valid"]!.GetValue<bool>());
        Assert.Contains("none", result["error"]!.GetValue<string>());
    }
}
