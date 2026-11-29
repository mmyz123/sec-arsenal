using System.Collections.Specialized;
using System.Text;
using SecBrowser.Core.Packets;
using Xunit;

namespace SecBrowser.Tests;

public class HarConverterTests
{
    private static PacketModel SamplePacket() => new()
    {
        Id = 42,
        TabId = 7,
        StartedAt = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
        CompletedAt = new DateTimeOffset(2026, 1, 2, 3, 4, 6, TimeSpan.Zero),
        Url = "https://example.com/api/items?q=1",
        Method = "POST",
        Host = "example.com",
        Path = "/api/items",
        Query = "?q=1",
        Scheme = "https",
        MimeType = "application/json",
        ResourceType = "XHR",
        StatusCode = 201,
        StatusText = "Created",
        RequestHeaders = new NameValueCollection { { "Accept", "application/json" } },
        ResponseHeaders = new NameValueCollection { { "Content-Type", "application/json" } },
        RequestBody = Encoding.UTF8.GetBytes("{\"q\":1}"),
        ResponseBody = Encoding.UTF8.GetBytes("{\"ok\":true}"),
        IsRequestComplete = true,
    };

    [Fact]
    public void ToHar_then_FromHar_roundtrips_core_fields()
    {
        PacketModel packet = SamplePacket();

        string har = HarConverter.ToHar(new[] { packet });
        List<PacketModel> restored = HarConverter.FromHar(har, startId: 100);

        PacketModel copy = Assert.Single(restored);
        Assert.Equal(packet.Url, copy.Url);
        Assert.Equal(packet.Method, copy.Method);
        Assert.Equal(packet.StatusCode, copy.StatusCode);
        Assert.Equal(packet.MimeType, copy.MimeType);
        Assert.Equal(packet.RequestBodyText, copy.RequestBodyText);
        Assert.Equal(packet.ResponseBodyText, copy.ResponseBodyText);
        Assert.Equal("application/json", copy.RequestHeaders["Accept"]);
        Assert.Equal("application/json", copy.ResponseHeaders["Content-Type"]);
        Assert.Equal(100, copy.Id);
    }

    [Fact]
    public void ToHar_emits_valid_har_1_2_envelope()
    {
        string har = HarConverter.ToHar(new[] { SamplePacket() });

        using var doc = System.Text.Json.JsonDocument.Parse(har);
        var log = doc.RootElement.GetProperty("log");
        Assert.Equal("1.2", log.GetProperty("version").GetString());
        Assert.Single(log.GetProperty("entries").EnumerateArray());
    }

    [Fact]
    public void Empty_packet_list_produces_empty_entries()
    {
        string har = HarConverter.ToHar(Array.Empty<PacketModel>());

        List<PacketModel> restored = HarConverter.FromHar(har);
        Assert.Empty(restored);
    }
}
