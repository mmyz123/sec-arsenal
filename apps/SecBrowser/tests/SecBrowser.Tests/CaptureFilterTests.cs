using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using SecBrowser.Core.Packets;
using Xunit;

namespace SecBrowser.Tests;

public class CaptureFilterTests
{
    [Fact]
    public void Filter_applies_to_packet_list_view()
    {
        try
        {
            CaptureFilterState.Clear();
            var packets = new List<PacketModel>
            {
                new() { Id = 1, Host = "allowed.test", MimeType = "text/html", StatusCode = 200 },
                new() { Id = 2, Host = "blocked.test", MimeType = "text/html", StatusCode = 200 },
                new() { Id = 3, Host = "allowed.test", MimeType = "application/json", StatusCode = 500 },
            };

            CaptureFilterState.Set("allowed.test", null, 200, 399);
            var result = CaptureFilterState.Apply(packets);
            Assert.Single(result);
            Assert.Equal(1, result[0].Id);

            var status = JsonNode.Parse(JsonSerializer.Serialize(CaptureFilterState.Status()))!.AsObject();
            Assert.True(status["enabled"]!.GetValue<bool>());
        }
        finally
        {
            CaptureFilterState.Clear();
        }
    }

    [Fact]
    public void Clear_disables_filter()
    {
        CaptureFilterState.Set("x", null, null, null);
        CaptureFilterState.Clear();
        var status = JsonNode.Parse(JsonSerializer.Serialize(CaptureFilterState.Status()))!.AsObject();
        Assert.False(status["enabled"]!.GetValue<bool>());
    }
}
