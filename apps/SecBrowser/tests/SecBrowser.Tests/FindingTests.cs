using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

public class FindingTests
{
    private static FindingService New() => new();

    private static JsonObject Call(object value)
        => JsonNode.Parse(JsonSerializer.Serialize(value))!.AsObject();

    [Fact]
    public void Add_import_update_and_clear()
    {
        var svc = New();
        var added = Call(svc.Add(JsonNode.Parse("{\"title\":\"XSS\",\"severity\":\"high\"}")));
        long id = added["id"]!.GetValue<long>();

        var updated = Call(svc.Update(JsonNode.Parse(
            "{\"id\":" + id + ",\"status\":\"confirmed\",\"note\":\"verified\"}")));
        Assert.Equal("confirmed", updated["status"]!.GetValue<string>());

        var imported = Call(svc.Import(JsonNode.Parse(
            "{\"findings\":[{\"name\":\"CORS\",\"category\":\"cors\",\"severity\":\"low\"}]}")));
        Assert.Equal(1, imported["added"]!.GetValue<int>());

        var list = Call(svc.List(null));
        Assert.Equal(2, list["count"]!.GetValue<int>());

        var cleared = Call(svc.Clear(null));
        Assert.Equal(2, cleared["removed"]!.GetValue<int>());
    }

    [Fact]
    public void Organizer_saves_requests()
    {
        var svc = New();
        var saved = Call(svc.SaveRequest(JsonNode.Parse("{\"reqId\":42,\"label\":\"login\"}")));
        Assert.True(saved["ok"]!.GetValue<bool>());
        Assert.Equal(1, Call(svc.ListSaved(null))["count"]!.GetValue<int>());
        Assert.True(Call(svc.RemoveSaved(JsonNode.Parse("{\"id\":" + saved["id"]!.GetValue<long>() + "}")))["ok"]!.GetValue<bool>());
    }

    [Fact]
    public void Missing_title_is_rejected()
    {
        Assert.Throws<RpcException>(() => New().Add(JsonNode.Parse("{}")));
    }
}
