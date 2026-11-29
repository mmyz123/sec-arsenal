using System.Text.Json;
using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

public class RpcExportTests
{
    [Fact]
    public void Export_contains_all_catalog_methods()
    {
        var result = JsonNode.Parse(JsonSerializer.Serialize(new RpcExportService().Export(JsonNode.Parse("{}"))))!.AsObject();
        int expected = MethodCatalog.Methods.Count;
        Assert.True(result["ok"]!.GetValue<bool>());
        Assert.Equal(expected, result["count"]!.GetValue<int>());
    }

    [Fact]
    public void Category_filter_works()
    {
        var result = JsonNode.Parse(JsonSerializer.Serialize(new RpcExportService().Export(
            JsonNode.Parse("{\"category\":\"mitm\"}"))))!.AsObject();
        Assert.True(result["count"]!.GetValue<int>() > 0);
        foreach (var node in result["contract"]!["methods"]!.AsArray())
        {
            Assert.Equal("mitm", node!["category"]!.GetValue<string>());
        }
    }
}
