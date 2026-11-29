using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

public class IntruderMarkerTests
{
    [Fact]
    public void Plain_marker_is_replaced_with_first_payload()
    {
        string result = RepeaterService.SubstituteMarkers("id=§", "§", new List<string> { "1'" });

        Assert.Equal("id=1'", result);
    }

    [Fact]
    public void Positional_markers_map_to_payload_lists()
    {
        string result = RepeaterService.SubstituteMarkers(
            "u=§0§&p=§1§", "§", new List<string> { "admin", "secret" });

        Assert.Equal("u=admin&p=secret", result);
    }

    [Fact]
    public void Out_of_range_positional_marker_is_dropped_by_the_plain_marker_pass()
    {
        // Documented behaviour: the plain-marker pass then replaces the remaining
        // marker with the first payload, so the result is never left with "§".
        string result = RepeaterService.SubstituteMarkers("u=§5§", "§", new List<string> { "admin" });

        Assert.Equal("u=admin5admin", result);
    }

    [Fact]
    public void Text_without_marker_is_returned_as_is()
    {
        Assert.Equal("plain", RepeaterService.SubstituteMarkers("plain", "§", new List<string> { "x" }));
        Assert.Equal("", RepeaterService.SubstituteMarkers("", "§", new List<string> { "x" }));
    }

    [Fact]
    public void Custom_marker_is_supported()
    {
        string result = RepeaterService.SubstituteMarkers("q={{X}}", "{{X}}", new List<string> { "boom" });

        Assert.Equal("q=boom", result);
    }

    [Fact]
    public void Empty_payload_list_leaves_text_untouched()
    {
        Assert.Equal("id=§", RepeaterService.SubstituteMarkers("id=§", "§", new List<string>()));
    }

    [Fact]
    public void Builtin_payload_generators_work()
    {
        var numbers = RepeaterService.GeneratePayloads(
            System.Text.Json.Nodes.JsonNode.Parse("{\"type\":\"numbers\",\"start\":5,\"count\":3,\"step\":2}")!.AsObject());
        Assert.Equal(new[] { "5", "7", "9" }, numbers);

        var range = RepeaterService.GeneratePayloads(
            System.Text.Json.Nodes.JsonNode.Parse("{\"type\":\"range\",\"from\":2,\"to\":6,\"step\":2}")!.AsObject());
        Assert.Equal(new[] { "2", "4", "6" }, range);

        var nulls = RepeaterService.GeneratePayloads(
            System.Text.Json.Nodes.JsonNode.Parse("{\"type\":\"null\",\"count\":2}")!.AsObject());
        Assert.Equal(new[] { "", "" }, nulls);
    }

    [Fact]
    public void Payload_process_steps_are_applied_in_order()
    {
        var lists = new List<List<string>> { new() { "abc" } };
        var args = System.Text.Json.Nodes.JsonNode.Parse(
            "{\"payloadProcess\":[{\"op\":\"base64\"},{\"op\":\"prefix\",\"value\":\"P-\"}]}");

        var result = RepeaterService.ProcessPayloads(lists, args);

        Assert.Equal("P-" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("abc")), result[0][0]);
    }

    [Fact]
    public void Batteringram_repeats_the_same_payload_at_every_position()
    {
        var lists = new List<List<string>>
        {
            new() { "a", "b" },
            new() { "x", "y", "z" },
        };

        var combos = RepeaterService.BuildIntruderComboPlan("batteringram", lists).ToList();

        Assert.Equal(2, combos.Count);
        Assert.All(combos, c => Assert.Equal(new[] { c[0], c[0] }, c));
        Assert.Equal(new[] { "a" }, combos[0].Distinct());
        Assert.Equal(new[] { "b" }, combos[1].Distinct());
    }
}
