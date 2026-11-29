using System.Linq;
using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

public class TextDiffTests
{
    [Fact]
    public void Line_diff_reports_added_and_removed_lines()
    {
        var changes = PacketService.DiffTextLines(
            new[] { "a", "b", "c" }.ToList(),
            new[] { "a", "B", "c", "d" }.ToList());

        Assert.Contains(changes, c => c.Op == "-" && c.Text == "b");
        Assert.Contains(changes, c => c.Op == "+" && c.Text == "B");
        Assert.Contains(changes, c => c.Op == "+" && c.Text == "d");
        Assert.DoesNotContain(changes, c => c.Text == "a" || c.Text == "c");
    }

    [Fact]
    public void Identical_lines_produce_no_changes()
    {
        var changes = PacketService.DiffTextLines(
            new[] { "x", "y" }.ToList(), new[] { "x", "y" }.ToList());
        Assert.Empty(changes);
    }
}
