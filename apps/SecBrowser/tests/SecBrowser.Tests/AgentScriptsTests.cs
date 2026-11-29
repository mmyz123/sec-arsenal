using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

public class AgentScriptsTests
{
    [Fact]
    public void Stealth_script_is_embedded_and_non_empty()
    {
        string script = AgentScripts.Stealth;

        Assert.False(string.IsNullOrWhiteSpace(script));
        Assert.Contains("__stealth", script);
        Assert.Contains("webdriver", script);
        Assert.Contains("toDataURL", script);
    }

    [Fact]
    public void Stealth_script_is_cached()
    {
        Assert.Same(AgentScripts.Stealth, AgentScripts.Stealth);
    }
}
