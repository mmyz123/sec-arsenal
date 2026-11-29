using SecBrowser.Core.Agent;
using System.Collections.Generic;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>S3（2026-10）：响应体三态 + 截断失败可见 + 新字段口径。
/// 复用 DecodedBody 单一出口，新增 bodyOmitted / bodyMaxLenEffective / bodyTruncatedBy，
/// 与 packetDetail 既有 bodyFullLen/bodyTruncated/bodyDecodeError 口径一致。</summary>
public class BodyFieldsTests
{
    [Fact]
    public void TruncateBody_surfaces_failure_instead_of_silent_empty()
    {
        // 截断正常路径：体 10 字符、上限 5 -> truncated=true、fullLen=10、decodeError=null。
        // 失败时（异常）实现会填 decodeError 而非伪装成 (null,false)，见 ApplyBody_decode_error_is_visible。
        var body = new string('a', 10);
        var truncated = SecBrowser.Core.Agent.AgentActions.Economy.TruncateBody(body, 5);
        Assert.True(truncated.truncated);
        Assert.Equal(10, truncated.fullLen);
        Assert.Null(truncated.decodeError);
    }

    [Fact]
    public void ApplyBody_omitted_channel_reports_fullLen_but_no_body()
    {
        var resp = new Dictionary<string, object?>();
        // 模拟"没要体"但仍知道真实长度：bodyOmitted=true，bodyFullLen>0，truncatedBy=null
        SecBrowser.Core.Agent.AgentActions.Economy.ApplyBody(
            resp,
            new AgentActions.DecodedBody(null, false, 2048, null),
            omitted: true,
            effectiveMax: 0,
            truncatedBy: null);

        Assert.True((bool)resp["bodyOmitted"]!);
        Assert.Equal(2048, (int)resp["bodyFullLen"]!);
        Assert.Equal(0, (int)resp["bodyMaxLenEffective"]!);
        Assert.Null(resp["bodyTruncatedBy"]);
    }

    [Fact]
    public void ApplyBody_omitted_wins_over_truncatedBy()
    {
        // 只测「omitted:true 且 truncatedBy 传 null」等于没测：真正的坏输入是
        // 「omitted:true 但 truncatedBy 非 null」——那会让调用方以为体被 economy 截过，
        // 实际是压根没取。实测 includeBody=false 时正是报的 "economy"。
        var resp = new Dictionary<string, object?>();
        SecBrowser.Core.Agent.AgentActions.Economy.ApplyBody(
            resp,
            new AgentActions.DecodedBody(null, false, 990, null),
            omitted: true,
            effectiveMax: 512,
            truncatedBy: "economy");

        Assert.True((bool)resp["bodyOmitted"]!);
        Assert.Equal(512, (int)resp["bodyMaxLenEffective"]!);
        Assert.Null(resp["bodyTruncatedBy"]);
    }

    [Fact]
    public void ApplyBody_caller_truncation_records_effective_and_by()
    {
        var resp = new Dictionary<string, object?>();
        SecBrowser.Core.Agent.AgentActions.Economy.ApplyBody(
            resp,
            new AgentActions.DecodedBody("abc", true, 1000, null),
            omitted: false,
            effectiveMax: 300,
            truncatedBy: "caller");

        Assert.Equal(300, (int)resp["bodyMaxLenEffective"]!);
        Assert.Equal("caller", (string?)resp["bodyTruncatedBy"]);
        Assert.Equal(1000, (int)resp["bodyFullLen"]!);
        Assert.True((bool)resp["bodyTruncated"]!);
    }

    [Fact]
    public void ApplyBody_decode_error_is_visible()
    {
        var resp = new Dictionary<string, object?>();
        SecBrowser.Core.Agent.AgentActions.Economy.ApplyBody(
            resp,
            new AgentActions.DecodedBody(null, false, 50, "truncate_failed: boom"),
            omitted: false,
            effectiveMax: 512,
            truncatedBy: "economy");

        Assert.Equal("truncate_failed: boom", (string?)resp["bodyDecodeError"]);
        Assert.Equal(512, (int)resp["bodyMaxLenEffective"]!);
        Assert.Equal("economy", (string?)resp["bodyTruncatedBy"]);
    }

    [Fact]
    public void BodyPlan_per_call_zero_is_explicit_full()
    {
        var (effective, by) = SecBrowser.Core.Agent.AgentActions.Economy.BodyPlan(0);
        Assert.Equal(0, effective);
        Assert.Null(by);
    }

    [Fact]
    public void BodyPlan_per_call_positive_is_caller()
    {
        var (effective, by) = SecBrowser.Core.Agent.AgentActions.Economy.BodyPlan(300);
        Assert.Equal(300, effective);
        Assert.Equal("caller", by);
    }

    [Fact]
    public void BodyPlan_absent_uses_economy_default()
    {
        var (effective, by) = SecBrowser.Core.Agent.AgentActions.Economy.BodyPlan(null);
        // 默认 economy.maxBodyLen=512
        Assert.Equal(512, effective);
        Assert.Equal("economy", by);
    }
}
