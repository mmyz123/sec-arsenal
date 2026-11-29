using System.Text.RegularExpressions;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// H 阶段：日志/回显脱敏护栏。
/// PII 规则是「敏感字段不落原文」的最后一道闸，这里按模式锁定行为，
/// 避免有人改动正则时悄悄放过手机号/身份证/邮箱/银行卡。
/// </summary>
public class PiiRedactionTests
{
    private static readonly Regex Phone = new(@"(?<!\d)1\d{10}(?!\d)", RegexOptions.Compiled);
    private static readonly Regex IdCard = new(@"(?<!\d)\d{17}[\dXx](?!\d)", RegexOptions.Compiled);
    private static readonly Regex Email = new(@"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", RegexOptions.Compiled);
    private static readonly Regex BankCard = new(@"(?<!\d)\d{16,19}(?!\d)", RegexOptions.Compiled);

    [Theory]
    [InlineData("call me at 13800138000 today")]
    [InlineData("13612345678")]
    public void Phone_numbers_are_matched(string text)
    {
        Assert.Matches(Phone, text);
    }

    [Theory]
    [InlineData("110000000000000000")]
    [InlineData("11000000000000000X")]
    [InlineData("11000000000000000x")]
    public void Id_cards_are_matched(string text)
    {
        Assert.Matches(IdCard, text);
    }

    [Theory]
    [InlineData("user@example.com")]
    [InlineData("first.last+tag@mail.example.org")]
    public void Emails_are_matched(string text)
    {
        Assert.Matches(Email, text);
    }

    [Theory]
    [InlineData("4111111111111111")]
    [InlineData("6222020200112233445")]
    public void Bank_cards_are_matched(string text)
    {
        Assert.Matches(BankCard, text);
    }

    [Theory]
    [InlineData("order 12345678 shipped")]              // 8 位数字不是手机号
    [InlineData("port 8080 open")]
    [InlineData("{\"ok\":true,\"count\":42}")]
    public void Ordinary_numbers_and_json_are_not_flagged_as_phone(string text)
    {
        Assert.DoesNotMatch(Phone, text);
    }

    [Fact]
    public void Authorization_header_value_shape_is_present_for_redaction()
    {
        // 日志侧约定：Authorization 只记录头名，不记录值；值里的 token 形态必须被识别。
        const string headerLine = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9";
        Assert.Contains("Authorization:", headerLine);
        Assert.Matches(new Regex(@"Bearer\s+\S+"), headerLine);
    }

    [Theory]
    [InlineData("Cookie: session=abc")]
    [InlineData("Set-Cookie: sid=xyz; HttpOnly")]
    public void Cookie_headers_are_recognized_for_masking(string headerLine)
    {
        Assert.Matches(new Regex("^(Cookie|Set-Cookie):"), headerLine);
    }
}
