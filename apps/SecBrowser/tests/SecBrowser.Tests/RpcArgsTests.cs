using System.Text.Json.Nodes;
using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

public class RpcArgsTests
{
    [Fact]
    public void Reads_typed_values_with_defaults()
    {
        JsonNode? node = JsonNode.Parse("""
            {
              "name": "demo",
              "count": 3,
              "ratio": 1.5,
              "enabled": true,
              "flag": false,
              "tags": ["a", "b"],
              "obj": { "k": 1 }
            }
            """);

        var args = new RpcArgs(node);

        Assert.Equal("demo", args.RequireString("name"));
        Assert.Equal(3, args.Int("count"));
        Assert.Equal(42, args.Int("missing", 42));
        Assert.Equal(1.5, args.Double("ratio"));
        Assert.True(args.Bool("enabled"));
        Assert.False(args.Bool("flag", true));
        Assert.True(args.NullableBool("missing") is null);
        Assert.Equal(new[] { "a", "b" }, args.Strings("tags"));
        Assert.Equal(1, args.Obj("obj")!["k"]!.GetValue<int>());
        Assert.True(args.Has("name"));
        Assert.False(args.Has("nope"));
    }

    [Fact]
    public void RequireString_throws_structured_error()
    {
        var args = new RpcArgs(JsonNode.Parse("{}"));

        var ex = Assert.Throws<RpcException>(() => args.RequireString("url", "需要绝对 URL"));

        Assert.Equal("PARAM_MISSING", ex.Code);
        Assert.Contains("url", ex.Message, StringComparison.Ordinal);
        Assert.Equal("需要绝对 URL", ex.Hint);
    }

    [Fact]
    public void Empty_string_is_treated_as_missing()
    {
        var args = new RpcArgs(JsonNode.Parse("""{"url":""}"""));

        var ex = Assert.Throws<RpcException>(() => args.RequireString("url"));

        Assert.Equal("PARAM_MISSING", ex.Code);
    }

    [Fact]
    public void Null_node_is_safe()
    {
        var args = new RpcArgs(null);

        Assert.Equal("fallback", args.Str("x") ?? "fallback");
        Assert.Empty(args.Strings("tags"));
        Assert.Null(args.Obj("obj"));
    }

    [Fact]
    public void Type_error_is_structured_INVALID_ARGS_with_field_name()
    {
        // S1（2026-10）：类型错的取值，过去抛 InvalidOperationException -> -32603 INTERNAL
        // （无字段名、无修法）。现在必须转成 RpcException.Invalid（code=INVALID_ARGS），
        // 且 message 含字段名、doc 指向 params.x。注意：数字字符串 "26" / 整值小数 26.0
        // 是"形态对"的合法值，不应报错（见 Long_accepts_loose_numeric_forms）。
        var args = new RpcArgs(JsonNode.Parse(@"{""id"":""abc""}"));

        var ex = Assert.Throws<RpcException>(() => args.Long("id"));

        Assert.Equal("INVALID_ARGS", ex.Code);
        Assert.Contains("id", ex.Message, StringComparison.Ordinal);
        Assert.Equal("params.id", ex.Doc);
    }

    [Fact]
    public void Str_type_error_is_structured_not_INTERNAL()
    {
        // Str 曾不走 _read：{"method":123} 会抛 InvalidOperationException，
        // 经兜底变成 -32603 INTERNAL + .NET 原文。rpc.methodSchema 正是 Str("method") 的消费者。
        var args = new RpcArgs(JsonNode.Parse(@"{""method"":123}"));

        var ex = Assert.Throws<RpcException>(() => args.Str("method"));

        Assert.Equal("INVALID_ARGS", ex.Code);
        Assert.Equal(-32602, ex.JsonRpcCode);
        Assert.Equal("params.method", ex.Doc);
    }

    [Fact]
    public void Strings_element_type_error_names_the_index()
    {
        // 数组逐元素也要有字段定位：报 name[i]，否则「第几个元素错了」无从得知。
        var args = new RpcArgs(JsonNode.Parse(@"{""ids"":[""a"",7,""c""]}"));

        var ex = Assert.Throws<RpcException>(() => args.Strings("ids"));

        Assert.Equal("INVALID_ARGS", ex.Code);
        Assert.Contains("ids[1]", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Strings_keeps_order_and_skips_nulls()
    {
        var args = new RpcArgs(JsonNode.Parse(@"{""ids"":[""a"",null,"""",""c""]}"));

        Assert.Equal(new[] { "a", "c" }, args.Strings("ids"));
    }

    [Fact]
    public void Numeric_string_is_accepted_not_error()
    {
        // S1 宽松：字符串数字 "26" 是合法形态，应正常返回 26（不是 -32603）。
        var args = new RpcArgs(JsonNode.Parse(@"{""id"":""26""}"));

        Assert.Equal(26L, args.Long("id"));
    }

    [Theory]
    [InlineData("26", 26L)]          // 数字字符串
    [InlineData(26.0, 26L)]          // 整值小数
    [InlineData(26, 26L)]            // 真数字
    public void Long_accepts_loose_numeric_forms(object value, long expected)
    {
        var json = JsonNode.Parse($@"{{""x"":{value}}}");
        var args = new RpcArgs(json);

        Assert.Equal(expected, args.Long("x"));
    }

    [Theory]
    [InlineData("true", true)]
    [InlineData("1", true)]
    [InlineData("false", false)]
    [InlineData("0", false)]
    public void Bool_accepts_loose_string_forms(string value, bool expected)
    {
        var json = JsonNode.Parse($@"{{""x"":""{value}""}}");
        var args = new RpcArgs(json);

        Assert.Equal(expected, args.Bool("x"));
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(1, true)]
    [InlineData(0, false)]
    public void Bool_accepts_loose_native_forms(object value, bool expected)
    {
        string raw = value!.ToString()!.ToLowerInvariant();
        var json = JsonNode.Parse($@"{{""x"":{raw}}}")!;
        var args = new RpcArgs(json);

        Assert.Equal(expected, args.Bool("x"));
    }

    [Fact]
    public void RequireString_empty_is_PARAM_MISSING()
    {
        var args = new RpcArgs(JsonNode.Parse(@"{""url"":""""}"));

        var ex = Assert.Throws<RpcException>(() => args.RequireString("url"));

        Assert.Equal("PARAM_MISSING", ex.Code);
        Assert.Contains("url", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void RequireInt_missing_is_PARAM_MISSING()
    {
        var args = new RpcArgs(JsonNode.Parse(@"{}"));

        var ex = Assert.Throws<RpcException>(() => args.RequireInt("port"));

        Assert.Equal("PARAM_MISSING", ex.Code);
    }
}
