using System;
using System.Text;

namespace SecBrowser.Core.Agent;

/// <summary>
/// 编解码工具：集中 hex / base64url 等手写实现，供 MacroEngine 与 AgentActions 复用，
/// 消除重复代码（重构规则3）。与各原实现逐字节一致：hex 用小写（x2），base64url 去 padding
/// 并把 +/_ 替换为 -/_，与 .NET 标准 Base64Url 约定一致。
/// </summary>
internal static class Codec
{
    private static readonly char[] HexTable = "0123456789abcdef".ToCharArray();

    public static string HexEncode(byte[] data)
    {
        if (data == null)
        {
            return "";
        }

        // 查表直写，避免每个字节 ToString("x2") 的装箱/分配（与旧实现逐字节一致：小写 x2）。
        var chars = new char[data.Length * 2];
        for (int i = 0; i < data.Length; i++)
        {
            int v = data[i];
            chars[i * 2] = HexTable[v >> 4];
            chars[i * 2 + 1] = HexTable[v & 0xF];
        }

        return new string(chars);
    }

    public static byte[] HexDecode(string hex)
    {
        hex = hex.Trim().Replace(" ", "").Replace("-", "");
        if (hex.Length % 2 != 0)
        {
            throw new ArgumentException("hex 长度必须为偶数");
        }

        var bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] = (byte)((HexNibble(hex[i * 2]) << 4) | HexNibble(hex[i * 2 + 1]));
        }

        return bytes;
    }

    private static int HexNibble(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => throw new ArgumentException("非法 hex 字符: " + c),
    };

    public static string Base64UrlEncode(byte[] data)
    {
        return Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public static byte[] Base64UrlDecode(string s)
    {
        s = s.Replace('-', '+').Replace('_', '/');
        try
        {
            return Convert.FromBase64String(PadBase64(s));
        }
        catch (FormatException)
        {
            return Array.Empty<byte>();
        }
    }

    public static string PadBase64(string s)
    {
        int pad = s.Length % 4;
        return pad == 0 ? s : s + new string('=', 4 - pad);
    }
}
