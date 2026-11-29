using CefSharp;

namespace SecBrowser.Core.Packets;

/// <summary>
/// O67: 统一从 CEF <see cref="IPostData"/> 读取请求体，并施加与响应体对齐的长度上限。
/// 原实现散落在 ResponseCaptureFilter / ResourceRequestHandlerCapture / InterceptController 三处，
/// 且均整段读入内存（一次百 MB 级上传即双倍峰值并长期驻留包环）。截断必须显式回显，不得静默。
/// </summary>
public static class PostBodyReader
{
    /// <summary>单请求体最多捕获字节数（与响应体 MaxCaptureBytes 对齐）。</summary>
    public const int MaxRequestBodyBytes = SecBrowser.Core.Constants.MaxRequestBodyBytes;

    public static byte[]? Read(IPostData? postData) => Read(postData, out _);

    /// <summary>读取请求体；truncated=true 表示超过上限，返回的是前缀。</summary>
    public static byte[]? Read(IPostData? postData, out bool truncated)
    {
        truncated = false;
        if (postData == null || postData.Elements == null || postData.Elements.Count == 0)
        {
            return null;
        }

        using var ms = new MemoryStream();
        foreach (var element in postData.Elements)
        {
            if (element.Type != PostDataElementType.Bytes || element.Bytes == null)
            {
                continue;
            }

            var bytes = element.Bytes;
            int room = MaxRequestBodyBytes - (int)ms.Length;
            if (room <= 0)
            {
                truncated = true;
                break;
            }

            if (bytes.Length > room)
            {
                ms.Write(bytes, 0, room);
                truncated = true;
                break;
            }

            ms.Write(bytes, 0, bytes.Length);
        }

        return ms.Length == 0 ? null : ms.ToArray();
    }
}
