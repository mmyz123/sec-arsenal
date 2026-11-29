// 仅供 tools/Bench 在 headless 环境下编译并基准 InterceptController 使用的 CefSharp 接口桩。
// 仅实现 InterceptItem 构造与 RuleMatches 命中判定所需的最小成员；不匹配真实 CefSharp 的全部 API，
// 但签名与 InterceptController.cs 中用到的完全一致，保证其可编译、可运行基准。
namespace CefSharp
{
    public enum PostDataElementType
    {
        Bytes,
        File,
    }

    public interface IPostDataElement
    {
        byte[]? Bytes { get; set; }
        PostDataElementType Type { get; set; }
    }

    public interface IPostData
    {
        System.Collections.Generic.IList<IPostDataElement> Elements { get; }
        void RemoveElements();
        IPostDataElement CreatePostDataElement();
        void AddElement(IPostDataElement element);
    }

    public interface IRequest
    {
        string? Method { get; set; }
        string? Url { get; set; }
        System.Collections.Specialized.NameValueCollection? Headers { get; }
        IPostData? PostData { get; set; }
        void SetHeaderByName(string name, string value, bool overwrite);
        void InitializePostData();
    }

    public interface IRequestCallback
    {
        bool IsDisposed { get; }
        void Continue(bool allow);
    }
}
