using System.Collections.Specialized;
using System.Text;

namespace SecBrowser.Core.Replay;

/// <summary>
/// A request saved in the Repeater (Burp-style). Kept in a list, editable, and
/// can be sent repeatedly.
/// </summary>
public sealed class RepeaterItem
{
    private static int _nextId = 1;

    public RepeaterItem(string? url = null, string? method = null,
        NameValueCollection? headers = null, string? body = null)
    {
        Id = _nextId++;
        Method = string.IsNullOrWhiteSpace(method) ? "GET" : method.Trim();
        Url = string.IsNullOrWhiteSpace(url) ? "http://" : url;
        Headers = headers ?? new NameValueCollection();
        Body = body ?? "";
        UpdateDisplay();
    }

    public int Id { get; }
    public string Method { get; set; }
    public string Url { get; set; }
    public NameValueCollection Headers { get; set; }
    public string Body { get; set; }

    /// <summary>Short display string for the list.</summary>
    public string Display { get; private set; } = "";

    public void UpdateDisplay()
    {
        string path = Url;
        try
        {
            var uri = new Uri(Url);
            path = uri.PathAndQuery;
        }
        catch
        {
            // keep raw
        }

        Display = $"{Method} {path}";
    }

    public string BuildRequestText()
    {
        var sb = new StringBuilder();
        foreach (string? key in Headers.AllKeys)
        {
            if (key != null)
            {
                sb.AppendLine($"{key}: {Headers[key]}");
            }
        }

        return sb.ToString();
    }
}