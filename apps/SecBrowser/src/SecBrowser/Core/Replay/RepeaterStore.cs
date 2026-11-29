using System.Collections.Specialized;
using System.Linq;

namespace SecBrowser.Core.Replay;

/// <summary>
/// Thread-safe store of Repeater items shared by the UI and the Agent.
/// </summary>
public sealed class RepeaterStore
{
    private readonly object _gate = new();
    private readonly List<RepeaterItem> _items = new();

    public event Action? Changed;

    public RepeaterItem Add(string? url = null, string? method = null,
        NameValueCollection? headers = null, string? body = null)
    {
        var item = new RepeaterItem(url, method, headers, body);
        lock (_gate)
        {
            _items.Add(item);
        }

        Changed?.Invoke();
        return item;
    }

    public RepeaterItem? Get(string name)
    {
        lock (_gate)
        {
            if (int.TryParse(name, out int id))
            {
                return _items.FirstOrDefault(i => i.Id == id);
            }

            return _items.FirstOrDefault(i =>
                (i.Display != null && i.Display.Contains(name, StringComparison.OrdinalIgnoreCase)) ||
                (i.Url != null && i.Url.Contains(name, StringComparison.OrdinalIgnoreCase)));
        }
    }

    public void Remove(RepeaterItem item)
    {
        lock (_gate)
        {
            _items.Remove(item);
        }

        Changed?.Invoke();
    }

    public void Clear()
    {
        lock (_gate)
        {
            _items.Clear();
        }

        Changed?.Invoke();
    }

    public List<RepeaterItem> Snapshot()
    {
        lock (_gate)
        {
            return _items.ToList();
        }
    }
}