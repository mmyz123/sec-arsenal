using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Text.Json.Nodes;

namespace SecBrowser.Core.Agent;

/// <summary>
/// finding.* / organizer.*：扫描线索与感兴趣请求的统一台账。
/// 只保存在进程内存，随 agent 生命周期；需要长期存档时用 evidence.report / project.export。
/// </summary>
internal sealed class FindingService
{
    private readonly ConcurrentDictionary<long, Finding> _findings = new();
    private readonly ConcurrentDictionary<long, SavedRequest> _saved = new();
    private long _nextFinding = 1;
    private long _nextSaved = 1;

    internal sealed class Finding
    {
        public long Id { get; set; }
        public string Title { get; set; } = "";
        public string Severity { get; set; } = "info";
        public string Category { get; set; } = "";
        public string Url { get; set; } = "";
        public string Evidence { get; set; } = "";
        public string Hint { get; set; } = "";
        public string Source { get; set; } = "manual";
        public string Status { get; set; } = "new";
        public string Note { get; set; } = "";
        public DateTimeOffset CreatedAt { get; set; }
    }

    internal sealed class SavedRequest
    {
        public long Id { get; set; }
        public long ReqId { get; set; }
        public string Label { get; set; } = "";
        public string Note { get; set; } = "";
        public string Url { get; set; } = "";
        public string Method { get; set; } = "";
        public DateTimeOffset CreatedAt { get; set; }
    }

    public object Add(JsonNode? args)
    {
        var a = new RpcArgs(args);
        var finding = new Finding
        {
            Id = Interlocked.Increment(ref _nextFinding),
            Title = a.RequireString("title"),
            Severity = (a.Str("severity") ?? "info").ToLowerInvariant(),
            Category = a.Str("category") ?? "",
            Url = a.Str("url") ?? "",
            Evidence = a.Str("evidence") ?? "",
            Hint = a.Str("hint") ?? "",
            Source = a.Str("source") ?? "manual",
            Status = "new",
            CreatedAt = DateTimeOffset.Now,
        };
        _findings[finding.Id] = finding;
        return new { ok = true, id = finding.Id };
    }

    public object Import(JsonNode? args)
    {
        var items = new RpcArgs(args).Arr("findings");
        if (items == null || items.Count == 0)
        {
            throw RpcException.Invalid("findings 必须是非空数组", "findings");
        }

        int added = 0;
        foreach (var node in items)
        {
            string title = node?["name"]?.GetValue<string>()
                ?? node?["title"]?.GetValue<string>()
                ?? node?["category"]?.GetValue<string>() ?? "signal";
            var finding = new Finding
            {
                Id = Interlocked.Increment(ref _nextFinding),
                Title = title,
                Severity = node?["severity"]?.GetValue<string>() ?? "info",
                Category = node?["category"]?.GetValue<string>() ?? "",
                Url = node?["url"]?.GetValue<string>() ?? "",
                Evidence = node?["evidence"]?.GetValue<string>() ?? "",
                Hint = node?["hint"]?.GetValue<string>() ?? "",
                Source = "scan",
                Status = "new",
                CreatedAt = DateTimeOffset.Now,
            };
            _findings[finding.Id] = finding;
            added++;
        }

        return new { ok = true, added, total = _findings.Count };
    }

    public object List(JsonNode? args)
    {
        var a = new RpcArgs(args);
        string? status = a.Str("status");
        string? severity = a.Str("severity");
        var items = _findings.Values
            .Where(f => status == null || f.Status == status)
            .Where(f => severity == null || f.Severity == severity)
            .OrderByDescending(f => f.Id)
            .ToArray();
        return new { ok = true, count = items.Length, items };
    }

    public object Get(JsonNode? args)
    {
        long id = new RpcArgs(args).RequireLong("id");
        if (!_findings.TryGetValue(id, out var f))
        {
            throw RpcException.NotFound($"发现 {id} 不存在", "id");
        }

        return new { ok = true, finding = f };
    }

    public object Update(JsonNode? args)
    {
        var a = new RpcArgs(args);
        long id = a.RequireLong("id");
        if (!_findings.TryGetValue(id, out var f))
        {
            throw RpcException.NotFound($"发现 {id} 不存在", "id");
        }

        string? status = a.Str("status");
        if (status != null)
        {
            if (status is not ("new" or "confirmed" or "ignored" or "fixed"))
            {
                throw RpcException.Invalid("status 必须是 new/confirmed/ignored/fixed", "status");
            }

            f.Status = status;
        }

        if (a.Str("note") is string note) f.Note = note;
        return new { ok = true, id, status = f.Status, note = f.Note };
    }

    public object Remove(JsonNode? args)
    {
        long id = new RpcArgs(args).RequireLong("id");
        return new { ok = _findings.TryRemove(id, out _), id };
    }

    public object Clear(JsonNode? args)
    {
        int count = _findings.Count;
        _findings.Clear();
        return new { ok = true, removed = count };
    }

    public object SaveRequest(JsonNode? args)
    {
        var a = new RpcArgs(args);
        var item = new SavedRequest
        {
            Id = Interlocked.Increment(ref _nextSaved),
            ReqId = a.RequireLong("reqId"),
            Label = a.Str("label") ?? "",
            Note = a.Str("note") ?? "",
            Url = a.Str("url") ?? "",
            Method = a.Str("method") ?? "",
            CreatedAt = DateTimeOffset.Now,
        };
        _saved[item.Id] = item;
        return new { ok = true, id = item.Id };
    }

    public object ListSaved(JsonNode? args)
    {
        var items = _saved.Values.OrderByDescending(s => s.Id).ToArray();
        return new { ok = true, count = items.Length, items };
    }

    public object RemoveSaved(JsonNode? args)
    {
        long id = new RpcArgs(args).RequireLong("id");
        return new { ok = _saved.TryRemove(id, out _), id };
    }
}
