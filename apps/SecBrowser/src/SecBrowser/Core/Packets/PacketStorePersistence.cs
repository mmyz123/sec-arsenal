using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SecBrowser.Core.Packets;

/// <summary>P0-1（2026-10-14）：PacketStore JSONL 持久化。
/// 默认关闭（零内存开销）；启用后 Add() 把序列化行**入内存队列即返回**（O56：原持锁+AutoFlush
/// 每包同步落盘会阻塞 CEF 捕获线程），后台单线程按批写盘（500ms 周期 + 满载即写）；
/// 进程正常退出 ProcessExit 全排空（同 LogSink.Drain 口径）、换路径 Enable 前内联排空旧 writer。
/// 重启后 agent.setStorePersistence {restore:true} 恢复；PII 打码与 RedactPii 同口径（由调用方传入 redact 委托）。</summary>
public sealed class PacketStorePersistence : IDisposable
{
    private readonly object _gate = new();
    private StreamWriter? _writer;
    private string _path = "";
    private bool _enabled;
    private bool _bodyHashOnly;
    private Func<string, string>? _redact;
    private long _restoredCount;
    private long _lastRestoredId;

    // O56(2026-10-16): 内存队列 + 后台写线程——Append 热路径零磁盘 IO、零持锁写。
    private readonly ConcurrentQueue<string> _pending = new();
    private readonly AutoResetEvent _flushSignal = new(false);
    private Thread? _flushThread;
    private volatile bool _stopFlush;
    private int _pendingCount;
    private const int MaxPendingLines = 5000;   // 溢出丢最旧并计入 writeFailures（可见性，不阻塞捕获）
    private const int FlushIntervalMs = 500;
    private static volatile PacketStorePersistence? _active;
    private static bool _exitHooked;

    public bool Enabled { get { lock (_gate) { return _enabled; } } }
    public string Path { get { lock (_gate) { return _path; } } }
    public bool BodyHashOnly { get { lock (_gate) { return _bodyHashOnly; } } }
    public long RestoredCount => _restoredCount;
    public long LastRestoredId => _lastRestoredId;

    /// <summary>启用/切换持久化路径。bodyHashOnly=true 时体只存 sha256（省盘、防 PII 落盘）。</summary>
    public void Enable(string path, bool bodyHashOnly, Func<string, string>? redact)
    {
        lock (_gate)
        {
            // O56: 换路径前把仍挂队的行先写进**旧** writer（原同步写不存在该窗口），再换 writer。
            DrainPendingLocked();
            CloseWriterNoLock();
            _path = path;
            _bodyHashOnly = bodyHashOnly;
            _redact = redact;
            string? dir = System.IO.Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            // append 模式：已有文件继续写，不截断；FileShare.ReadWrite 允许 Restore 并发读。
            // O56: AutoFlush=false——由后台线程按批 Flush（原每行同步落盘=热路径磁盘 IO）。
            _writer = new StreamWriter(
                new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite),
                new UTF8Encoding(false))
            {
                AutoFlush = false,
            };
            _enabled = true;
            _stopFlush = false;
            _active = this;
            if (_flushThread == null || !_flushThread.IsAlive)
            {
                _flushThread = new Thread(FlushLoop) { IsBackground = true, Name = "PacketStorePersist" };
                _flushThread.Start();
            }

            HookExitOnceNoLock();
        }
    }

    public void Disable()
    {
        Thread? t;
        lock (_gate)
        {
            _enabled = false;
            _stopFlush = true;
            t = _flushThread;
        }

        // O56: 锁外 join——flush 线程逐行写需拿 _gate，锁内 join 必死锁。
        // join 前 writer 仍开，线程先把队列排空写旧文件；join 后再关 writer。
        _flushSignal.Set();
        t?.Join(5000);
        lock (_gate)
        {
            if (ReferenceEquals(_active, this))
            {
                _active = null;
            }

            _flushThread = null;
            CloseWriterNoLock();
        }
    }

    private void CloseWriterNoLock()
    {
        if (_writer != null)
        {
            _writer.Dispose();
            _writer = null;
        }
    }

    /// <summary>O56: 须在 _gate 内——把队列残行写进当前 writer（Enable 换路径前/退出收口用）。</summary>
    private void DrainPendingLocked()
    {
        while (_pending.TryDequeue(out var line))
        {
            Interlocked.Decrement(ref _pendingCount);
            if (_writer == null)
            {
                continue;
            }

            try
            {
                _writer.WriteLine(line);
            }
            catch
            {
                Interlocked.Increment(ref _writeFailures);
            }
        }

        if (_writer != null)
        {
            try
            {
                _writer.Flush();
            }
            catch
            {
                Interlocked.Increment(ref _writeFailures);
            }
        }
    }

    /// <summary>后台写线程：出队（无锁）→ 拿锁写一行 → 周期/批末 Flush。500ms 心跳 + 每次入队唤醒。</summary>
    private void FlushLoop()
    {
        while (true)
        {
            _flushSignal.WaitOne(FlushIntervalMs);
            bool wrote = false;
            while (_pending.TryDequeue(out var line))
            {
                Interlocked.Decrement(ref _pendingCount);
                lock (_gate)
                {
                    if (_writer == null)
                    {
                        continue;
                    }

                    try
                    {
                        _writer.WriteLine(line);
                        wrote = true;
                    }
                    catch
                    {
                        Interlocked.Increment(ref _writeFailures);
                    }
                }
            }

            if (wrote)
            {
                lock (_gate)
                {
                    try
                    {
                        _writer?.Flush();
                    }
                    catch
                    {
                        Interlocked.Increment(ref _writeFailures);
                    }
                }
            }

            bool stop;
            lock (_gate)
            {
                stop = _stopFlush;
            }

            if (stop && _pending.IsEmpty)
            {
                break;
            }
        }
    }

    private void HookExitOnceNoLock()
    {
        if (_exitHooked)
        {
            return;
        }

        _exitHooked = true;
        AppDomain.CurrentDomain.ProcessExit += (_, _) => _active?.DrainForExit();
    }

    /// <summary>O56 红线：进程退出时把内存队列全量排空落盘（同 LogSink.Drain + ProcessExit 口径）。</summary>
    private void DrainForExit()
    {
        Thread? t;
        lock (_gate)
        {
            _stopFlush = true;
            t = _flushThread;
        }

        _flushSignal.Set();
        t?.Join(3000);
        lock (_gate)
        {
            _flushThread = null;
            CloseWriterNoLock();
        }
    }

    /// <summary>Add() 热路径回调：O56——序列化出**一行字符串**（锁外读配置）后入内存队列即返回，
    /// 磁盘 IO 全在后台线程；失败/溢出绝不打断入册（吞异常，仅计数）。</summary>
    private long _writeFailures;
    public long WriteFailures => Interlocked.Read(ref _writeFailures);

    public void Append(PacketModel p)
    {
        bool hashOnly;
        Func<string, string>? redact;
        lock (_gate)
        {
            if (!_enabled || _writer == null)
            {
                return;
            }

            hashOnly = _bodyHashOnly;
            redact = _redact;
        }

        try
        {
            string line = JsonSerializer.Serialize(BuildLine(p, hashOnly, redact));
            _pending.Enqueue(line);
            if (Interlocked.Increment(ref _pendingCount) > MaxPendingLines)
            {
                if (_pending.TryDequeue(out _))
                {
                    Interlocked.Decrement(ref _pendingCount);
                }

                Interlocked.Increment(ref _writeFailures);
            }

            _flushSignal.Set();
        }
        catch
        {
            Interlocked.Increment(ref _writeFailures);
        }
    }

    private Dictionary<string, object?> BuildLine(PacketModel p, bool bodyHashOnly, Func<string, string>? redact)
    {
        var obj = new Dictionary<string, object?>
        {
            ["id"] = p.Id,
            ["tabId"] = p.TabId,
            ["startedAt"] = p.StartedAt.ToString("o"),
            ["completedAt"] = p.CompletedAt.ToString("o"),
            ["url"] = p.Url,
            ["method"] = p.Method,
            ["host"] = p.Host,
            ["path"] = p.Path,
            ["query"] = p.Query,
            ["scheme"] = p.Scheme,
            ["mimeType"] = p.MimeType,
            ["resourceType"] = p.ResourceType,
            ["initiator"] = p.Initiator,
            ["statusCode"] = p.StatusCode,
            ["statusText"] = p.StatusText,
            ["receivedContentLength"] = p.ReceivedContentLength,
            ["bodySize"] = p.BodySize,
            ["isRequestComplete"] = p.IsRequestComplete,
            ["hasError"] = p.HasError,
            ["isRedirectHop"] = p.IsRedirectHop,
            ["redirectHopIds"] = p.RedirectHopIds,
            ["origin"] = p.Origin,
            ["session"] = p.Session,
        };

        // 体：hash-only 存哈希；否则存文本（PII 打码，同 RedactPii 口径）
        if (bodyHashOnly)
        {
            obj["reqSha256"] = p.ReqSha256;
            obj["respSha256"] = p.RespSha256;
            obj["reqHash"] = p.ReqHash;
        }
        else
        {
            string rbody = redact != null ? redact(p.RequestBodyText) : p.RequestBodyText;
            string sbody = redact != null ? redact(p.ResponseBodyText) : p.ResponseBodyText;
            obj["requestBodyText"] = rbody;
            obj["responseBodyText"] = sbody;
            obj["reqSha256"] = p.ReqSha256;
            obj["respSha256"] = p.RespSha256;
            obj["reqHash"] = p.ReqHash;
        }

        // 头：hash-only 不存；全文模式存字典
        if (!bodyHashOnly)
        {
            obj["requestHeaders"] = ToHeaderDict(p.RequestHeaders);
            obj["responseHeaders"] = ToHeaderDict(p.ResponseHeaders);
        }

        return obj;
    }

    private static Dictionary<string, string> ToHeaderDict(System.Collections.Specialized.NameValueCollection h)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string? key in h.AllKeys)
        {
            if (key != null)
            {
                d[key] = h[key] ?? "";
            }
        }

        return d;
    }

    /// <summary>从 JSONL 恢复包进 store（仅恢复 id 大于 lastRestoredId 的行）。
    /// 返回本次恢复条数；失败行跳过并计数，不中断。</summary>
    public List<PacketModel> Restore(long lastRestoredId)
    {
        var list = new List<PacketModel>();

        // O73: 路径快照后锁外读文件+解析——原实现整个 Restore 持 _gate，10 万行 JSONL
        // 恢复期间所有抓包入册都被阻塞（表现为 UI/agent 卡死后涌出）。
        string path;
        lock (_gate)
        {
            path = _path;
        }

        if (string.IsNullOrEmpty(path) || !File.Exists(path))
        {
            return list;
        }

        long skipped = 0;
        {
            // FileShare.ReadWrite：writer 可能仍持句柄（Enable 后未 Disable），允许并发读
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (var sr = new StreamReader(fs, Encoding.UTF8))
            {
                string? line;
                while ((line = sr.ReadLine()) != null)
                {
                    if (string.IsNullOrWhiteSpace(line))
                    {
                        continue;
                    }

                    try
                    {
                        // O73: 已恢复行的廉价预过滤——不付 JSON 解析（10 万行重复恢复时省掉整文件解析）
                        if (lastRestoredId > 0 && TryReadIdPrefix(line, out long idGuess) && idGuess <= lastRestoredId)
                        {
                            continue;
                        }

                        using var doc = JsonDocument.Parse(line);
                        var root = doc.RootElement;
                        long id = root.GetProperty("id").GetInt64();
                        if (id <= lastRestoredId)
                        {
                            continue;
                        }

                        var p = FromJson(root);
                        if (p != null)
                        {
                            list.Add(p);
                        }
                    }
                    catch
                    {
                        skipped++;
                    }
                }
            }

        }

        // O73: 只有游标更新留在锁内（读文件/解析全程不持 _gate）
        lock (_gate)
        {
            _lastRestoredId = list.Count > 0 ? list[^1].Id : lastRestoredId;
            _restoredCount = list.Count;
        }

        return list;
    }

    /// <summary>O73: 从行首附近廉价读 id（不解析 JSON），用于已恢复行的快速跳过。</summary>
    private static bool TryReadIdPrefix(string line, out long id)
    {
        id = 0;
        int p = line.IndexOf("\"id\":", StringComparison.Ordinal);
        if (p < 0)
        {
            return false;
        }

        int i = p + 5;
        while (i < line.Length && (line[i] == ' ' || line[i] == '\t'))
        {
            i++;
        }

        bool any = false;
        while (i < line.Length && line[i] >= '0' && line[i] <= '9')
        {
            if (id > (long.MaxValue - 9) / 10)
            {
                return false;
            }

            id = id * 10 + (line[i] - '0');
            any = true;
            i++;
        }

        return any;
    }

    /// <summary>从 JSONL 行还原 PacketModel。bodyHashOnly 行无体，ResponseBody=null。</summary>
    private static PacketModel? FromJson(JsonElement root)
    {
        long id = root.GetProperty("id").GetInt64();
        var nvc = new System.Collections.Specialized.NameValueCollection();
        if (root.TryGetProperty("requestHeaders", out var rh) && rh.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in rh.EnumerateObject())
            {
                nvc[prop.Name] = prop.Value.GetString() ?? "";
            }
        }

        var respH = new System.Collections.Specialized.NameValueCollection();
        if (root.TryGetProperty("responseHeaders", out var sh) && sh.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in sh.EnumerateObject())
            {
                respH[prop.Name] = prop.Value.GetString() ?? "";
            }
        }

        byte[]? reqBody = null;
        if (root.TryGetProperty("requestBodyText", out var rb) && rb.ValueKind == JsonValueKind.String)
        {
            reqBody = Encoding.UTF8.GetBytes(rb.GetString() ?? "");
        }

        byte[]? respBody = null;
        if (root.TryGetProperty("responseBodyText", out var sb) && sb.ValueKind == JsonValueKind.String)
        {
            respBody = Encoding.UTF8.GetBytes(sb.GetString() ?? "");
        }

        long[] hopIds = System.Array.Empty<long>();
        if (root.TryGetProperty("redirectHopIds", out var hops) && hops.ValueKind == JsonValueKind.Array)
        {
            var tmp = new List<long>();
            foreach (var h in hops.EnumerateArray())
            {
                tmp.Add(h.GetInt64());
            }

            hopIds = tmp.ToArray();
        }

        return new PacketModel
        {
            Id = id,
            TabId = root.TryGetProperty("tabId", out var tid) ? tid.GetInt32() : 0,
            StartedAt = DateTimeOffset.TryParse(root.TryGetProperty("startedAt", out var sa) ? sa.GetString() : null, out var s) ? s : DateTimeOffset.MinValue,
            CompletedAt = DateTimeOffset.TryParse(root.TryGetProperty("completedAt", out var ca) ? ca.GetString() : null, out var c) ? c : DateTimeOffset.MinValue,
            Url = root.TryGetProperty("url", out var u) ? u.GetString() ?? "" : "",
            Method = root.TryGetProperty("method", out var m) ? m.GetString() ?? "" : "",
            Host = root.TryGetProperty("host", out var hst) ? hst.GetString() ?? "" : "",
            Path = root.TryGetProperty("path", out var pa) ? pa.GetString() ?? "" : "",
            Query = root.TryGetProperty("query", out var q) ? q.GetString() ?? "" : "",
            Scheme = root.TryGetProperty("scheme", out var sc) ? sc.GetString() ?? "" : "",
            MimeType = root.TryGetProperty("mimeType", out var mt) ? mt.GetString() ?? "" : "",
            ResourceType = root.TryGetProperty("resourceType", out var rt) ? rt.GetString() ?? "" : "",
            Initiator = root.TryGetProperty("initiator", out var ini) ? ini.GetString() : null,
            StatusCode = root.TryGetProperty("statusCode", out var stc) ? stc.GetInt32() : 0,
            StatusText = root.TryGetProperty("statusText", out var stx) ? stx.GetString() ?? "" : "",
            ReceivedContentLength = root.TryGetProperty("receivedContentLength", out var rcl) ? rcl.GetInt64() : 0,
            BodySize = root.TryGetProperty("bodySize", out var bs) ? bs.GetInt64() : 0,
            IsRequestComplete = root.TryGetProperty("isRequestComplete", out var irc) && irc.GetBoolean(),
            HasError = root.TryGetProperty("hasError", out var he) && he.GetBoolean(),
            IsRedirectHop = root.TryGetProperty("isRedirectHop", out var irh) && irh.GetBoolean(),
            RedirectHopIds = hopIds,
            Origin = root.TryGetProperty("origin", out var org) ? org.GetString() ?? "browser" : "browser",
            Session = root.TryGetProperty("session", out var ses) ? ses.GetString() ?? "" : "",
            RequestHeaders = nvc,
            ResponseHeaders = respH,
            RequestBody = reqBody,
            ResponseBody = respBody,
        };
    }

    public void Dispose() => Disable();
}
