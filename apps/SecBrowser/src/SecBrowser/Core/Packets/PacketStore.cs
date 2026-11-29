using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Text.RegularExpressions;

namespace SecBrowser.Core.Packets;

/// <summary>
/// Thread-safe in-memory store of captured packets. Publishes notifications so
/// the packet panel, source viewer and Agent server can react.
/// </summary>
public sealed class PacketStore
{
    private readonly object _gate = new();
    private readonly List<PacketModel> _packets = new();
    private readonly Dictionary<long, PacketModel> _byId = new();

    // O2(2026-10-24)：reqId 发号与包恢复解耦——独立的跨进程单调计数器（见 IssueSequence）。
    // 原 _nextId 每进程从 1 起，重启后 req#N 指向另一轮完全不同的请求（known-issues #55）。
    private readonly IssueSequence _seq;
    private long _nextId;

    public PacketStore()
        : this(null)
    {
    }

    /// <param name="issueSequencePath">计数器文件路径；null=默认 %LocalAppData%\SecBrowser\issue-seq.json（测试可注入临时路径）。</param>
    public PacketStore(string? issueSequencePath)
    {
        _seq = new IssueSequence(issueSequencePath);
        _nextId = _seq.LastIssued + 1;
        HookSequenceExitOnce();
    }

    private static bool _seqExitHooked;
    private static volatile IssueSequence? _activeSeq;

    private void HookSequenceExitOnce()
    {
        _activeSeq = _seq;
        if (_seqExitHooked)
        {
            return;
        }

        _seqExitHooked = true;
        AppDomain.CurrentDomain.ProcessExit += (_, _) => _activeSeq?.FlushForExit();
    }

    /// <summary>O2：本 store 的 reqId 发号器（只读用途：高水位、IO 失败计数）。</summary>
    public IssueSequence Issues => _seq;

    // O51(2026-10-16): tabId(≠0)→当前包数 计数器——原每 Add 在 _gate 下线性扫描 _packets 统计
    // （O(n)，淘汰时再扫=O(n²) 持锁），高并发抓包拖慢 CEF 回调线程。计数与列表仅在 _gate 内变更，
    // 全部变更点（Add/evict/Import/Restore/Clear）同步维护，与 _packets 始终一致。
    private readonly Dictionary<int, int> _tabCounts = new();

    /// <summary>P2-d 会话作用域：当前会话名。Add() 时给未显式指定 Session 的包打戳（空=不打）。</summary>
    private volatile string _currentSession = "";
    public string CurrentSession
    {
        get => _currentSession;
        set => _currentSession = value ?? "";
    }

    /// <summary>P0-1（2026-10-14）：JSONL 持久化。默认 null=关闭（零开销）。</summary>
    private PacketStorePersistence? _persistence;
    public PacketStorePersistence? Persistence => _persistence;

    /// <summary>Keep memory bounded: drop oldest packets beyond this count.</summary>
    private const int MaxPackets = 1500;

    /// <summary>O4(2026-10-14): per-tab 环形上限；0=禁用(仅全局 MaxPackets)。多标签长会话防单标签挤占。</summary>
    public static int PerTabMaxPackets;

    public event Action<PacketModel>? PacketAdded;

    public IReadOnlyList<PacketModel> Snapshot()
    {
        lock (_gate)
        {
            return _packets.ToArray();
        }
    }

    public IReadOnlyList<PacketModel> Snapshot(string? filter, int limit = int.MaxValue)
    {
        return Snapshot(filter, limit, out _, out _);
    }

    /// <summary>
    /// P1：filter 按正则解释（方案 A）——`|` 交替、IgnoreCase 与旧单关键词行为一致；
    /// 非法正则（如未闭合 `[`）自动回退字面子串匹配，并回 filterMode/hint，绝不静默空结果。
    /// </summary>
    public IReadOnlyList<PacketModel> Snapshot(string? filter, int limit, out string filterMode, out string? filterHint)
    {
        return SnapshotCore(long.MinValue, filter, limit, out filterMode, out filterHint);
    }

    /// <summary>O48(2026-10-16): 只物化 id &gt; afterIdExclusive 的增量包——navigateAndCapture
    /// 免全量 ToArray（最多 1500）再二次 Where。filter 语义与 Snapshot 相同（谓词可交换，等价）。</summary>
    public IReadOnlyList<PacketModel> SnapshotNewerThan(long afterIdExclusive, string? filter, int limit = int.MaxValue)
    {
        return SnapshotNewerThan(afterIdExclusive, filter, limit, out _, out _);
    }

    public IReadOnlyList<PacketModel> SnapshotNewerThan(long afterIdExclusive, string? filter, int limit, out string filterMode, out string? filterHint)
    {
        return SnapshotCore(afterIdExclusive, filter, limit, out filterMode, out filterHint);
    }

    private IReadOnlyList<PacketModel> SnapshotCore(long afterIdExclusive, string? filter, int limit, out string filterMode, out string? filterHint)
    {
        lock (_gate)
        {
            IEnumerable<PacketModel> q = _packets;
            if (afterIdExclusive != long.MinValue)
            {
                q = q.Where(p => p.Id > afterIdExclusive);
            }

            filterMode = "regex";
            filterHint = null;
            if (!string.IsNullOrWhiteSpace(filter))
            {
                var f = filter.Trim();
                var rx = CompileFilter(f, out bool valid);
                if (valid && rx != null)
                {
                    filterMode = "regex";
                    q = q.Where(p => MatchesRegex(p, rx));
                }
                else
                {
                    filterMode = "literal";
                    filterHint = "filter 含正则元字符或不是合法正则，已按字面子串匹配（| .* [ 等按原样比较），勿按交替/通配理解";
                    q = q.Where(p => MatchesLiteral(p, f));
                }
            }

            return q.TakeLast(limit).ToArray();
        }
    }

    /// <summary>P1：把 filter 编译成正则；非法正则 valid=false 返回 null（调用方回退字面匹配）。</summary>
    public static Regex? CompileFilter(string filter, out bool valid)
    {
        try
        {
            var rx = RegexCache.Get(filter, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                TimeSpan.FromMilliseconds(150));
            valid = true;
            return rx;
        }
        catch (ArgumentException)
        {
            valid = false;
            return null;
        }
        catch (RegexMatchTimeoutException)
        {
            valid = false;
            return null;
        }
    }

    public static bool MatchesRegex(PacketModel p, Regex rx)
    {
        try
        {
            return rx.IsMatch(p.Url) || rx.IsMatch(p.Host) || rx.IsMatch(p.Method)
                || rx.IsMatch(p.StatusCode.ToString()) || rx.IsMatch(p.Origin);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    public static bool SafeRegexMatch(Regex rx, string value)
    {
        try
        {
            return rx.IsMatch(value);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static bool MatchesLiteral(PacketModel p, string f) =>
        p.Url.Contains(f, StringComparison.OrdinalIgnoreCase) ||
        p.Host.Contains(f, StringComparison.OrdinalIgnoreCase) ||
        p.Method.Equals(f, StringComparison.OrdinalIgnoreCase) ||
        p.Origin.Contains(f, StringComparison.OrdinalIgnoreCase) ||
        (p.StatusCode.ToString() == f);

    public PacketModel? GetById(long id)
    {
        lock (_gate)
        {
            return _byId.TryGetValue(id, out var p) ? p : null;
        }
    }

    public void Add(PacketModel packet)
    {
        // P2-d：入册时打会话戳（未显式指定且当前会话非空时）。
        if (string.IsNullOrEmpty(packet.Session))
        {
            packet.Session = _currentSession;
        }

        lock (_gate)
        {
            _packets.Add(packet);
            _byId[packet.Id] = packet;
            if (packet.TabId != 0)
            {
                _tabCounts.TryGetValue(packet.TabId, out int tc);
                _tabCounts[packet.TabId] = tc + 1;
            }

            // O4+O51: per-tab 环形——同 TabId 超限时先踢该标签最旧（不影响其他标签）；
            // 计数查 O(1) 字典（原每 Add 线性扫全表），仅淘汰时才扫列表找最旧。
            if (PerTabMaxPackets > 0 && packet.TabId != 0 &&
                _tabCounts.TryGetValue(packet.TabId, out int count) && count > PerTabMaxPackets)
            {
                int toRemove = count - PerTabMaxPackets;
                for (int i = 0; i < _packets.Count && toRemove > 0; )
                {
                    if (_packets[i].TabId == packet.TabId)
                    {
                        _byId.Remove(_packets[i].Id);
                        DecTabCountLocked(_packets[i].TabId);
                        _packets.RemoveAt(i);
                        toRemove--;
                    }
                    else
                    {
                        i++;
                    }
                }
            }

            // Drop oldest to keep memory bounded on long/heavy browsing sessions.
            EnforceLimitsLocked();
        }

        // P0-1：持久化 append（锁外调用，避免 IO 持锁；Append 内部有独立锁，失败不打断入册）。
        _persistence?.Append(packet);

        PacketAdded?.Invoke(packet);
    }

    /// <summary>P0-1：启用/切换持久化。redact 为 PII 打码委托（与 RedactPii 同口径，可 null）。</summary>
    public void EnablePersistence(string path, bool bodyHashOnly, Func<string, string>? redact)
    {
        if (_persistence == null)
        {
            _persistence = new PacketStorePersistence();
        }

        _persistence.Enable(path, bodyHashOnly, redact);
    }

    public void DisablePersistence()
    {
        _persistence?.Disable();
    }

    /// <summary>P0-1：从 JSONL 恢复包进 store。返回恢复条数；调用方须在 agent.status / setStorePersistence 回显 restored:true。</summary>
    public int RestoreFromPersistence()
    {
        if (_persistence == null || !_persistence.Enabled)
        {
            return 0;
        }

        var restored = _persistence.Restore(_persistence.LastRestoredId);
        if (restored.Count == 0)
        {
            LastRestoreTruncated = false;
            return 0;
        }

        lock (_gate)
        {
            foreach (var p in restored)
            {
                if (!_byId.ContainsKey(p.Id))
                {
                    _packets.Add(p);
                    _byId[p.Id] = p;
                    if (p.TabId != 0)
                    {
                        _tabCounts.TryGetValue(p.TabId, out int tc);
                        _tabCounts[p.TabId] = tc + 1;
                    }
                }

                if (p.Id >= _nextId)
                {
                    _nextId = p.Id + 1;
                }
            }

            // O65: 恢复同样受 1500 环形约束（只保留最近的包）
            LastRestoreTruncated = restored.Count > MaxPackets;
            EnforceLimitsLocked();
            SyncIssuedFloorLocked();
        }

        return restored.Count;
    }

    /// <summary>O2: 须在 _gate 内——恢复/导入的老包 id 若高于当前高水位，抬高发号器下限，
    /// 保证之后 ReserveId() 不会签出与已入册包相同的号。</summary>
    private void SyncIssuedFloorLocked()
    {
        _seq.RaiseFloor(_nextId - 1);
    }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _packets.Count;
            }
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _packets.Clear();
            _byId.Clear();
            _tabCounts.Clear();
        }
    }

    /// <summary>O65: 须在 _gate 内调用——全局环形上限淘汰（与 Add 原逻辑逐字等价）。
    /// Import/Restore 等绕过 Add 的入口必须复用，否则一次 10 万条 HAR 导入就能让 store 无界增长。</summary>
    private void EnforceLimitsLocked()
    {
        if (_packets.Count <= MaxPackets)
        {
            return;
        }

        int remove = _packets.Count - MaxPackets;
        var evicted = _packets.GetRange(0, remove);
        _packets.RemoveRange(0, remove);
        foreach (var e in evicted)
        {
            _byId.Remove(e.Id);
            DecTabCountLocked(e.TabId);
        }
    }

    /// <summary>O51: 须在 _gate 内调用——tab 计数递减（TabId=0 不计数）。</summary>
    private void DecTabCountLocked(int tabId)
    {
        if (tabId == 0)
        {
            return;
        }

        if (_tabCounts.TryGetValue(tabId, out int c) && --c > 0)
        {
            _tabCounts[tabId] = c;
        }
        else
        {
            _tabCounts.Remove(tabId);
        }
    }

    public long ReserveId()
    {
        // O2：号由独立持久计数器签发（跨进程单调）；_nextId 只用于「恢复/导入的包不撞已发号」。
        long id = _seq.Next();
        lock (_gate)
        {
            if (id >= _nextId)
            {
                _nextId = id + 1;
            }
        }

        return id;
    }

    /// <summary>S5 evidenceCount：已签发的最大 reqId（单调递增，含已被窗口淘汰的包）。</summary>
    public long MaxIssuedId => _seq.LastIssued;

    /// <summary>O65: 导入包并收敛到环形上限。返回实际入册条数，truncated=true 表示有包被上限淘汰。</summary>
    public int Import(IEnumerable<PacketModel> packets)
    {
        int added = 0;
        lock (_gate)
        {
            foreach (var p in packets)
            {
                if (_byId.ContainsKey(p.Id))
                {
                    continue;
                }

                _packets.Add(p);
                _byId[p.Id] = p;
                added++;
                if (p.TabId != 0)
                {
                    _tabCounts.TryGetValue(p.TabId, out int tc);
                    _tabCounts[p.TabId] = tc + 1;
                }

                if (p.Id >= _nextId)
                {
                    _nextId = p.Id + 1;
                }
            }

            LastImportTruncated = _packets.Count > MaxPackets || added > MaxPackets;
            EnforceLimitsLocked();
            SyncIssuedFloorLocked();
        }

        return added;
    }

    /// <summary>O65: 最近一次 Import 是否因上限丢弃了包（供 RPC 回显 truncated）。</summary>
    public bool LastImportTruncated { get; private set; }

    /// <summary>O65: 最近一次 Restore 是否因上限丢弃了包。</summary>
    public bool LastRestoreTruncated { get; private set; }

    public void ExportHar(string filePath)
    {
        var packets = Snapshot();
        // O26: 流式直写文件，避免整段 HAR 大字符串分配（内容与旧 ToHar 逐字节一致）。
        using var fs = new FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.Read);
        HarConverter.WriteHar(fs, packets);
    }

    public int ImportHar(string filePath)
    {
        string json = System.IO.File.ReadAllText(filePath);
        return ImportHarText(json);
    }

    public int ImportHarText(string json)
    {
        var packets = HarConverter.FromHar(json, ReserveId());
        Import(packets);
        return packets.Count;
    }
}