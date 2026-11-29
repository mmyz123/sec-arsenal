using System;
using System.IO;
using System.Text.Json;

namespace SecBrowser.Core.Packets;

/// <summary>
/// O2（2026-10-24）：跨进程单调的 reqId 发号器。
///
/// 问题（known-issues #55 根因）：<see cref="PacketStore"/> 的 <c>_nextId</c> 每个进程恒从 1 起，
/// 持久化默认关闭，即便开了也只在 restore 时按恢复到的包重算——于是重启后 <c>req#1</c>
/// 指向另一轮完全不同的请求。实战中已造成「A 目标的响应头被错记成 B 目标的」。
///
/// 修法：与包恢复**完全解耦**的独立计数器，只记「已签发过的最大号」。
/// <list type="bullet">
/// <item>文件：<c>%LocalAppData%\SecBrowser\issue-seq.json</c>，内容 <c>{"maxIssuedId": N}</c>。</item>
/// <item>内存里 <see cref="Interlocked"/> 自增；每 32 个号或每 2 秒批量 flush 一次（不每包写盘）。</item>
/// <item>启动即读到高水位；崩溃最多回退 32 个号（号只用于唯一性，可接受）。</item>
/// </list>
///
/// 不采用「req# 带实例纪元」（如 <c>E7-12</c>）：会破坏 <c>req#N</c> 形态，指纹规则与所有下游
/// 正则都要改；单调计数器零破坏。
/// </summary>
public sealed class IssueSequence
{
    /// <summary>每签发这么多个号强制落盘一次（崩溃最多回退这么多）。</summary>
    internal const int FlushEvery = 32;

    /// <summary>距离上次落盘超过这么久也强制落盘（低流量时让号段及时持久化）。</summary>
    internal static readonly TimeSpan FlushInterval = TimeSpan.FromSeconds(2);

    private readonly object _gate = new();
    private long _lastIssued;
    private long _persisted;
    private DateTime _lastFlushUtc = DateTime.MinValue;
    private bool _dirty;

    /// <summary>当前高水位（已签发的最大号）。</summary>
    public long LastIssued
    {
        get
        {
            lock (_gate)
            {
                return _lastIssued;
            }
        }
    }

    /// <summary>计数器文件默认位置。</summary>
    public static string DefaultPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SecBrowser",
        "issue-seq.json");

    /// <summary>本实例实际使用的计数器文件路径（测试可注入）。</summary>
    public string SequencePath { get; }

    /// <summary>计数器文件读取/写入失败次数（可见性：文件不可写时不静默）。</summary>
    public long IoFailures { get; private set; }

    public IssueSequence(string? path = null)
    {
        SequencePath = string.IsNullOrEmpty(path) ? DefaultPath : path!;
        _lastIssued = ReadPersistedMax();
        _persisted = _lastIssued;
        _lastFlushUtc = DateTime.UtcNow;
    }

    /// <summary>从文件恢复高水位；文件缺失/损坏一律回 0（等价于「本机从未发过号」）。</summary>
    private long ReadPersistedMax()
    {
        try
        {
            if (!File.Exists(SequencePath))
            {
                return 0;
            }

            string json = File.ReadAllText(SequencePath);
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("maxIssuedId", out var v) && v.TryGetInt64(out long max))
            {
                return max < 0 ? 0 : max;
            }
        }
        catch (IOException)
        {
            // 文件被另一个实例占住：退回 0 并靠 IoFailures 可见，不阻断启动。
            IoFailures++;
        }
        catch (JsonException)
        {
            IoFailures++;
        }
        catch (UnauthorizedAccessException)
        {
            IoFailures++;
        }

        return 0;
    }

    /// <summary>签发下一个号。达到批量阈值（32 个号 / 2 秒）时顺手落盘。</summary>
    public long Next()
    {
        bool flush;
        long value;
        lock (_gate)
        {
            _lastIssued++;
            value = _lastIssued;
            _dirty = true;

            // 两个落盘触发条件：
            //  ① 已签发号距上次落盘值满 FlushEvery 个 → 崩溃最多回退 FlushEvery 个号；
            //  ② 距上次落盘超过 FlushInterval 且有未落盘变更 → 低流量时号段也能及时持久化。
            // 注意用 (lastIssued - persisted) 而非「距上次整批」，否则首个号会因初始基准多写一次、
            // 后续批次整体错位一个号。
            flush = (_lastIssued - _persisted) >= FlushEvery
                || (DateTime.UtcNow - _lastFlushUtc) >= FlushInterval;
        }

        if (flush)
        {
            Flush();
        }

        return value;
    }

    /// <summary>抬高高水位下限（恢复/导入的老包 id 高于当前计数时用）。</summary>
    public void RaiseFloor(long floor)
    {
        lock (_gate)
        {
            if (floor <= _lastIssued)
            {
                return;
            }

            _lastIssued = floor;
            _dirty = true;
        }

        Flush();
    }

    /// <summary>把当前高水位写盘。幂等；并发调用只会多写一次相同值。</summary>
    public void Flush()
    {
        long target;
        lock (_gate)
        {
            if (!_dirty)
            {
                return;
            }

            target = _lastIssued;
        }

        try
        {
            string? dir = Path.GetDirectoryName(SequencePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            // 先写临时文件再替换：进程在两次操作之间被杀，旧值仍完整可读（不会出现半截 JSON）。
            // 用 File.Replace 而非 File.Move(overwrite)：后者在 Windows 上偶发「替换完成但读者仍看到旧内容」。
            // 目标文件不存在时（首次）Replace 会抛 FileNotFoundException，退回 Move。
            string tmp = SequencePath + ".tmp";
            File.WriteAllText(tmp, $"{{\"maxIssuedId\":{target}}}");
            if (File.Exists(SequencePath))
            {
                File.Replace(tmp, SequencePath, destinationBackupFileName: null!);
            }
            else
            {
                File.Move(tmp, SequencePath);
            }

            lock (_gate)
            {
                // 写盘期间可能又签发了新号——只有「写出去的正是最新值」才算已持久化；
                // 否则保持 _dirty，下一个号继续按阈值/时间落盘（否则会停在旧的 _persisted 上）。
                if (target >= _lastIssued)
                {
                    _persisted = target;
                    _dirty = false;
                }
                else if (target > _persisted)
                {
                    _persisted = target;
                }

                _lastFlushUtc = DateTime.UtcNow;
            }
        }
        catch (IOException)
        {
            IoFailures++;
        }
        catch (UnauthorizedAccessException)
        {
            IoFailures++;
        }
    }

    /// <summary>进程退出收口：把尚未落盘的号段写盘（由 PacketStore 挂到 ProcessExit）。</summary>
    public void FlushForExit() => Flush();
}
