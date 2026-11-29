using System;
using System.Collections.Concurrent;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace SecBrowser.Core.Logging;

/// <summary>
/// Structured boot/shutdown sequence log. Answers "why did the process die"
/// after the fact: every lifecycle transition (start → cef_init → rpc_bind →
/// ready → shutdown/exit) appends one timestamped line, failures include the
/// reason. A process that vanishes without its trailing shutdown/exit line was
/// killed hard (WER/LocalDumps covers that case). Never throws.
/// O10(2026-10-14): 写盘改为后台队列批量刷盘，启动线程不再同步 File IO。
/// </summary>
internal static class BootLog
{
    private static readonly object Gate = new();

    private static readonly string Dir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SecBrowser-Agent");

    public static string FilePath => Path.Combine(Dir, "boot.log");

    // O10: 环形缓冲队列 + 单后台刷盘线程（永不抛；进程退出前 Drain）。
    private static readonly ConcurrentQueue<string> Queue = new();
    private static Thread? _flusher;
    private static readonly ManualResetEventSlim Signal = new(false);

    public static void Step(string step, string? detail = null)
    {
        try
        {
            var sb = new StringBuilder(160);
            sb.Append(DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ"));
            sb.Append(" pid=").Append(Environment.ProcessId);
            sb.Append(" step=").Append(step);
            if (!string.IsNullOrEmpty(detail))
            {
                sb.Append(' ').Append(detail);
            }
            sb.Append(Environment.NewLine);
            Queue.Enqueue(sb.ToString());
            EnsureFlusher();
            Signal.Set();
        }
        catch
        {
            // Diagnostics must never take the app down.
        }
    }

    /// <summary>同步刷尽队列（shutdown 调用，最多等 2s）。</summary>
    public static void Drain(int timeoutMs = 2000)
    {
        try
        {
            Signal.Set();
            var t = _flusher;
            if (t != null && t.IsAlive)
            {
                t.Join(timeoutMs);
            }
            else
            {
                FlushOnce();
            }
        }
        catch
        {
            // ignore
        }
    }

    private static void EnsureFlusher()
    {
        if (_flusher != null)
        {
            return;
        }

        lock (Gate)
        {
            if (_flusher != null)
            {
                return;
            }

            _flusher = new Thread(() =>
            {
                for (int i = 0; i < int.MaxValue; i++)
                {
                    try
                    {
                        Signal.Wait(200);
                        Signal.Reset();
                        FlushOnce();
                    }
                    catch
                    {
                        // never die
                    }
                }

                try { FlushOnce(); } catch { /* flush is best-effort */ }
            })
            {
                IsBackground = true,
                Name = "BootLogFlush",
            };
            _flusher.Start();
        }
    }

    private static void FlushOnce()
    {
        if (Queue.IsEmpty)
        {
            return;
        }

        var lines = new StringBuilder();
        while (Queue.TryDequeue(out var line))
        {
            lines.Append(line);
        }

        if (lines.Length == 0)
        {
            return;
        }

        lock (Gate)
        {
            Directory.CreateDirectory(Dir);
            RotateIfNeeded();
            File.AppendAllText(FilePath, lines.ToString(), new UTF8Encoding(false));
        }
    }

    private static void RotateIfNeeded()
    {
        var fi = new FileInfo(FilePath);
        if (!fi.Exists || fi.Length <= 1_000_000)
        {
            return;
        }

        string prev = Path.Combine(Dir, "boot.prev.log");
        File.Copy(FilePath, prev, overwrite: true);
        File.Delete(FilePath);
    }
}