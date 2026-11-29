using System.Collections.Concurrent;
using System.Text;

namespace SecBrowser.Core.Logging;

/// <summary>
/// 可注入日志汇聚点（§2.4/§2.6：静态 LogService 的状态全部下沉到本单例，
/// 静态门面仅做转发——既有调用点零改动，DI 消费方按 LogSink 注入）。
/// 行为与原静态实现逐条等价（O19 后台批写语义不变）。
/// </summary>
public sealed class LogSink
{
    private readonly object _gate = new();
    private readonly string _logDir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecBrowser", "logs");
    private StreamWriter? _writer;
    private DateTime _fileDate;

    // O19: 环形队列 + 单后台刷盘线程（与 BootLog.Step 同构；进程退出前 Drain）。
    private readonly ConcurrentQueue<LogEntry> _queue = new();
    private Thread? _flusher;
    private readonly ManualResetEventSlim _signal = new(false);

    public event Action<LogEntry>? EntryLogged;

    public void EnsureStarted()
    {
        EnsureFlusher();
    }

    public void Debug(string message) => Write(LogLevel.Debug, message);

    public void Info(string message) => Write(LogLevel.Info, message);

    public void Warn(string message) => Write(LogLevel.Warn, message);

    public void Error(string message, Exception? ex = null)
    {
        string text = ex == null ? message : $"{message}\n{ex}";
        Write(LogLevel.Error, text);
    }

    /// <summary>同步刷尽队列（关窗 / ProcessExit 调用，最多等 timeoutMs）。</summary>
    public void Drain(int timeoutMs = 2000)
    {
        try
        {
            long deadline = Environment.TickCount64 + timeoutMs;
            do
            {
                FlushOnce();
                if (_queue.IsEmpty)
                {
                    return;
                }

                // 同步轮询是有意的：Drain 只在关窗/ProcessExit 里调用，
                // 调用方已经是同步的，淡化成 await 会让退出路径更复杂。
                // 退出时有界轮询是合理的折中。
                Thread.Sleep(20);
            }
            while (Environment.TickCount64 < deadline);
        }
        catch
        {
            // ignore
        }
    }

    private void Write(LogLevel level, string message)
    {
        var entry = new LogEntry(DateTimeOffset.Now, level, message);
        // O19: 只入队 + 触发 flush 线程——业务线程不再持锁写盘（文件/队列异常一律静默降级，
        // 一次日志失败不得拖垮业务线程）。
        try
        {
            _queue.Enqueue(entry);
            EnsureFlusher();
            _signal.Set();
        }
        catch
        {
            // 入队失败静默降级，不抛出。
        }

        EntryLogged?.Invoke(entry);
    }

    private void EnsureFlusher()
    {
        if (_flusher != null)
        {
            return;
        }

        lock (_gate)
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
                        _signal.Wait(200);
                        _signal.Reset();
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
                Name = "LogServiceFlush",
            };
            _flusher.Start();
        }
    }

    private void OpenFile(DateTime date)
    {
        Directory.CreateDirectory(_logDir);
        string path = Path.Combine(_logDir, $"pentest-{date:yyyy-MM-dd}.log");
        // Share the file so a second (duplicate) instance can still append
        // instead of crashing with UnauthorizedAccessException on startup.
        var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
        // O19: 批写模式下不再需要逐条 AutoFlush，由 flush 线程按批显式 Flush。
        _writer = new StreamWriter(fs, Encoding.UTF8) { AutoFlush = false };
        _fileDate = date;
    }

    private void FlushOnce()
    {
        if (_queue.IsEmpty)
        {
            return;
        }

        var batch = new List<LogEntry>(64);
        while (batch.Count < 4096 && _queue.TryDequeue(out var entry))
        {
            batch.Add(entry);
        }

        if (batch.Count == 0)
        {
            return;
        }

        try
        {
            lock (_gate)
            {
                var sb = new StringBuilder(batch.Count * 96);
                for (int i = 0; i < batch.Count; i++)
                {
                    var entry = batch[i];
                    // 跨天翻文件在 flush 线程内处理（按条目日期判断，语义与旧同步路径一致）。
                    if (_writer == null || entry.Timestamp.Date != _fileDate)
                    {
                        if (sb.Length > 0)
                        {
                            _writer?.Write(sb.ToString());
                            _writer?.Flush();
                            sb.Clear();
                        }

                        _writer?.Dispose();
                        OpenFile(entry.Timestamp.Date);
                    }

                    sb.Append(entry.ToString()).Append('\n');
                }

                if (sb.Length > 0)
                {
                    _writer?.Write(sb.ToString());
                    _writer?.Flush();
                }
            }
        }
        catch
        {
            // 写入失败（权限/磁盘）时静默降级，不抛出（与旧行为一致）。
        }
    }
}