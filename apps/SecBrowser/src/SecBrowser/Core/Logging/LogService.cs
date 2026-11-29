namespace SecBrowser.Core.Logging;

public enum LogLevel
{
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
}

/// <summary>
/// 静态日志门面（§2.4/§2.6 增量改造）：全部状态与写盘逻辑已下沉到 <see cref="LogSink"/> 单例，
/// 本类仅做转发——两百+ 既有静态调用点零改动；需要注入的消费方直接依赖 LogSink。
/// O19 后台批写语义不变；EntryLogged 事件由 LogSink.Instance 持有（订阅者经门面 += 转发同一实例）。
/// </summary>
public static class LogService
{
    public static LogSink Instance { get; } = CreateInstance();

    private static LogSink CreateInstance()
    {
        var sink = new LogSink();
        try
        {
            // 进程正常退出时把队列排空再返回（硬杀场景由 boot.log 的缺失行判断，日志最多丢 200ms 窗口）。
            AppDomain.CurrentDomain.ProcessExit += (_, _) => sink.Drain(2000);
        }
        catch
        {
            // 诊断路径绝不冒泡
        }

        return sink;
    }

    public static event Action<LogEntry>? EntryLogged
    {
        add => Instance.EntryLogged += value;
        remove => Instance.EntryLogged -= value;
    }

    public static void EnsureStarted() => Instance.EnsureStarted();

    public static void Debug(string message) => Instance.Debug(message);

    public static void Info(string message) => Instance.Info(message);

    public static void Warn(string message) => Instance.Warn(message);

    public static void Error(string message, Exception? ex = null) => Instance.Error(message, ex);

    /// <summary>同步刷尽队列（关窗 / ProcessExit 调用，最多等 timeoutMs）。</summary>
    public static void Drain(int timeoutMs = 2000) => Instance.Drain(timeoutMs);
}

public sealed record LogEntry(DateTimeOffset Timestamp, LogLevel Level, string Message)
{
    public override string ToString() =>
        $"{Timestamp:yyyy-MM-dd HH:mm:ss.fff} [{Level}] {Message}";
}
