// 占位：使 ReplayEngine.cs 中的 `using SecBrowser.Core.Logging;` 及 LogService 静态调用在 bench 工程中可解析。
// bench 不实际引用日志实现；该命名空间在真实工程中由日志模块提供。
namespace SecBrowser.Core.Logging
{
    internal static class LogService
    {
        public static void Warn(string message) { }
        public static void Info(string message) { }
        public static void Error(string message) { }
        public static void Debug(string message) { }
    }
}
