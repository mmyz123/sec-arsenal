using System.Collections.Concurrent;
using System.Threading;
using SecBrowser.Core.Logging;

namespace SecBrowser.Core.Agent;

/// <summary>
/// 后台任务登记表。用于替换裸露的 <c>_ = Task.Run(...)</c>：
/// 任务被跟踪，进程退出前调用 <see cref="AwaitAllAsync"/> 最多等一段时间，
/// 避免日志/落盘/清理跑到一半被宿主杀掉。
/// 只用于"可以丢但最好不丢"的工作；关键路径仍然要 await。
/// </summary>
internal static class BackgroundWork
{
    private static readonly ConcurrentDictionary<long, Task> Pending = new();
    private static long _sequence;

    /// <summary>登记并启动一个后台任务，返回同一个 Task 便于调用方按需等待。</summary>
    internal static Task Run(string name, Func<Task> work)
    {
        ArgumentNullException.ThrowIfNull(work);

        long id = Interlocked.Increment(ref _sequence);
        var task = Task.Run(async () =>
        {
            try
            {
                await work().ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // 关闭流程取消属于正常终止。
            }
            catch (Exception ex)
            {
                LogService.Warn($"[bg] 后台任务 {name} 异常: {ex.Message}");
            }
            finally
            {
                Pending.TryRemove(id, out _);
            }
        });

        Pending[id] = task;
        return task;
    }

    /// <summary>当前仍在运行的后台任务数（测试与诊断用）。</summary>
    internal static int PendingCount => Pending.Count;

    /// <summary>
    /// 等待所有已登记任务完成，最多 <paramref name="timeout"/>。
    /// 超时后放弃剩余任务（进程即将退出，阻塞更久没有收益），返回是否全部完成。
    /// </summary>
    internal static async Task<bool> AwaitAllAsync(TimeSpan timeout)
    {
        Task[] snapshot = Pending.Values.ToArray();
        if (snapshot.Length == 0)
        {
            return true;
        }

        Task all = Task.WhenAll(snapshot);
        Task finished = await Task.WhenAny(all, Task.Delay(timeout)).ConfigureAwait(false);
        return ReferenceEquals(finished, all);
    }
}
