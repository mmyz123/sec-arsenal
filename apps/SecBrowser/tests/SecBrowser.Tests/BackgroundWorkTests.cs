using SecBrowser.Core.Agent;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// BackgroundWork 护栏：登记的任务必须被跟踪、异常必须被吞掉（进日志）、
/// 关闭等待必须有界（不无限拖住退出）。
/// </summary>
public class BackgroundWorkTests
{
    [Fact]
    public async Task Run_tracks_task_until_it_completes()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int before = BackgroundWork.PendingCount;

        Task work = BackgroundWork.Run("test-gate", () => gate.Task);
        Assert.Equal(before + 1, BackgroundWork.PendingCount);

        gate.SetResult();
        await work;

        // 完成回调里做去登记，等一拍再断言。
        await Task.Delay(50);
        Assert.Equal(before, BackgroundWork.PendingCount);
    }

    [Fact]
    public async Task AwaitAllAsync_waits_for_registered_work()
    {
        int completed = 0;
        BackgroundWork.Run("test-await", async () =>
        {
            await Task.Delay(120);
            Interlocked.Increment(ref completed);
        });

        bool drained = await BackgroundWork.AwaitAllAsync(TimeSpan.FromSeconds(5));

        Assert.True(drained);
        Assert.Equal(1, Volatile.Read(ref completed));
    }

    [Fact]
    public async Task AwaitAllAsync_gives_up_when_work_outlives_the_timeout()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        BackgroundWork.Run("test-hang", () => gate.Task);

        bool drained = await BackgroundWork.AwaitAllAsync(TimeSpan.FromMilliseconds(100));
        gate.SetResult();

        Assert.False(drained);
    }

    [Fact]
    public async Task Faulted_work_does_not_throw_and_is_unregistered()
    {
        int before = BackgroundWork.PendingCount;

        Task work = BackgroundWork.Run("test-fault", () => throw new InvalidOperationException("boom"));
        await work; // 不抛：异常已进日志

        await Task.Delay(50);
        Assert.Equal(before, BackgroundWork.PendingCount);
    }

    [Fact]
    public async Task Canceled_work_is_treated_as_normal_shutdown()
    {
        int before = BackgroundWork.PendingCount;

        Task work = BackgroundWork.Run("test-cancel", () => throw new OperationCanceledException());
        await work;

        await Task.Delay(50);
        Assert.Equal(before, BackgroundWork.PendingCount);
    }

    [Fact]
    public async Task AwaitAllAsync_is_a_no_op_without_pending_work()
    {
        bool drained = await BackgroundWork.AwaitAllAsync(TimeSpan.FromSeconds(1));
        Assert.True(drained);
    }
}
