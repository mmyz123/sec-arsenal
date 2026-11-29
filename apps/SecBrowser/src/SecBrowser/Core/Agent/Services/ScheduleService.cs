using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace SecBrowser.Core.Agent;

/// <summary>
/// agent.schedule：延时/周期执行任意本机 RPC 方法。任务登记在 BackgroundWork，
/// 关闭窗口时会随其他后台任务一起被回收。
/// </summary>
internal sealed class ScheduleService
{
    private readonly AgentActions Owner;
    private readonly ConcurrentDictionary<long, ScheduledTask> _tasks = new();
    private long _nextId = 1;

    internal ScheduleService(AgentActions owner) => Owner = owner;

    private sealed class ScheduledTask
    {
        public long Id { get; init; }
        public string Name { get; init; } = "";
        public string Method { get; init; } = "";
        public int IntervalMs { get; init; }
        public string? Cron { get; init; }
        public DateTimeOffset CreatedAt { get; init; }
        public CancellationTokenSource Cts { get; init; } = new();
        public int Runs;
        public string? LastResult;
        public string? LastError;
        public bool Running;
    }

    public object Add(JsonNode? args)
    {
        var a = new RpcArgs(args);
        string method = a.RequireString("method");
        string name = a.Str("name") ?? method;
        int delayMs = a.Int("delayMs", 0);
        int intervalMs = a.Int("intervalMs", 0);
        string? cron = a.Str("cron");
        if (cron != null && !IsValidCron(cron))
        {
            throw RpcException.Invalid("cron 必须是 5 段（分 时 日 月 周），支持 *、数字、逗号与 */N", "cron");
        }

        if (cron != null)
        {
            intervalMs = 60000; // 每分钟检查一次 cron 是否命中
        }

        if (delayMs < 0 || delayMs > 86400000 || intervalMs < 0 || intervalMs > 86400000
            || (intervalMs > 0 && intervalMs < 1000))
        {
            throw RpcException.Invalid("delayMs 0..86400000; intervalMs=0 或 1000..86400000", "delayMs");
        }

        var invoke = Owner.RpcInvoke
            ?? throw RpcException.State("RPC 分发器尚未就绪", "AgentServer 构造后才可调度 RPC");

        var task = new ScheduledTask
        {
            Id = Interlocked.Increment(ref _nextId),
            Name = name,
            Method = method,
            IntervalMs = intervalMs,
            Cron = cron,
            CreatedAt = DateTimeOffset.Now,
        };
        var parameters = a.Raw("params")?.DeepClone() as JsonObject;
        _tasks[task.Id] = task;

        BackgroundWork.Run("schedule-" + task.Id, async () =>
        {
            try
            {
                await Task.Delay(delayMs, task.Cts.Token).ConfigureAwait(false);
                while (!task.Cts.IsCancellationRequested)
                {
                    if (task.Cron != null && !CronMatches(task.Cron, DateTime.Now))
                    {
                        await Task.Delay(1000, task.Cts.Token).ConfigureAwait(false);
                        continue;
                    }

                    task.Running = true;
                    try
                    {
                        object result = await invoke(method, parameters).ConfigureAwait(false);
                        task.LastResult = Truncate(result?.ToString() ?? "null");
                        task.LastError = null;
                    }
                    catch (Exception ex)
                    {
                        task.LastError = Truncate(ex.Message);
                    }
                    finally
                    {
                        task.Running = false;
                        Interlocked.Increment(ref task.Runs);
                    }

                    if (task.Cron == null && task.IntervalMs <= 0)
                    {
                        break;
                    }

                    await Task.Delay(task.IntervalMs, task.Cts.Token).ConfigureAwait(false);
                }
            }
            finally
            {
                task.Running = false;
            }
        });

        return new { ok = true, id = task.Id, name, method, delayMs, intervalMs, hint = intervalMs == 0 ? "一次性任务" : "周期任务，取消前持续运行" };
    }

    public object List(JsonNode? args)
    {
        var items = _tasks.Values.OrderBy(t => t.Id).Select(t => new
        {
            id = t.Id,
            name = t.Name,
            method = t.Method,
            intervalMs = t.IntervalMs,
            createdAt = t.CreatedAt,
            runs = t.Runs,
            running = t.Running,
            lastResult = t.LastResult,
            lastError = t.LastError,
        }).ToArray();
        return new { ok = true, count = items.Length, items };
    }

    public object Cancel(JsonNode? args)
    {
        long id = new RpcArgs(args).RequireLong("id");
        if (!_tasks.TryRemove(id, out var task))
        {
            throw RpcException.NotFound($"调度任务 {id} 不存在", "id");
        }

        task.Cts.Cancel();
        return new { ok = true, id, cancelled = true };
    }

    public object Clear(JsonNode? args)
    {
        var ids = _tasks.Keys.ToArray();
        foreach (long id in ids)
        {
            if (_tasks.TryRemove(id, out var task))
            {
                task.Cts.Cancel();
            }
        }

        return new { ok = true, cancelled = ids.Length };
    }

    internal static bool IsValidCron(string expr)
    {
        string[] fields = expr.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return fields.Length == 5 && fields.All(f => Regex.IsMatch(f, @"^(\*|\d+|\*/\d+)(,(\d+|\*/\d+))*$"));
    }

    internal static bool CronMatches(string expr, DateTime now)
    {
        string[] fields = expr.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length != 5)
        {
            return false;
        }

        int[] values = { now.Minute, now.Hour, now.Day, now.Month, (int)now.DayOfWeek };
        for (int i = 0; i < 5; i++)
        {
            if (!FieldMatches(fields[i], values[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static bool FieldMatches(string field, int value)
    {
        foreach (string part in field.Split(','))
        {
            if (part == "*")
            {
                return true;
            }

            if (part.StartsWith("*/", StringComparison.Ordinal)
                && int.TryParse(part[2..], out int step) && step > 0)
            {
                if (value % step == 0)
                {
                    return true;
                }

                continue;
            }

            if (int.TryParse(part, out int exact) && exact == value)
            {
                return true;
            }
        }

        return false;
    }

    private static string Truncate(string s) => s.Length <= 300 ? s : s[..300] + "…";
}
