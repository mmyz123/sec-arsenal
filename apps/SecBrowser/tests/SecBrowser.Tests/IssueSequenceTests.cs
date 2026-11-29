using SecBrowser.Core.Packets;
using Xunit;

namespace SecBrowser.Tests;

/// <summary>
/// O2（2026-10-24）：reqId 跨实例单调（known-issues #55 根因）。
/// 旧实现下每个新进程的首个 reqId 恒为 1，req#N 跨轮指向完全不同的请求。
/// 这里用临时计数器文件模拟「重启」——同一份文件，两个 IssueSequence / 两个 PacketStore 实例。
/// </summary>
public class IssueSequenceTests
{
    private static string TempSeqPath() =>
        Path.Combine(Path.GetTempPath(), $"issue-seq-{Guid.NewGuid():N}.json");

    private static void Cleanup(string path)
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }

        if (File.Exists(path + ".tmp"))
        {
            File.Delete(path + ".tmp");
        }
    }

    [Fact]
    public void Fresh_path_starts_from_one()
    {
        string path = TempSeqPath();
        try
        {
            var seq = new IssueSequence(path);
            Assert.Equal(0, seq.LastIssued);
            Assert.Equal(1, seq.Next());
            Assert.Equal(2, seq.Next());
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void Second_process_first_id_is_strictly_greater_than_first_process_last_id()
    {
        string path = TempSeqPath();
        try
        {
            long firstLast;
            {
                var seq1 = new IssueSequence(path);
                seq1.Next();
                seq1.Next();
                firstLast = seq1.Next();
                seq1.Flush();
            }

            // 「重启」：新实例必须读到高水位，首号 > 上一进程末号。
            var seq2 = new IssueSequence(path);
            long firstOfSecond = seq2.Next();

            Assert.Equal(firstLast, seq2.LastIssued - 1);
            Assert.True(firstOfSecond > firstLast,
                $"第二个实例首号 {firstOfSecond} 应严格大于第一个实例末号 {firstLast}");
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void Batch_flush_persists_without_an_explicit_flush_call()
    {
        string path = TempSeqPath();
        try
        {
            var seq = new IssueSequence(path);
            for (int i = 0; i < IssueSequence.FlushEvery; i++)
            {
                seq.Next();
            }

            // 没调 Flush()，但批量阈值已到 → 文件应已存在且含高水位。
            Assert.True(File.Exists(path), "达到 32 个号应自动落盘");
            string content = File.ReadAllText(path);
            Assert.True(content.Contains($"\"maxIssuedId\":{IssueSequence.FlushEvery}"),
                $"批量落盘内容应含高水位 {IssueSequence.FlushEvery}，实际: {content} (in-memory LastIssued={seq.LastIssued})");
            var reloaded = new IssueSequence(path);
            Assert.Equal(IssueSequence.FlushEvery, reloaded.LastIssued);
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void Corrupt_counter_file_degrades_to_zero_and_is_reported()
    {
        string path = TempSeqPath();
        try
        {
            File.WriteAllText(path, "{not json");
            var seq = new IssueSequence(path);

            Assert.Equal(0, seq.LastIssued);
            Assert.True(seq.IoFailures > 0, "损坏文件不能静默吞掉，要有可读的失败计数");
            Assert.Equal(1, seq.Next());
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void PacketStore_keeps_issuing_above_the_previous_process()
    {
        string path = TempSeqPath();
        try
        {
            long last;
            {
                var store1 = new PacketStore(path);
                store1.ReserveId();
                last = store1.ReserveId();

                // 模拟进程正常退出：ProcessExit 会调 FlushForExit 把挂起号段落盘。
                store1.Issues.FlushForExit();
            }

            var store2 = new PacketStore(path);
            long firstOfSecond = store2.ReserveId();

            Assert.True(firstOfSecond > last,
                $"新 store 首号 {firstOfSecond} 应严格大于上一 store 末号 {last}");
            Assert.Equal(firstOfSecond, store2.MaxIssuedId);
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void Crash_without_flush_regresses_at_most_one_batch()
    {
        string path = TempSeqPath();
        try
        {
            // 硬退出：只签发不落盘（模拟崩溃），最多回退 FlushEvery 个号。
            var store1 = new PacketStore(path);
            for (int i = 0; i < 5; i++)
            {
                store1.ReserveId();
            }

            var store2 = new PacketStore(path);
            long first = store2.ReserveId();
            Assert.True(first >= 1);
            Assert.True(first <= 1 + IssueSequence.FlushEvery,
                $"崩溃后回退 {first - 1} 个号，超过一批 {IssueSequence.FlushEvery}");
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void Imported_packets_do_not_collide_with_later_issued_ids()
    {
        string path = TempSeqPath();
        try
        {
            var store = new PacketStore(path);
            store.Import(new[]
            {
                new PacketModel { Id = 500, Url = "https://example.test/a", Method = "GET" },
            });

            // 导入的老包 id=500 高于计数器 → 之后签发的号必须 > 500，不能撞车。
            long issued = store.ReserveId();
            Assert.True(issued > 500, $"导入 id=500 后签发 {issued}，会与已入册包撞号");
            Assert.Null(store.GetById(issued));
            Assert.NotNull(store.GetById(500));
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void MaxIssuedId_is_monotonic_across_reservations()
    {
        string path = TempSeqPath();
        try
        {
            var store = new PacketStore(path);
            long prev = store.MaxIssuedId;
            for (int i = 0; i < 10; i++)
            {
                store.ReserveId();
                Assert.True(store.MaxIssuedId >= prev);
                prev = store.MaxIssuedId;
            }

            Assert.Equal(10, prev);
        }
        finally
        {
            Cleanup(path);
        }
    }
}
