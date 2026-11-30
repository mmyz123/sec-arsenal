# -*- coding: utf-8 -*-
"""BoundedLogcatBuffer 单元测试（P1-2）

覆盖：保留上限 / 增量与全量游标等价 / 并发 append+snapshot 一致性 / clear 重置。
"""

import threading
import time

from secdroid.collection.logcat_buffer import BoundedLogcatBuffer


def test_retention_cap_equals_2x_max():
    # max_lines=3 -> 保留上限 6 行（等价旧 list 策略）。
    b = BoundedLogcatBuffer(3)
    for i in range(100):
        b.append_line(f"line-{i}")
    assert b.size == 6
    snap = b.snapshot()
    assert snap == [f"line-{i}" for i in range(94, 100)]
    # 全局基线推进：第 100 次 append 后，buffer[0] 是 line-94，即 start_index=94。
    assert b.start_index == 94


def test_incremental_vs_full_cursor_semantics():
    b = BoundedLogcatBuffer(50)
    for i in range(10):
        b.append_line(f"a{i}")
    # 全量：返回全部 10 行，游标推到末端。
    full = b.consume(incremental=False)
    assert full == [f"a{i}" for i in range(10)]
    # 之后无新行，增量应为空。
    assert b.consume(incremental=True) == []
    # 追加 5 行后再增量，只返回这 5 行。
    for i in range(10, 15):
        b.append_line(f"b{i}")
    inc = b.consume(incremental=True)
    assert inc == [f"b{i}" for i in range(10, 15)]
    # 再全量：返回全部 15 行。
    assert b.consume(incremental=False) == [f"a{i}" for i in range(10)] + \
        [f"b{i}" for i in range(10, 15)]


def test_clear_resets():
    b = BoundedLogcatBuffer(50)
    for i in range(20):
        b.append_line(f"x{i}")
    b.clear()
    assert b.size == 0
    assert b.start_index == 0
    assert b.consume(incremental=True) == []
    assert b.consume(incremental=False) == []


def test_concurrent_append_snapshot_consistency():
    b = BoundedLogcatBuffer(5000)
    n_threads = 8
    per = 5000

    def worker(tid):
        for i in range(per):
            b.append_line(f"t{tid}-{i}")

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(n_threads)]
    for t in threads:
        t.start()
    # 在写入进行中不断 snapshot，验证不会抛异常且元素均为合法字符串。
    seen = 0
    for _ in range(50):
        snap = b.snapshot()
        for s in snap:
            assert isinstance(s, str) and s
        seen = max(seen, len(snap))
        time.sleep(0.001)
    for t in threads:
        t.join()
    # cap = 2*max_lines = 10000；写入总量远超 cap，最终应被截断到 cap（验证无线性增长）。
    assert b.size == 10000
    assert seen <= 10000


def test_high_frequency_append_no_linear_growth_below_cap():
    # 远低于保留上限的高频写入：内存上界稳定（断言 size 不超 cap）。
    b = BoundedLogcatBuffer(100)
    for i in range(300):
        b.append_line(f"y{i}")
    assert b.size == 200  # 2*100
