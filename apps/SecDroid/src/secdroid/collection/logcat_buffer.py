# -*- coding: utf-8 -*-
"""有界 logcat 行缓冲（P1-2）

把原先 logcat 采集里「无界 list + 超限 2 倍再 del 前半段」的实现，换成
线程安全的环形缓冲。核心诉求（方案 §3.3 / §7）：

- 高频 append（500k+ 行压测）下内存不随采集时长线性增长；
- 不用 list 左移（`del buf[:k]` 触发 O(n) memmove 抖动），append 恒为 O(1)；
- 增量/全量游标语义与原 list 实现**完全等价**（调用方无感）。

阈值语义说明（§7 已预警的 Python 特有坑）：
原实现是「缓冲超过 2*MAX 时才丢弃最旧的一半」，即缓冲里**始终保留最多 2*MAX 行**。
这里用 `deque(maxlen=2*MAX)`，满后再 append 即自动左弹一行——保留行数上界同样是 2*MAX，
但避免了「攒到 2 倍才一次性删一半」带来的瞬时抖动与内存尖峰，等价于原语义的平滑版。
"""

from __future__ import annotations

from collections import deque
from threading import RLock

__all__ = ["BoundedLogcatBuffer"]


class BoundedLogcatBuffer:
    """线程安全的 logcat 行环形缓冲。

    对外暴露 append_line / snapshot / clear / consume / size，封装了全局
    行号基线（start_index）与增量游标（consumed），使采集模块无需再维护
    散落在 dict 里的游标字段。
    """

    def __init__(self, max_lines: int | str | None = 50000) -> None:
        # 保留上限 = 2*MAX，与旧 list 策略（超限 2 倍再丢一半）等价。
        try:
            m = int(max_lines)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            m = 50000
        self._max = max(1, m) * 2
        self._buf: deque = deque(maxlen=self._max)
        self._start_index = 0   # buffer[0] 对应的全局行号
        self._consumed = 0      # 增量游标（下次 incremental 从此全局行号起）
        self._lock = RLock()

    # ------------------------------------------------------------------ 写
    def append_line(self, text: str) -> None:
        with self._lock:
            full = len(self._buf) == self._max
            self._buf.append(text)
            if full:
                # 满后再 append 会左弹一行，全局基线 +1（等价 del 前半段对 start_index 的推进）。
                self._start_index += 1

    # ------------------------------------------------------------------ 读
    def snapshot(self) -> list[str]:
        """返回当前缓冲的 list 快照（消费者迭代时不被并发修改）。"""
        with self._lock:
            return list(self._buf)

    def consume(self, incremental: bool) -> list[str]:
        """取走行并推进游标，语义与原 _get_logcat 内部逻辑一致。

        incremental=True  -> 仅返回上次 consume 之后新到的行；
        incremental=False -> 返回当前缓冲中的全部行。
        两者都会把 consumed 推到缓冲末端的全局行号。
        """
        with self._lock:
            if incremental:
                lo = max(0, self._consumed - self._start_index)
                lines = list(self._buf)[lo:]
            else:
                lines = list(self._buf)
            self._consumed = self._start_index + len(self._buf)
            return lines

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._buf)

    @property
    def start_index(self) -> int:
        with self._lock:
            return self._start_index

    # ------------------------------------------------------------------ 清
    def clear(self) -> None:
        with self._lock:
            self._buf.clear()
            self._start_index = 0
            self._consumed = 0
