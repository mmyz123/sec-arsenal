# -*- coding: utf-8 -*-
"""扫描降级可观测化（P5）。

扫描器遍历反编译产物 / 源码树时，单个文件读失败是常见现象
（无权限、编码异常、IO 抖动）。跳过本身合理，但"无声跳过"会让扫描
覆盖度悄悄缩水：一个 APK 里一半文件读不出来，结果不会报警。

本模块提供统一的跳过计数器：
  - 逐次 skip() 累计并记录前几个示例；
  - 达到阈值时向 degraded 列表写入一条摘要（一次性，不刷屏）；
  - 始终写日志，便于事后定位是环境问题还是样本问题。

约定：degraded 条目是**契约字段**（见 core/result 的 ok() data 结构），
新增条目只影响可观测性，不改变 success / 原有 data 字段。
"""

import logging
import os

__all__ = ["ScanSkips", "DEFAULT_SKIP_THRESHOLD"]

# 跳过数达到该值才写入 degraded：低于此值视为正常噪声（个别生成文件不可读）
DEFAULT_SKIP_THRESHOLD = 20

_log = logging.getLogger("secdroid.scan")


class ScanSkips:
    """统计并上报扫描过程中的文件读取跳过。

    用法::

        skips = ScanSkips(degraded)
        try:
            text = read_text_limited(p, LIMIT)
        except OSError as e:
            skips.skip(p, e)
            continue
        ...
        skips.flush()   # 未达阈值也要收尾（防"只差一个就到阈值"永远不上报）

    degraded 可为 None：此时只计数 + 记日志，不产出 degraded 条目
    （给不需要 degraded 字段的纯函数用）。
    """

    def __init__(self, degraded=None, threshold=DEFAULT_SKIP_THRESHOLD, label=""):
        self.degraded = degraded
        self.threshold = max(1, int(threshold))
        self.label = label
        self.n = 0
        self.examples = []
        self._reported = False

    def skip(self, path, err=None):
        """记录一次跳过。永不抛错。"""
        self.n += 1
        if len(self.examples) < 3:
            name = os.path.basename(str(path))
            suffix = f"({type(err).__name__})" if err is not None else ""
            self.examples.append(name + suffix)
        _log.debug("扫描跳过不可读文件: %s err=%s", path, err)
        if self.n == self.threshold:
            self._emit()

    def _emit(self):
        if self._reported or self.degraded is None:
            return
        self._reported = True
        prefix = (self.label + ": ") if self.label else ""
        self.degraded.append(
            f"{prefix}file_read_skipped: 已跳过 {self.n} 个不可读文件"
            f"（示例 {', '.join(self.examples)}）；扫描覆盖度可能不完整"
        )
        _log.warning("扫描跳过 %d 个不可读文件（%s）", self.n, self.label or "未标注")

    def flush(self):
        """扫描收尾：达到阈值才写入 degraded；未达阈值视为正常噪声，只累计日志。

        阈值是"值得让人知道"的下限，不是硬性刷报点：少量不可读文件（个别
        生成文件、锁文件）在真实扫描里很常见，逐条写 degraded 会把有用信息淹掉。
        """
        if self.n >= self.threshold:
            self._emit()
        return self.n
