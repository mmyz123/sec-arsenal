"""
自适应速率限制器 + WAF 封锁检测
线程安全实现，支持动态调整请求速率
"""
from __future__ import annotations

import threading
import time
from collections import deque

from reconbot.core.constants import (
    DEFAULT_RATE,
    MAX_RATE,
    MIN_RATE,
    RATE_BACKOFF_FACTOR,
    RATE_RECOVERY_FACTOR,
    WAF_BLOCK_COOLDOWN,
    WAF_BLOCK_THRESHOLD_COUNT,
)


class AdaptiveRateLimiter:
    """自适应速率限制器，根据 WAF 响应动态调整请求频率"""

    def __init__(self, initial_rate: float | None = None):
        self._lock = threading.Lock()
        self._rate: float = float(initial_rate or DEFAULT_RATE)
        self._min_rate: float = float(MIN_RATE)
        self._max_rate: float = float(MAX_RATE)
        self._request_times: deque[float] = deque()
        self._last_adjust = time.time()

    @property
    def current_rate(self) -> float:
        with self._lock:
            return self._rate

    @property
    def MAX_RATE(self) -> float:
        return self._max_rate

    def set_rate(self, new_rate: float) -> None:
        with self._lock:
            self._rate = max(self._min_rate, min(self._max_rate, new_rate))

    def wait_if_needed(self) -> None:
        """如果请求过快则等待（不持锁睡眠）"""
        sleep_time: float = 0.0
        with self._lock:
            now = time.time()
            self._request_times.append(now)
            window = 1.0
            while self._request_times and self._request_times[0] < now - window:
                self._request_times.popleft()
            count_in_window = len(self._request_times)
            if count_in_window > self._rate and self._rate > 0:
                sleep_time = min((count_in_window - self._rate) / self._rate, 2.0)
        if sleep_time > 0:
            time.sleep(sleep_time)

    def on_waf_detected(self) -> None:
        """检测到 WAF 时降低速率"""
        with self._lock:
            self._rate = max(self._min_rate, self._rate * RATE_BACKOFF_FACTOR)
            self._last_adjust = time.time()

    def on_clear(self) -> None:
        """确认无 WAF 时逐步恢复速率"""
        with self._lock:
            if time.time() - self._last_adjust > WAF_BLOCK_COOLDOWN:
                self._rate = min(self._max_rate, self._rate * RATE_RECOVERY_FACTOR)
                self._last_adjust = time.time()


class WafBlockDetector:
    """WAF 封锁检测器，跟踪连续封锁事件"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._block_times: deque[float] = deque()
        self._threshold: int = WAF_BLOCK_THRESHOLD_COUNT
        self._cooldown: float = float(WAF_BLOCK_COOLDOWN)
        self._blocked: bool = False
        self._blocked_until: float = 0.0

    def record_block(self) -> None:
        """记录一次封锁事件"""
        with self._lock:
            now = time.time()
            self._block_times.append(now)
            window = self._cooldown * 2
            while self._block_times and self._block_times[0] < now - window:
                self._block_times.popleft()
            if len(self._block_times) >= self._threshold:
                self._blocked = True
                self._blocked_until = now + self._cooldown

    def is_blocked(self) -> bool:
        """当前是否处于封锁冷却期"""
        with self._lock:
            if self._blocked and time.time() < self._blocked_until:
                return True
            if self._blocked and time.time() >= self._blocked_until:
                self._blocked = False
                self._block_times.clear()
            return False

    def reset(self) -> None:
        """重置检测器"""
        with self._lock:
            self._block_times.clear()
            self._blocked = False
            self._blocked_until = 0
