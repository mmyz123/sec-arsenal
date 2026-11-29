"""Adaptive rate limiter + WAF block detector (shared).

Extracted from reconbot.core.rate_limiter. Defaults match reconbot.core.constants
but are supplied as constructor parameters so no domain module is imported.
"""
from __future__ import annotations

import threading
import time
from collections import deque

DEFAULT_RATE = 10
MAX_RATE = 50
MIN_RATE = 2
RATE_BACKOFF_FACTOR = 0.5
RATE_RECOVERY_FACTOR = 1.2
WAF_BLOCK_COOLDOWN = 30
WAF_BLOCK_THRESHOLD_COUNT = 5


class AdaptiveRateLimiter:
    """Thread-safe adaptive rate limiter that backs off on WAF responses."""

    def __init__(
        self,
        initial_rate: float | None = None,
        *,
        default_rate: float = DEFAULT_RATE,
        min_rate: float = MIN_RATE,
        max_rate: float = MAX_RATE,
        backoff_factor: float = RATE_BACKOFF_FACTOR,
        recovery_factor: float = RATE_RECOVERY_FACTOR,
        cooldown: float = WAF_BLOCK_COOLDOWN,
    ):
        self._lock = threading.Lock()
        self._rate: float = float(initial_rate or default_rate)
        self._min_rate: float = float(min_rate)
        self._max_rate: float = float(max_rate)
        self._backoff = float(backoff_factor)
        self._recovery = float(recovery_factor)
        self._cooldown = float(cooldown)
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
        """Sleep if requests are too fast (sleep happens outside the lock)."""
        sleep_time = 0.0
        with self._lock:
            now = time.time()
            self._request_times.append(now)
            window = 1.0
            while self._request_times and self._request_times[0] < now - window:
                self._request_times.popleft()
            count = len(self._request_times)
            if count > self._rate and self._rate > 0:
                sleep_time = min((count - self._rate) / self._rate, 2.0)
        if sleep_time > 0:
            time.sleep(sleep_time)

    def on_waf_detected(self) -> None:
        with self._lock:
            self._rate = max(self._min_rate, self._rate * self._backoff)
            self._last_adjust = time.time()

    def on_clear(self) -> None:
        with self._lock:
            if time.time() - self._last_adjust > self._cooldown:
                self._rate = min(self._max_rate, self._rate * self._recovery)
                self._last_adjust = time.time()


class WafBlockDetector:
    """Tracks consecutive WAF block events with a cooldown window."""

    def __init__(
        self,
        *,
        threshold: int = WAF_BLOCK_THRESHOLD_COUNT,
        cooldown: float = WAF_BLOCK_COOLDOWN,
    ) -> None:
        self._lock = threading.Lock()
        self._block_times: deque[float] = deque()
        self._threshold: int = threshold
        self._cooldown: float = float(cooldown)
        self._blocked: bool = False
        self._blocked_until: float = 0.0

    def record_block(self) -> None:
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
        with self._lock:
            if self._blocked and time.time() < self._blocked_until:
                return True
            if self._blocked and time.time() >= self._blocked_until:
                self._blocked = False
                self._block_times.clear()
            return False

    def reset(self) -> None:
        with self._lock:
            self._block_times.clear()
            self._blocked = False
            self._blocked_until = 0
