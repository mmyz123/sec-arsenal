"""限速器与 WAF 封锁检测单元测试（合规红线模块，此前 0% 覆盖）

覆盖 AdaptiveRateLimiter / WafBlockDetector 的关键合规语义:
- 限速夹取（MIN/MAX）、WAF 退避（×0.5 触底）、冷却后恢复（×1.2 触顶）
- wait_if_needed 不持锁睡眠 + 睡眠上限 2.0s
- 封锁阈值触发、冷却期、过期自愈、reset
"""
from __future__ import annotations

import time

import pytest

from reconbot.core.constants import (
    DEFAULT_RATE,
    MAX_RATE,
    MIN_RATE,
    WAF_BLOCK_COOLDOWN,
    WAF_BLOCK_THRESHOLD_COUNT,
)
from reconbot.core.rate_limiter import AdaptiveRateLimiter, WafBlockDetector


class FakeClock:
    """可控时钟: time.time 返回受控值，time.sleep 只记录不真睡"""

    def __init__(self, start: float = 1000.0):
        self.t = start
        self.sleeps: list[float] = []

    def time(self) -> float:
        return self.t

    def advance(self, dt: float) -> None:
        self.t += dt

    def sleep(self, s: float) -> None:
        self.sleeps.append(s)


@pytest.fixture
def clock(monkeypatch):
    c = FakeClock()
    monkeypatch.setattr(time, "time", c.time)
    monkeypatch.setattr(time, "sleep", c.sleep)
    return c


# ---------- AdaptiveRateLimiter ----------

def test_initial_rate_default():
    lim = AdaptiveRateLimiter()
    assert lim.current_rate == DEFAULT_RATE
    assert lim.MAX_RATE == MAX_RATE


def test_set_rate_clamped_to_bounds():
    lim = AdaptiveRateLimiter()
    lim.set_rate(9999)
    assert lim.current_rate == MAX_RATE
    lim.set_rate(0)
    assert lim.current_rate == MIN_RATE


def test_initial_rate_argument_respected():
    lim = AdaptiveRateLimiter(initial_rate=25)
    assert lim.current_rate == 25


def test_wait_no_sleep_under_rate(clock):
    lim = AdaptiveRateLimiter()  # rate=10
    for _ in range(10):
        lim.wait_if_needed()
    assert clock.sleeps == []


def test_wait_sleeps_when_over_rate(clock):
    lim = AdaptiveRateLimiter()  # rate=10, 窗口内第 11 次触发限速
    for _ in range(11):
        lim.wait_if_needed()
    assert len(clock.sleeps) == 1
    assert clock.sleeps[0] == pytest.approx(0.1)  # (11-10)/10


def test_wait_sleep_capped_at_2s(clock):
    lim = AdaptiveRateLimiter(initial_rate=MIN_RATE)  # rate=2
    for _ in range(50):
        lim.wait_if_needed()
    assert clock.sleeps[-1] == pytest.approx(2.0)  # (50-2)/2=24 → 截到 2.0


def test_wait_window_prunes_old_entries(clock):
    """超过 1s 窗口的旧请求不应计入限速"""
    lim = AdaptiveRateLimiter()  # rate=10
    for _ in range(10):
        lim.wait_if_needed()
    clock.advance(1.5)  # 旧条目全部滑出窗口
    for _ in range(10):
        lim.wait_if_needed()
    assert clock.sleeps == []


def test_on_waf_detected_halves_rate():
    lim = AdaptiveRateLimiter()  # 10
    lim.on_waf_detected()
    assert lim.current_rate == 5.0
    lim.on_waf_detected()
    assert lim.current_rate == 2.5


def test_on_waf_detected_floors_at_min_rate():
    lim = AdaptiveRateLimiter(initial_rate=3)
    for _ in range(5):
        lim.on_waf_detected()
    assert lim.current_rate == MIN_RATE


def test_on_clear_requires_cooldown(clock):
    """冷却未到时 on_clear 不得恢复速率（防止退避被瞬间抵消）"""
    lim = AdaptiveRateLimiter()
    lim.on_waf_detected()  # 5.0, last_adjust=now
    clock.advance(WAF_BLOCK_COOLDOWN - 1)  # 差 1s 未到
    lim.on_clear()
    assert lim.current_rate == 5.0


def test_on_clear_recovers_after_cooldown(clock):
    lim = AdaptiveRateLimiter()
    lim.on_waf_detected()  # 5.0
    clock.advance(WAF_BLOCK_COOLDOWN + 1)
    lim.on_clear()
    assert lim.current_rate == pytest.approx(6.0)  # 5.0 × 1.2


def test_on_clear_caps_at_max_rate(clock):
    lim = AdaptiveRateLimiter(initial_rate=MAX_RATE)
    clock.advance(WAF_BLOCK_COOLDOWN + 1)
    lim.on_clear()
    assert lim.current_rate == MAX_RATE


# ---------- WafBlockDetector ----------

def test_block_below_threshold_not_blocked(clock):
    d = WafBlockDetector()
    for _ in range(WAF_BLOCK_THRESHOLD_COUNT - 1):
        d.record_block()
    assert d.is_blocked() is False


def test_block_threshold_triggers_cooldown(clock):
    d = WafBlockDetector()
    for _ in range(WAF_BLOCK_THRESHOLD_COUNT):
        d.record_block()
    assert d.is_blocked() is True


def test_block_expires_after_cooldown_and_self_heals(clock):
    d = WafBlockDetector()
    for _ in range(WAF_BLOCK_THRESHOLD_COUNT):
        d.record_block()
    assert d.is_blocked() is True
    clock.advance(WAF_BLOCK_COOLDOWN + 1)
    assert d.is_blocked() is False  # 过期自愈


def test_block_reset_clears_state(clock):
    d = WafBlockDetector()
    for _ in range(WAF_BLOCK_THRESHOLD_COUNT):
        d.record_block()
    assert d.is_blocked() is True
    d.reset()
    assert d.is_blocked() is False
    # reset 后计数清零: 再记 4 次也不应触发（需满 5）
    for _ in range(WAF_BLOCK_THRESHOLD_COUNT - 1):
        d.record_block()
    assert d.is_blocked() is False


# ---------- WafBlockDetector: 滑动窗口淘汰过期封锁记录 ----------

def test_record_block_evicts_expired_entries():
    """窗口外的旧封锁记录被淘汰，不长期累积"""
    import time

    from reconbot.core.rate_limiter import WafBlockDetector

    det = WafBlockDetector()
    # 预置一条远早于窗口的记录
    det._block_times.append(time.time() - (det._cooldown * 4))
    det.record_block()
    assert len(det._block_times) == 1
