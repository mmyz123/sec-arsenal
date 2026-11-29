"""CIDR 展开与内网判定单测（纯函数，不触网）"""
from __future__ import annotations

import reconbot.modules.cidr as cidr_mod
from reconbot.modules.cidr import expand_cidr, is_private_ip


def test_expand_slash_30():
    assert expand_cidr("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]


def test_expand_slash_32_single_host():
    assert expand_cidr("10.0.0.1/32") == ["10.0.0.1"]


def test_expand_invalid_returns_empty():
    assert expand_cidr("not-a-cidr") == []


def test_expand_invalid_with_logger(caplog):
    import logging
    lg = logging.getLogger("test_cidr")
    assert expand_cidr("999.0.0.0/8", lg) == []
    assert any("无效 CIDR" in r.message for r in caplog.records)


def test_expand_truncates_over_max(monkeypatch):
    """超过 MAX_CIDR_HOSTS 时截断（把上限调小以便快速验证）"""
    monkeypatch.setattr(cidr_mod, "MAX_CIDR_HOSTS", 4)
    out = expand_cidr("192.168.1.0/29")  # 6 hosts
    assert len(out) == 4


def test_is_private_ip():
    assert is_private_ip("192.168.1.1") is True
    assert is_private_ip("10.1.2.3") is True
    assert is_private_ip("127.0.0.1") is True
    assert is_private_ip("8.8.8.8") is False
    assert is_private_ip("not-an-ip") is False


# ---------- 截断告警与展开提示 ----------

def test_expand_cidr_warns_and_truncates_when_over_limit(caplog):
    """超上限 → 惰性截断 + 告警（不物化整个网段）"""
    import logging

    import reconbot.modules.cidr as cidr_mod

    with caplog.at_level("WARNING", logger="test_cidr"):
        out = cidr_mod.expand_cidr(
            "10.0.0.0/8", logger=logging.getLogger("test_cidr")
        )
    assert len(out) == cidr_mod.MAX_CIDR_HOSTS
    assert any("超过上限" in r.message for r in caplog.records)


def test_expand_cidr_logs_expansion_when_above_warn_threshold(caplog):
    """介于告警阈值与上限之间 → info 提示展开规模"""
    import logging

    import reconbot.modules.cidr as cidr_mod

    with caplog.at_level("INFO", logger="test_cidr"):
        out = cidr_mod.expand_cidr(
            "10.0.0.0/17", logger=logging.getLogger("test_cidr")
        )
    # /17: 32768 个地址，去掉网络/广播地址后 32766 个主机
    assert len(out) == 32766
    assert any("展开 32768 个主机" in r.message for r in caplog.records)
