"""单实例锁 _acquire_lock 三态 + 跨平台 _pid_alive 单元测试"""
import logging
import os

from reconbot.cli import _acquire_lock, _pid_alive

logger = logging.getLogger("test")


def _lp(tmp_path):
    return tmp_path / ".reconbot.lock"


def test_acquire_no_lock(tmp_path):
    lp = _lp(tmp_path)
    r = _acquire_lock(lp, logger)
    assert r is True
    assert lp.read_text().strip() == str(os.getpid())


def test_acquire_locked_alive_pid(tmp_path):
    lp = _lp(tmp_path)
    lp.write_text(str(os.getpid()), encoding="utf-8")
    r = _acquire_lock(lp, logger)
    assert r is False
    assert lp.read_text().strip() == str(os.getpid())


def test_acquire_stale_pid_reclaim(tmp_path):
    lp = _lp(tmp_path)
    lp.write_text("999999", encoding="utf-8")
    r = _acquire_lock(lp, logger)
    assert r is True
    assert lp.read_text().strip() == str(os.getpid())


# ---------- _pid_alive ----------

def test_pid_alive_self():
    assert _pid_alive(os.getpid()) is True


def test_pid_alive_rejects_nonpositive():
    assert _pid_alive(0) is False
    assert _pid_alive(-1) is False


def test_pid_alive_reclaims_dead_pid():
    assert _pid_alive(999999) is False


def test_pid_alive_posix_paths(monkeypatch):
    """非 Windows 分支: ProcessLookupError / PermissionError / 其他 OSError"""
    monkeypatch.setattr(os, "name", "posix")

    def raise_lookup(pid, sig):
        raise ProcessLookupError

    monkeypatch.setattr(os, "kill", raise_lookup)
    assert _pid_alive(123) is False

    def raise_perm(pid, sig):
        raise PermissionError

    monkeypatch.setattr(os, "kill", raise_perm)
    assert _pid_alive(123) is True

    def raise_os(pid, sig):
        # 注意: OSError(errno.EPERM) 会被映射成 PermissionError 子类，
        # 这里用无 errno 的裸 OSError 才能命中通用分支
        raise OSError("boom")

    monkeypatch.setattr(os, "kill", raise_os)
    assert _pid_alive(123) is False

    monkeypatch.setattr(os, "kill", lambda pid, sig: None)
    assert _pid_alive(123) is True


def test_pid_alive_windows_paths(monkeypatch):
    """Windows 分支: 无 windll 或 OpenProcess 返回 0 时按进程不存在处理"""
    import ctypes

    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.delattr(ctypes, "windll", raising=False)
    assert _pid_alive(123) is False
