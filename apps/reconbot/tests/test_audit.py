"""audit 日志模块单测: 格式化辅助 / 编码分治 / 幂等守卫 / 文件日志（不触网）"""
from __future__ import annotations

import logging
import logging.handlers
import sys

import reconbot.core.audit as audit_mod


class _Stream:
    """可控 stdout: 记录 reconfigure 调用"""

    def __init__(self, tty: bool):
        self._tty = tty
        self.calls: list[dict] = []

    def isatty(self) -> bool:
        return self._tty

    def reconfigure(self, **kw):
        self.calls.append(kw)


# ---------- _configure_stdout_encoding ----------

def test_configure_encoding_tty_follows_codepage(monkeypatch):
    s = _Stream(tty=True)
    monkeypatch.setattr(sys, "stdout", s)
    audit_mod._configure_stdout_encoding()
    # TTY 只设 errors，不强制 encoding（避免 chcp 936 反向乱码）
    assert s.calls == [{"errors": "replace"}]


def test_configure_encoding_non_tty_forces_utf8(monkeypatch):
    s = _Stream(tty=False)
    monkeypatch.setattr(sys, "stdout", s)
    audit_mod._configure_stdout_encoding()
    assert s.calls == [{"encoding": "utf-8", "errors": "replace"}]


def test_configure_encoding_skips_when_no_reconfigure(monkeypatch):
    class _Bare:
        pass

    monkeypatch.setattr(sys, "stdout", _Bare())
    audit_mod._configure_stdout_encoding()  # 不应抛错


def test_configure_encoding_handles_isatty_error(monkeypatch):
    class _Raising:
        def isatty(self):
            raise OSError("no tty")

        def reconfigure(self, **kw):
            self.kw = kw

    r = _Raising()
    monkeypatch.setattr(sys, "stdout", r)
    audit_mod._configure_stdout_encoding()
    assert r.kw == {"encoding": "utf-8", "errors": "replace"}  # 异常按非 TTY 处理


# ---------- setup_logger 幂等 ----------

def test_setup_logger_idempotent_guard():
    lg = logging.getLogger("test_audit_idem")
    lg.handlers = [logging.NullHandler()]
    before = list(lg.handlers)
    out = audit_mod.setup_logger("test_audit_idem")
    assert out is lg
    assert out.handlers == before  # 未重复添加 handler


def test_setup_logger_adds_queue_handler():
    name = "test_audit_fresh"
    lg = logging.getLogger(name)
    lg.handlers = []
    try:
        out = audit_mod.setup_logger(name)
        assert out is lg
        assert any(isinstance(h, logging.handlers.QueueHandler) for h in out.handlers)
    finally:
        audit_mod._stop_listener()
        lg.handlers = []


def test_setup_logger_writes_file(tmp_path):
    name = "test_audit_file"
    lg = logging.getLogger(name)
    lg.handlers = []
    logfile = tmp_path / "run.log"
    try:
        out = audit_mod.setup_logger(name, log_file=str(logfile))
        out.info("文件日志测试")
        audit_mod._stop_listener()  # drain 队列
        content = logfile.read_text(encoding="utf-8")
        assert "文件日志测试" in content
    finally:
        audit_mod._stop_listener()
        lg.handlers = []


# ---------- 格式化辅助 ----------

def test_log_phase_without_detail(caplog):
    lg = logging.getLogger("test_audit_fmt")
    with caplog.at_level(logging.INFO, logger="test_audit_fmt"):
        audit_mod.log_phase(lg, 3, "WAF 检测")
    assert caplog.records[-1].message == "[Phase 3] WAF 检测"


def test_log_phase_with_detail(caplog):
    lg = logging.getLogger("test_audit_fmt")
    with caplog.at_level(logging.INFO, logger="test_audit_fmt"):
        audit_mod.log_phase(lg, 1, "子域名", "3 个源")
    assert " - 3 个源" in caplog.records[-1].message



