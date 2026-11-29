# -*- coding: utf-8 -*-
"""异步任务注册表（P0-3 / R1）：独立线程池 + ADB 并发信号量 + 容量/TTL 回收。
=============================================================

对照原 server/app.py 的实现：
  - 原：每个 submit 起一个裸 daemon 线程（无上限）+ 手写 _JOBS 字典清理；
  - 现：固定规模 ThreadPoolExecutor（config.JOB_POOL_SIZE）+ 带上限与 TTL 的
    JobRegistry，任务执行统一经过 ADB_SLOTS 信号量（config.MAX_ADB_CONCURRENCY），
    防止长任务把 adb server 打爆。

对外契约不变：submit 返回 job_id（立即），get/list 返回任务字典副本。
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from secdroid import config
from secdroid.core.logger import get_logger

_log = get_logger("jobs")

# adb 重任务并发闸门（所有白名单长任务都是 adb 密集型）
ADB_SLOTS = threading.Semaphore(config.MAX_ADB_CONCURRENCY)


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


class JobRegistry:
    """线程池任务注册表：有界并发 + 容量上限 + 完成后 TTL 保留。"""

    def __init__(self, max_workers: int = 4, max_jobs: int = 200,
                 retain: int = 100, ttl_seconds: int = 86400):
        self._pool = ThreadPoolExecutor(max_workers=max_workers,
                                        thread_name_prefix="secdroid-job")
        self._jobs: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._max_jobs, self._retain, self._ttl = max_jobs, retain, ttl_seconds

    def submit(self, task: str, fn: Callable[..., Any], **kwargs: Any) -> str:
        """提交任务：立即返回 job_id；执行在池内完成并写入 result/error。"""
        job_id = uuid.uuid4().hex[:12]
        with self._lock:
            self._gc_locked()
            self._jobs[job_id] = {"task": task, "status": "running",
                                  "submitted": _now(), "result": None, "error": ""}
        _log.info("job 提交 id=%s task=%s", job_id, task)
        self._pool.submit(self._run, job_id, task, fn, kwargs)
        return job_id

    def _run(self, job_id: str, task: str, fn: Callable[..., Any], kwargs: dict) -> None:
        t0 = time.perf_counter()
        try:
            with ADB_SLOTS:
                result = fn(**kwargs)
            with self._lock:
                self._jobs[job_id]["result"] = result
                self._jobs[job_id]["status"] = "done"
            _log.info("job 完成 id=%s task=%s %.0fms", job_id, task,
                      (time.perf_counter() - t0) * 1000)
        except Exception as e:
            with self._lock:
                self._jobs[job_id]["error"] = f"{type(e).__name__}: {e}"
                self._jobs[job_id]["status"] = "error"
            _log.warning("job 失败 id=%s task=%s %s: %s", job_id, task, type(e).__name__, e)

    def get(self, job_id: str) -> dict | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return dict(job) if job is not None else None

    def list(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {k: {"task": v["task"], "status": v["status"]}
                    for k, v in self._jobs.items()}

    def _gc_locked(self) -> None:
        """容量超限时保留最新 retain 条；清理超过 TTL 的已完成任务。"""
        now = time.time()
        for k in [k for k, v in self._jobs.items()
                  if v.get("status") != "running" and now - _parse_ts(v.get("submitted")) > self._ttl]:
            self._jobs.pop(k, None)
        if len(self._jobs) >= self._max_jobs:
            for k in list(self._jobs)[: len(self._jobs) - self._retain]:
                if self._jobs.get(k, {}).get("status") == "running":
                    continue
                self._jobs.pop(k, None)


def _parse_ts(ts: str | None) -> float:
    try:
        return time.mktime(time.strptime(ts or "", "%Y-%m-%d %H:%M:%S"))
    except ValueError:
        return 0.0


registry = JobRegistry(max_workers=config.JOB_POOL_SIZE)

_FUNCS_CACHE: dict | None = None


def get_job_funcs() -> dict:
    """长任务白名单（惰性工厂，S5/A3 修复）：首次调用时才 import orchestrator，
    消除原 app.py「先引用后导入」的顺序脆弱性。"""
    global _FUNCS_CACHE
    if _FUNCS_CACHE is None:
        from secdroid import orchestration as orch
        from secdroid.collection import repack as m_repack

        from .deps import _merge_options, _serial_to_device

        _FUNCS_CACHE = {
            "audit_apk_dynamic": lambda **kw: orch.audit_apk_dynamic(**_merge_options(kw)),
            "auto_audit": lambda **kw: orch.auto_audit(**_serial_to_device(kw)),
            "batch_audit": lambda **kw: orch.batch_audit(**_merge_options(kw)),
            "repack_apk": lambda **kw: m_repack.repack_apk(**kw),
            "plan_target": lambda **kw: orch.plan_target(**kw),
        }
    return _FUNCS_CACHE
