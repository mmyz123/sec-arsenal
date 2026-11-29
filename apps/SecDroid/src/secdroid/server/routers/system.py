# -*- coding: utf-8 -*-
"""系统路由：环境自检 + 异步任务（S5 拆分自 app.py）。"""
import shutil
import sys
from typing import Any

from fastapi import APIRouter, Body

from secdroid import config
from secdroid.core.result import fail, ok
from secdroid.server import jobs as _jobs
from secdroid.server.deps import _module_ok

router = APIRouter()


# ---------------------------------------------------------------------------
# 异步任务（长操作提交 -> job_id -> 轮询结果）
# ---------------------------------------------------------------------------
@router.post("/jobs/submit", summary="提交长任务（audit/batch/repack 白名单）返回 job_id")
def job_submit(body: dict[str, Any] = Body(default={})):
    """body: {task: "audit_apk_dynamic|auto_audit|batch_audit|repack_apk|plan_target", body: {...}}"""
    funcs = _jobs.get_job_funcs()
    task = str(body.get("task", ""))
    if task not in funcs:
        return fail("未知任务: {}（可用: {}）".format(task, ", ".join(sorted(funcs))))
    job_id = _jobs.registry.submit(task, funcs[task], **(body.get("body") or {}))
    return ok({"job_id": job_id, "task": task, "status": "running"})


@router.get("/jobs/{job_id}", summary="查询任务状态与结果")
def job_get(job_id: str):
    job = _jobs.registry.get(job_id)
    if not job:
        return fail(f"job 不存在: {job_id}")
    return ok(job)


@router.get("/jobs", summary="列出全部任务")
def job_list():
    return ok({"jobs": _jobs.registry.list()})


# ---------------------------------------------------------------------------
# 环境自检（机械化环境报告，供上层 Agent 判断环境是否就绪）
# ---------------------------------------------------------------------------
@router.post("/system/health", summary="环境自检：adb/jadx/frida/mitmproxy 可用性与数据目录")
def health(body: dict[str, Any] | None = Body(default=None)):
    info = {
        "adb_path": config.resolve_adb_path() or None,
        "adb_serial_config": config.ADB_SERIAL or None,
        "root_mode": config.ROOT_MODE,
        "jadx_path": config.resolve_jadx_path() or None,
        "fernflower_path": config.resolve_fernflower_path() or None,
        "dex2jar_path": config.resolve_dex2jar_path() or None,
        "mitmdump_found": bool(config.resolve_mitmdump_cmd()) and (
            shutil.which("mitmdump") is not None or _module_ok("mitmproxy")),
        "frida_importable": _module_ok("frida"),
        "fastapi_ok": True,
        "python": sys.version,
        "data_dir": str(config.DATA_DIR),
        "server": f"{config.SERVER_HOST}:{config.SERVER_PORT}",
    }
    return ok(info)
