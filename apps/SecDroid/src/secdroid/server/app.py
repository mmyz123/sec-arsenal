# -*- coding: utf-8 -*-
"""
FastAPI 服务层（S5 重构后）：仅装配，不含路由实现
==================================================

原 963 行单文件 app.py 拆分为：
    server/deps.py            _call / _merge_options / _serial_to_device / 鉴权 / _module_ok
    server/jobs.py            JobRegistry 线程池 + 长任务白名单（惰性 import orch，修 A3）
    server/routers/*.py       全部路由（URL/参数/三字段返回 1:1 不变）

本文件只保留 FastAPI 实例、全局鉴权依赖与路由挂载。
启动方式（项目根目录下）：
    python start_server.py
或  uvicorn secdroid.server.app:app --host 127.0.0.1 --port 8765
"""

from fastapi import Depends, FastAPI

from secdroid.server.deps import require_auth
from secdroid.server.routers import (
    audit,
    collection,
    detect,
    explore,
    frida,
    fs,
    intelligence,
    ipc,
    lifecycle,
    logcat,
    manifest,
    static,
    system,
    targets,
    traffic,
    ui,
    verify,
)

app = FastAPI(
    title="A2 漏洞挖掘底层底座（纯执行+采集层）",
    description=(
        "本服务是纯粹的底层执行与数据采集底座：不含任何智能逻辑，不做漏洞分析、"
        "不生成测试思路、不判断漏洞、不决策、不探索、不生成报告。"
        "所有接口统一返回 {\"success\":bool, \"data\":any, \"error\":文本}，"
        "数据原始返回、不总结、不精简、不过滤。"
        "启用鉴权请设置环境变量 A2_API_TOKEN，调用方须带 Authorization: Bearer <token>。"
    ),
    version="1.0.0",
    dependencies=[Depends(require_auth)],
)

for _r in (
    lifecycle.router,
    ui.router,
    ipc.router,
    fs.router,
    frida.router,
    traffic.router,
    logcat.router,
    static.router,
    manifest.router,
    detect.router,
    intelligence.router,
    audit.router,
    targets.router,
    collection.router,
    explore.router,
    verify.router,
    system.router,
):
    app.include_router(_r)

# --- S5 兼容转发（过渡期） -----------------------------------------------
# 原单文件时代 tests/外部脚本直接引用 app.<路由函数> 与 app._call/_merge_options；
# 拆分后实现已移居 routers/* 与 deps，此处按名转发保持引用可用（仅新增名字，
# 不覆盖 FastAPI 实例已有属性）。后续测试迁移到直接 import 对应模块后可移除。
from secdroid.server.deps import _call, _merge_options, _serial_to_device  # noqa: E402,F401

for _mod in (
    lifecycle, ui, ipc, fs, frida, traffic, logcat, static, manifest,
    detect, intelligence, audit, targets, collection, explore, verify, system,
):
    for _name, _obj in vars(_mod).items():
        if _name.startswith("_") or not callable(_obj):
            continue
        globals().setdefault(_name, _obj)
