# -*- coding: utf-8 -*-
"""应用文件系统采集路由（S5 拆分自 app.py）。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.collection import filesystem as m4
from secdroid.server.deps import _call

router = APIRouter()


@router.post("/fs/list_app_files", summary="枚举应用私有目录全量文件")
def list_app_files(body: dict[str, Any] = Body(default={})):
    """body: {package_name, subdir?, root?, serial?}"""
    return _call(m4.list_app_files, body)


@router.post("/fs/read_file", summary="读文件：文本返回内容，二进制返回落盘路径")
def read_file(body: dict[str, Any] = Body(default={})):
    """body: {file_path, root?, serial?}"""
    return _call(m4.read_file, body)


@router.post("/fs/dump_sqlite", summary="SQLite 结构化提取（表/列/行样本；run-as 兜底）")
def dump_sqlite(body: dict[str, Any] = Body(default={})):
    """body: {device_path, max_rows?, serial?}"""
    return _call(m4.dump_sqlite, body)
