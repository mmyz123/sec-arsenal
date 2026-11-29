# -*- coding: utf-8 -*-
"""冻结(PyInstaller)/源码 两种运行形态下的路径语义（P0-5 / S2）。
=============================================================

设计目标：回答两个问题，且只回答这两个问题——
  1. 代码/静态资源在哪（bundle_root，PyInstaller 下为 sys._MEIPASS）；
  2. 可写数据在哪（data_root，PyInstaller 下默认为 exe 同级 data/，A2_DATA_DIR 最高优先）。

规则（与 config.py 现有语义保持一致，S4 拆分后 config.paths 将委托到此）：
  - A2_DATA_DIR 环境变量：始终最高优先（开发/冻结一致）；
  - 冻结形态（getattr(sys, "frozen", False)）：bundle_root = sys._MEIPASS，
    data_root 默认 = <exe 目录>/data（exe 在 Program Files 等只读位置时，
    打包脚本应在构建期写入 A2_DATA_DIR 或由部署方指定）；
  - 源码形态：bundle_root = 向上寻找 pyproject.toml 标记的仓库根
    （兼容 S9 迁入 src/secdroid/ 后的布局），找不到则回退为本文件上两级。

本模块零第三方依赖、零 I/O（除惰性 mkdir），不得 import config（防循环）。
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

_MARKERS = ("pyproject.toml", "setup.py")


def is_frozen() -> bool:
    """是否运行在 PyInstaller（或同类）冻结形态。"""
    return bool(getattr(sys, "frozen", False))


def bundle_root() -> Path:
    """代码与只读资源的根目录（冻结形态 = sys._MEIPASS）。"""
    if is_frozen():
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    here = Path(__file__).resolve().parent
    for parent in here.parents:
        if any((parent / m).exists() for m in _MARKERS):
            return parent
    return here.parent  # 回退：core/ 的上一级


def data_root() -> Path:
    """可写数据根目录（A2_DATA_DIR 最高优先；冻结默认 exe 同级 data/）。"""
    env = os.environ.get("A2_DATA_DIR", "").strip()
    if env:
        return Path(env)
    if is_frozen():
        return Path(sys.executable).resolve().parent / "data"
    return bundle_root() / "data"


def resource_path(*parts: str) -> Path:
    """只读资源路径 = <bundle_root>/resources/<parts>（P0-6 起 masvs 控制目录等）。"""
    return bundle_root().joinpath("resources", *parts)


def ensure_data_dirs() -> None:
    """幂等创建与 config.ensure_dirs 相同的数据目录集合（仅建目录）。"""
    base = data_root()
    for d in (base, base / "screenshots", base / "binary_files",
              base / "traffic", base / "static", base / "logs"):
        try:
            d.mkdir(parents=True, exist_ok=True)
        except OSError:
            # 建目录失败不在此兜底（同 config.paths.ensure_dirs 的约定）：
            # 由调用方在真正写文件时拿到明确 error
            pass
