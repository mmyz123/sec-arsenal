# -*- coding: utf-8 -*-
"""路径与数据目录（S4 拆分自 config.py §0）。

项目根目录 / data 及其子目录 / ensure_dirs / file_hashes / cleanup_data。
A2_DATA_DIR 环境变量最高优先（与 core.runtime.data_root 语义一致）。
"""
import hashlib
import os
import time
from pathlib import Path

__all__ = [
    "BINARY_DUMP_DIR",
    "DATA_DIR",
    "LOG_DIR",
    "PROJECT_ROOT",
    "SCREENSHOT_DIR",
    "STATIC_DIR",
    "TRAFFIC_DIR",
    "cleanup_data",
    "ensure_dirs",
    "file_hashes",
]

# 项目根目录 = 本包所在目录的上一级（SecDroid/）
PROJECT_ROOT: Path = Path(__file__).resolve().parents[3]  # src/secdroid/config/ -> 仓库根

# 所有运行期产物统一落在 <项目根>/data/ 下，互不干扰
DATA_DIR = Path(os.environ.get("A2_DATA_DIR", str(PROJECT_ROOT / "data")))
SCREENSHOT_DIR = DATA_DIR / "screenshots"    # 截图保存目录
BINARY_DUMP_DIR = DATA_DIR / "binary_files"  # 二进制文件落地目录
TRAFFIC_DIR = DATA_DIR / "traffic"           # mitmproxy 流量 JSONL
STATIC_DIR = DATA_DIR / "static"             # 反编译输出根目录
LOG_DIR = DATA_DIR / "logs"                  # 内部进程日志（mitmdump / logcat 流）


def ensure_dirs() -> None:
    """机械地创建全部数据目录（幂等，可重复调用）。仅建目录，无任何其他行为。"""
    for d in (DATA_DIR, SCREENSHOT_DIR, BINARY_DUMP_DIR, TRAFFIC_DIR, STATIC_DIR, LOG_DIR):
        try:
            d.mkdir(parents=True, exist_ok=True)
        except OSError:
            # 目录创建失败不在此处兜底，由调用方在真正写文件时拿到明确 error
            pass


def file_hashes(path: str) -> dict:
    """APK/任意文件完整性哈希（证据链用）：md5 + sha256 + 文件大小（分块读取，不整读大文件）。

    :param path: 文件绝对/相对路径
    :return: {"md5": str, "sha256": str, "size": int, "path": str}
             文件不存在/不可读时抛 OSError/IsADirectoryError，由调用方转 error 文本。
    """
    abs_path = os.path.abspath(path)
    if not os.path.isfile(abs_path):
        raise OSError(f"文件不存在或不是普通文件: {abs_path}")
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    size = 0
    with open(abs_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            md5.update(chunk)
            sha256.update(chunk)
            size += len(chunk)
    return {"md5": md5.hexdigest(), "sha256": sha256.hexdigest(),
            "size": size, "path": abs_path}


def cleanup_data(keep_days: int = 7, dry_run: bool = False, list_limit: int = 200) -> dict:
    """按保留天数轮转运行产物（logs/screenshots/traffic/binary_files/static 下
    修改时间早于 keep_days 的文件）。显式调用，不自动执行；返回清理统计。

    :param keep_days:  保留天数（<0 视为 0，即清理全部）。
    :param dry_run:    True=只统计不删除，返回将要删除的文件清单。
    :param list_limit: dry_run 清单条数上限（避免大目录返回海量路径）。
    :return {"removed", "freed_bytes", "keep_days", "dry_run",
             "files"[仅 dry_run], "files_truncated"[仅 dry_run]}
    """
    cutoff = time.time() - max(0, int(keep_days)) * 86400
    removed, freed = 0, 0
    pending: list[str] = []
    for sub in ("logs", "screenshots", "traffic", "binary_files", "static"):
        root = DATA_DIR / sub
        if not root.is_dir():
            continue
        for f in root.rglob("*"):
            try:
                if not (f.is_file() and f.stat().st_mtime < cutoff):
                    continue
                size = f.stat().st_size
            except OSError:
                # 文件在遍历过程中被占用/删除：跳过（清理是尽力而为，不阻断其他文件）
                continue
            freed += size
            removed += 1
            if dry_run:
                if len(pending) < list_limit:
                    pending.append(str(f))
                continue
            try:
                f.unlink()
            except OSError:
                # 删除失败（权限/占用）同样跳过：单文件失败不影响整批清理
                continue
    out: dict[str, object] = {"removed": removed, "freed_bytes": freed,
                              "keep_days": keep_days, "dry_run": dry_run}
    if dry_run:
        out["files"] = pending
        out["files_truncated"] = removed > len(pending)
    return out
