# -*- coding: utf-8 -*-
"""已授权目标配置持久化（C8，S4 拆分自 config.py）：pkg/serial/proxy 存 DATA_DIR/target_config.json。"""
import json
import time

from . import paths

__all__ = ["load_target_config", "save_target_config", "set_authorized_target"]


def _target_config_path():
    return paths.DATA_DIR / "target_config.json"


def load_target_config() -> dict:
    """读取已授权目标配置；文件缺失/损坏返回 {}（不做任何补全或默认值填充）。"""
    try:
        with open(_target_config_path(), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_target_config(cfg: dict) -> dict:
    """合并写入目标配置（与现有条目浅合并），返回保存后的完整配置。"""
    paths.ensure_dirs()
    merged = dict(load_target_config())
    merged.update({k: v for k, v in (cfg or {}).items() if v is not None})
    merged["updated"] = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(_target_config_path(), "w", encoding="utf-8") as f:
        json.dump(merged, f, ensure_ascii=False, indent=2)
    return merged


def set_authorized_target(pkg: str, serial: str, proxy: str | None = None) -> dict:
    """登记已授权目标（包名 + 设备 serial + 可选代理），免每次重探。"""
    if not pkg or not serial:
        raise ValueError("set_authorized_target 需要 pkg 与 serial")
    return save_target_config({"pkg": pkg, "serial": serial, "proxy": proxy})
