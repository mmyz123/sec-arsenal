# -*- coding: utf-8 -*-
"""pytest 共享配置（M3 / P1-9，补 A6 缺口）。

- 统一把项目根注入 sys.path（子目录 tests/unit、tests/integration 的
  测试文件不再各自写 sys.path hack）；
- tmp_data_dir：把 DATA_DIR 重定向到 tmp，任何测试都不可能污染真实 data/；
- fake_runner：拦截 subprocess 层，adb/runner 逻辑可离线测。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"          # S9：包根（import secdroid）
for _p in (str(ROOT), str(SRC)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

_DATA_DIR_NAMES = (
    "DATA_DIR", "SCREENSHOT_DIR", "BINARY_DUMP_DIR",
    "TRAFFIC_DIR", "STATIC_DIR", "LOG_DIR",
)


@pytest.fixture()
def tmp_data_dir(tmp_path, monkeypatch):
    """把 config.paths 的全部数据目录重定向到 tmp（monkeypatch 自动恢复）。

    实现选择：不用计划稿的 `importlib.reload(config)`——config 包是
    materialize+双写 facade，reload 子模块/facade 顺序敏感且恢复不可靠；
    逐属性 monkeypatch.setattr 对 facade 与子模块原子写、teardown 自动还原。
    同时设置 A2_DATA_DIR 供直接读 env 的 core.runtime.data_root() 使用。
    """
    import secdroid.config as config

    base = tmp_path / "data"
    monkeypatch.setenv("A2_DATA_DIR", str(base))
    mapping = {
        "DATA_DIR": base,
        "SCREENSHOT_DIR": base / "screenshots",
        "BINARY_DUMP_DIR": base / "binary_files",
        "TRAFFIC_DIR": base / "traffic",
        "STATIC_DIR": base / "static",
        "LOG_DIR": base / "logs",
    }
    for name, val in mapping.items():
        monkeypatch.setattr(config.paths, name, val)
        monkeypatch.setattr(config, name, val)  # facade：双写 + teardown 还原
    for name in _DATA_DIR_NAMES:
        assert getattr(config, name) == mapping[name]
    return base


@pytest.fixture()
def fake_runner(monkeypatch):
    """拦截 core.runner 的执行原语，返回预设 (rc, out, err)，离线可测。

    :return calls: 记录每次被拦截的 args（list[list[str]]）
    """
    calls: list[list[str]] = []

    def _fake(args, timeout=None):
        calls.append(list(args))
        return 0, "List of devices attached\nemulator-5554\tdevice\n", ""

    from secdroid.core import runner

    monkeypatch.setattr(runner, "run_text", _fake)
    monkeypatch.setattr(runner, "run_bytes", lambda a, timeout=None: (0, b"", b""))
    return calls
