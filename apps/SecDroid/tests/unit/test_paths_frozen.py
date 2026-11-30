# -*- coding: utf-8 -*-
"""B1/B2 路径回归防护（M3 新增）：

B1 = 冻结形态下把可写数据写进 sys._MEIPASS（只读、退出即删）→ 数据丢失；
B2 = 源码形态下 data_root/bundle_root 解析错位（S9 src 迁移后尤甚）。

本文件只依赖 core.runtime（零 I/O 除惰性 mkdir），无设备、无服务。
"""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from secdroid.core import runtime  # noqa: E402


class TestFrozenPaths(unittest.TestCase):
    """冻结形态（sys.frozen + _MEIPASS）路径语义。"""

    def test_frozen_bundle_is_meipass_data_is_exe_side(self):
        with mock.patch.object(sys, "frozen", True, create=True), \
             mock.patch.object(sys, "_MEIPASS", r"C:\tmp\_MEI123", create=True), \
             mock.patch.object(sys, "executable", r"C:\Program Files\SecDroid\secdroid.exe"), \
             mock.patch.dict(os.environ, {"A2_DATA_DIR": ""}, clear=False):
            self.assertTrue(runtime.is_frozen())
            self.assertEqual(runtime.bundle_root(), Path(r"C:\tmp\_MEI123"))
            data = runtime.data_root()
        # B1 核心断言：可写数据绝不落在 _MEIPASS 内
        self.assertNotIn("_MEIPASS", str(data))
        self.assertNotEqual(data, runtime.__file__)
        self.assertEqual(data, Path(r"C:\Program Files\SecDroid\data"))

    def test_env_wins_even_frozen(self):
        with mock.patch.object(sys, "frozen", True, create=True), \
             mock.patch.object(sys, "_MEIPASS", r"C:\tmp\_MEI123", create=True), \
             mock.patch.dict(os.environ, {"A2_DATA_DIR": r"D:\a2data"}):
            self.assertEqual(runtime.data_root(), Path(r"D:\a2data"))

    def test_resource_path_under_bundle_not_data(self):
        with mock.patch.object(sys, "frozen", True, create=True), \
             mock.patch.object(sys, "_MEIPASS", r"C:\tmp\_MEI123", create=True):
            rp = runtime.resource_path("masvs_controls.yaml")
        self.assertEqual(rp, Path(r"C:\tmp\_MEI123") / "resources" / "masvs_controls.yaml")

    def test_ensure_data_dirs_respects_env(self):
        import tempfile
        base = Path(tempfile.mkdtemp()) / "d"
        with mock.patch.dict(os.environ, {"A2_DATA_DIR": str(base)}):
            runtime.ensure_data_dirs()
        for sub in ("screenshots", "binary_files", "traffic", "static", "logs"):
            self.assertTrue((base / sub).is_dir(), sub)
        self.assertFalse((runtime.bundle_root() / "data" / "screenshots" / base.name).exists())


class TestSourcePaths(unittest.TestCase):
    """源码形态（未冻结）路径语义——B2 防护。"""

    def test_not_frozen(self):
        self.assertFalse(runtime.is_frozen())

    def test_bundle_root_is_repo_root_with_marker(self):
        root = runtime.bundle_root()
        self.assertTrue((root / "pyproject.toml").is_file() or (root / "setup.py").is_file())
        # S9：实现迁 src/secdroid/ 后以包内路径为准
        self.assertTrue((root / "src" / "secdroid" / "core" / "runtime.py").is_file())

    def test_data_root_default_under_repo(self):
        env = os.environ.pop("A2_DATA_DIR", None)
        try:
            self.assertEqual(runtime.data_root(), runtime.bundle_root() / "data")
        finally:
            if env is not None:
                os.environ["A2_DATA_DIR"] = env

    def test_resource_path_resolves_existing_catalog(self):
        rp = runtime.resource_path("masvs_controls.yaml")
        self.assertTrue(rp.is_file(), f"P0-6 目录应随仓库分发: {rp}")


if __name__ == "__main__":
    unittest.main()
