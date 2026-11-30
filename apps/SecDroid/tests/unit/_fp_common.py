# -*- coding: utf-8 -*-
"""fingerprint_apk 测试共享头（M3 拆分产物）：模块加载器 + 合成 APK 构造。

由 tests/unit/test_fingerprint_{apk,cve,versions}.py 共同 import（pytest 会把
本目录加入 sys.path）。
"""
import os

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # tests/unit/ -> 项目根
# S9 后包可直接 import（conftest 已注入 src/）。
# detection/__init__ 把 fingerprint_apk 函数重导出、遮蔽同名子模块属性，
# 故用 importlib 取模块对象本身。
import importlib
import tempfile
import zipfile

fp_mod = importlib.import_module("secdroid.detection.fingerprint_apk")


def _make_apk(entries):
    """创建合成 APK（zip），entries = [(filename, content_bytes), ...]。"""
    td = tempfile.mkdtemp()
    apk = os.path.join(td, "test.apk")
    with zipfile.ZipFile(apk, "w") as zf:
        for name, data in entries:
            zf.writestr(name, data)
    # 返回 (apk_path, dummy_sources_dir) — 传 sources_dir 跳过 jadx 反编译
    return apk, td


def _fp(apk_path):
    """调 fingerprint_apk，自动传 dummy sources_dir 避免 jadx。"""
    td = os.path.dirname(apk_path)
    return fp_mod.fingerprint_apk(apk_path, sources_dir=td)

