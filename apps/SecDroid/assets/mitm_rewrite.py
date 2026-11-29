# -*- coding: utf-8 -*-
"""【兼容转发】mitm_rewrite.py 已迁至 resources/（M4-S8）。

本文件保留一个版本周期：旧命令 `mitmdump -s assets/mitm_rewrite.py` 继续可用
（runpy 转发执行真实文件）。新用法请直接指向 resources/mitm_rewrite.py。
"""
import os
import runpy

_real = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "resources", "mitm_rewrite.py")
runpy.run_path(_real, run_name="__main__")
