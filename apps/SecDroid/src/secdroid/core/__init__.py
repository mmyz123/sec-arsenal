# -*- coding: utf-8 -*-
"""
core 包：A2 底座的基础设施层。

  - result.py : 统一标准返回 {"success":bool, "data":any, "error":"文本"}
  - runner.py : Windows 子进程执行器（编码适配 / 超时 / 隐藏窗口 / 二进制安全）
  - adb.py    : ADB 命令执行器（设备序列号选择 / root 拼接 / shell 引号处理）

core 层不含任何业务语义，只负责"把命令安全地执行出去、把原始数据带回来"。
"""

from secdroid.core.result import fail, ok, wrap_call  # noqa: F401
