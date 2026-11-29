# -*- coding: utf-8 -*-
"""
统一标准返回结构
================

A2 底座所有对外接口（Python 函数 + FastAPI HTTP）都返回完全一致的三字段字典：

    {"success": bool, "data": any, "error": "文本"}

规则（与需求书逐条对应）：
  - success=True 时 error 恒为 ""，data 为原始采集数据（不总结、不精简、不过滤）；
  - success=False 时 error 为人类可读的错误描述文本，data 可为 None 或部分原始数据；
  - 任何函数内部异常都被捕获并转为 error 文本，绝不让异常逃逸到上层 Agent；
  - 本层不做自动重试、不修复、不兜底：失败就如实返回失败。
"""

import traceback
from typing import Any, TypedDict, cast


class SecResult(TypedDict):
    """三字段契约的类型化表达（P2 基线）。

    用作新代码/逐步迁移中的 `-> SecResult` 注解；不改变任何运行时行为。
    """
    success: bool
    data: Any
    error: str


def ok(data=None) -> SecResult:
    """构造成功返回。data 原样透传，本函数不做任何加工。"""
    return {"success": True, "data": data, "error": ""}


def fail(error, data=None) -> SecResult:
    """
    构造失败返回。
    :param error: 错误描述（任何类型都会被转为字符串，保留全部信息）
    :param data:  可选的部分原始数据（例如命令执行了一半的输出），原样透传
    """
    if not isinstance(error, str):
        error = repr(error)
    return {"success": False, "data": data, "error": error}


def wrap_call(fn, *args, **kwargs) -> SecResult:
    """
    万能包装：执行 fn(*args, **kwargs) 并强制其返回值符合标准结构。

    - fn 正常返回 dict 且含三字段  -> 原样返回（内部函数已自己用 ok/fail）；
    - fn 返回其他类型              -> 包装为 {"success": True, "data": 返回值, "error": ""}；
    - fn 抛异常                    -> 捕获，转为 fail(异常堆栈文本)，异常不外泄。
    """
    try:
        result = fn(*args, **kwargs)
    except Exception as e:
        tb = traceback.format_exc()
        return fail(f"未捕获异常: {type(e).__name__}: {e} | 堆栈: {tb}")

    if isinstance(result, dict) and {"success", "data", "error"} <= set(result.keys()):
        result.setdefault("success", True)
        result.setdefault("data", None)
        result.setdefault("error", "")
        # 已通过结构校验：dict 必含三字段，等价 SecResult（TypedDict 运行期即 dict）
        return cast(SecResult, result)
    return ok(result)
