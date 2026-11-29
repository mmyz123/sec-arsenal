# -*- coding: utf-8 -*-
"""服务层共享依赖与调用器（S5 拆分自 app.py）。

_call / _merge_options / _serial_to_device：路由与 jobs 共用；
require_auth：全局 Bearer 鉴权（A2_API_TOKEN 为空 = 开发模式不鉴权）；
_module_ok：模块可导入性探测（进程内缓存，修 health 每请求动态导入）。
"""
import sys
from typing import Any, cast

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from secdroid import config
from secdroid.core.result import SecResult, fail, ok

_BEARER = HTTPBearer(auto_error=False)
_NO_AUTH_PATHS = {"/system/health", "/docs", "/openapi.json", "/redoc"}


async def require_auth(
    request: Request,
    creds: HTTPAuthorizationCredentials = Depends(_BEARER),
) -> None:
    """全局依赖：除健康检查/Swagger 文档外，所有路由强制 Bearer 校验。"""
    if request.url.path in _NO_AUTH_PATHS:
        return
    expected = config.API_TOKEN
    if not expected:
        # 开发模式：未配置令牌则不鉴权（start_server 已打印警告）
        return
    if creds is None or creds.scheme.lower() != "bearer" or creds.credentials != expected:
        raise HTTPException(
            status_code=403,
            detail="缺少或无效的 A2_API_TOKEN（请带 Authorization: Bearer <token> 头）",
        )


def _call(fn, body: dict[str, Any]) -> SecResult:
    """通用调用器：body 字段 -> 函数 kwargs；参数错误转标准 error，不抛异常。
    三字段兜底：底层函数返回裸值/None 时自动包装为 {"success","data","error"}，
    保证 HTTP 响应永远是标准三字段（杜绝裸响应）。"""
    try:
        result = fn(**(body or {}))
    except TypeError as e:
        return fail(f"参数不匹配: {e}（请对照 /docs 中各接口的参数表）")
    except Exception as e:
        return fail(f"服务层未捕获异常: {type(e).__name__}: {e}")
    if isinstance(result, dict) and {"success", "data", "error"} <= set(result.keys()):
        # 已通过结构校验：dict 一定含有三字段，等价于 SecResult（TypedDict 运行期就是 dict）
        return cast(SecResult, result)
    return ok(result)


def _merge_options(body: dict[str, Any], keys=("serial", "devices", "serial_map")) -> dict[str, Any]:
    """T3 多设备：路由请求体顶层的 serial/devices/serial_map 合并进 options
    透传给编排层（options 内已有同名键时以 options 为准，顶层键仅兜底）。
    顶层键总会被摘除，避免 fn(**body) 收到未知参数。"""
    data = dict(body or {})
    opts = dict(data.get("options") or {})
    changed = False
    for k in keys:
        if k in data:
            v = data.pop(k)
            if k not in opts and v not in (None, "", []):
                opts[k] = v
                changed = True
    if changed:
        data["options"] = opts
    return data


def _serial_to_device(body: dict[str, Any]) -> dict[str, Any]:
    """T3 多设备：/audit/auto 无 options 参数，顶层 serial 作为 device 兜底透传。"""
    data = dict(body or {})
    if "serial" in data:
        s = data.pop("serial")
        if not data.get("device") and s not in (None, ""):
            data["device"] = s
    return data


_MODULE_OK_CACHE: dict = {}


def _module_ok(name: str, refresh: bool = False) -> bool:
    """模块可导入性探测：进程内缓存一次（原实现每请求 __import__(frida+mitmproxy)
    导致 /system/health p50≈1.2s，见 benchmarks/baseline-20261005.json）。

    :param refresh: True 时强制重新探测（依赖安装/卸载后调用，避免读到陈旧缓存）。

    注意：探测失败计入缓存但仍以 bool 返回（不是静默），health 据此如实标注
    "frida/mitmproxy 不可用"而不是假装齐全。
    """
    if not refresh:
        cached = _MODULE_OK_CACHE.get(name)
        if cached is not None:
            return cached
    try:
        __import__(name)
        ok = True
    except Exception:
        ok = False
    _MODULE_OK_CACHE[name] = ok
    return ok


def _reset_module_cache() -> None:
    """清空模块可导入性缓存（运维/测试用，便于 refresh 语义验证）。"""
    _MODULE_OK_CACHE.clear()


def _python_version() -> str:
    return sys.version
