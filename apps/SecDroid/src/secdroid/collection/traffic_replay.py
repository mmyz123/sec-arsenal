# -*- coding: utf-8 -*-
"""请求重放（B1）：replay_request / replay_flow ——P10 拆分产物。

从 ``collection/traffic.py`` 原样迁出，函数体一字未改。职责边界：
机械重发请求并返回原始响应与 diff，**不自动判定漏洞**（判定交给
ai_triage / 人工）。重放带状态操作的请求（下单/领券/支付）有副作用，
仅在授权靶机使用。

依赖方向：traffic_replay -> traffic_state（只读取运行状态以推断默认代理）。

对外面（``collection.traffic`` 转发，既有调用方与测试零改动）：
    _REPLAY_BODY_SNIPPET_BYTES / _body_to_bytes / _default_replay_proxy
    replay_request / _replay_request / replay_flow / _replay_flow
"""

import base64
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from secdroid import config
from secdroid.collection.traffic_state import _proc_lock, _state
from secdroid.core.result import SecResult, fail, ok, wrap_call

__all__ = [
    "_REPLAY_BODY_SNIPPET_BYTES",
    "_body_to_bytes",
    "_default_replay_proxy",
    "_replay_flow",
    "_replay_request",
    "replay_flow",
    "replay_request",
]

# 重放 body 返回给上层时的截断上限（防超大响应撑爆内存；diff 比对仍用全量 body）
_REPLAY_BODY_SNIPPET_BYTES = 2000


# 注意：本函数持 _proc_lock 期间**不调 _slot()**（锁非重入，嵌套会死锁），
# 直接读默认槽 _state —— 与原实现一致。
def _default_replay_proxy() -> str:
    """默认重放代理 = 当前 mitm（本机 auto_local_ip + 运行中端口或配置端口）。"""
    with _proc_lock:
        port = _state["port"] if _state["process"] is not None and _state["process"].poll() is None else 0
    return f"http://{config.auto_local_ip()}:{port or config.MITM_LISTEN_PORT}"


def _body_to_bytes(body):
    if body is None or body == b"" or body == "":
        return None
    if isinstance(body, bytes):
        return body
    return str(body).encode("utf-8")


def replay_request(method: str, url: str, headers: dict | None = None, body=None,
                   proxy=None, times: int = 1, concurrency: int = 1,
                   timeout: int = 10, verify: bool = False) -> SecResult:
    """
    按 method/url/headers/body 机械重发请求（用于改包验证 / 竞态(Race condition)测试）。

    :param proxy: 代理地址 str；None = 默认走当前 mitm（http://<auto_local_ip>:<mitm端口>，
                  便于让重放流量过代理观测）；传 ""（空串）= 直连不走代理。
    :param times: 重发次数（>1 用于竞态测试）。
    :param concurrency: 并发线程数（1..times）。
    :param timeout: 单次请求超时秒。
    :return data: {"count","responses":[{status,headers,body(截断),elapsed_ms}...],
                   "diff":{"identical":bool,"unique_bodies":n,"note":...}}
    边界（B2）：
      - 本函数只返回原始响应与 diff，不自动判定漏洞（判定交给 ai_triage / 人工）；
      - 重放带状态操作的请求（下单/领券/支付）有副作用 —— 仅在授权靶机使用；
      - TLS 校验按测试工具惯例关闭（verify=False），响应里如实标注。
    """
    return wrap_call(_replay_request, method, url, headers, body, proxy,
                     times, concurrency, timeout)


def _replay_request(method, url, headers, body, proxy, times, concurrency, timeout,
                    verify=False) -> SecResult:
    try:
        import requests
        import urllib3
    except ImportError:
        return fail("requests 未安装（pip install requests）")
    url = str(url or "").strip()
    if not url.lower().startswith(("http://", "https://")):
        return fail(f"url 必须是 http(s) 绝对地址: {url}")
    try:
        times = max(1, int(times))
        concurrency = max(1, min(int(concurrency), times))
        timeout = max(1, int(timeout or 10))
    except (TypeError, ValueError):
        return fail("times/concurrency/timeout 必须是整数")

    method = str(method or "GET").upper()
    data_body = _body_to_bytes(body)
    if proxy is None:
        proxy = _default_replay_proxy()
    proxies = ({"http": proxy, "https": proxy} if proxy else None)
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    results: list[dict | None] = [None] * times
    results_lock = threading.Lock()

    def _one(idx: int) -> None:
        t0 = time.time()
        try:
            resp = requests.request(method, url, headers=headers, data=data_body,
                                    proxies=proxies, timeout=timeout,
                                    verify=bool(verify), allow_redirects=False)
            elapsed = round((time.time() - t0) * 1000, 1)
            snippet = resp.content[: _REPLAY_BODY_SNIPPET_BYTES]
            try:
                snippet_text = snippet.decode("utf-8")
            except UnicodeDecodeError:
                snippet_text = repr(snippet)
            entry: dict | None = {"index": idx, "status": resp.status_code,
                                  "headers": dict(resp.headers), "body": snippet_text,
                                  "elapsed_ms": elapsed}
        except Exception as e:
            entry = {"index": idx, "status": None, "headers": {}, "body": "",
                     "elapsed_ms": round((time.time() - t0) * 1000, 1),
                     "error": f"{type(e).__name__}: {e}"}
        with results_lock:
            results[idx] = entry

    if times == 1 or concurrency == 1:
        for i in range(times):
            _one(i)
    else:
        with ThreadPoolExecutor(max_workers=concurrency) as ex:
            list(ex.map(_one, range(times)))

    ok_bodies = [r.get("body") for r in results if r and r.get("error") is None]
    unique = len({b for b in ok_bodies})
    diff: dict[str, object] = {"identical": unique <= 1, "unique_bodies": unique}
    if unique > 1:
        diff["note"] = "多次响应 body 不一致 —— 可能非幂等/存在竞态，请结合业务人工判定"
    return ok({
        "count": times,
        "responses": results,
        "diff": diff,
        "proxy": proxy or "",
        "verify": bool(verify),
        "note": "TLS 校验已按测试工具惯例关闭(verify=False)；重放有副作用的请求仅在授权靶机进行",
    })


def replay_flow(flow_entry: dict, modifications: dict | None = None, **kw) -> SecResult:
    """
    从 get_traffic() 的某条 entry 重放：提取 method/url/headers/req_body 后交给
    replay_request；modifications 可覆盖 {"set_headers": {...}, "body": ...,
    "set_params": {...}}；其余关键字参数（times/concurrency/proxy/timeout）透传。
    """
    return wrap_call(_replay_flow, flow_entry, modifications, kw)


def _replay_flow(flow_entry, modifications, kw) -> SecResult:
    if not isinstance(flow_entry, dict):
        return fail("flow_entry 必须是 get_traffic 返回的 dict entry")
    url = str(flow_entry.get("url") or "").strip()
    if not url.lower().startswith(("http://", "https://")):
        return fail(f"flow_entry 缺少有效 url: {url[:200]}")
    method = str(flow_entry.get("method") or "GET").upper()
    headers = dict(flow_entry.get("req_headers") or {})
    body = flow_entry.get("req_body") or ""
    if isinstance(body, dict) and "_base64" in body:
        try:
            body = base64.b64decode(body["_base64"])
        except Exception as e:
            return fail(f"req_body base64 解码失败: {e}")

    mods = modifications or {}
    if not isinstance(mods, dict):
        return fail("modifications 必须是 dict")
    for k, v in (mods.get("set_headers") or {}).items():
        headers[str(k)] = str(v)
    if mods.get("body") is not None:
        body = mods["body"]
    params = mods.get("set_params") or {}
    if isinstance(params, dict) and params:
        from urllib.parse import parse_qsl, urlencode, urlparse
        parts = urlparse(url)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        for k, v in params.items():
            q[str(k)] = str(v)
        url = f"{parts.scheme}://{parts.netloc}{parts.path}?{urlencode(q)}"

    allowed = {k: kw[k] for k in ("proxy", "times", "concurrency", "timeout", "verify") if k in kw}
    return _replay_request(method, url, headers, body,
                           times=allowed.get("times", 1),
                           concurrency=allowed.get("concurrency", 1),
                           timeout=allowed.get("timeout", 10),
                           proxy=allowed.get("proxy"),
                           verify=allowed.get("verify", False))
